import {
  createReceipt,
  type ExchangeMessage,
  ed25519Signer,
  Identifier,
  incept,
  type KeriMessage,
  type KeyEventMessage,
  type PendingEvent,
  propose,
  type QueryMessage,
  type ReceiptMessage,
  type ReplyMessage,
  type RoutedMessage,
  SignedMessage,
  type Signer,
  verifyMessage,
} from "../core/main.ts";
import type { Store } from "../store/main.ts";
import { type Logger, logger } from "./logger.ts";
import type { MailboxReply } from "./mailbox-response.ts";
import { keriTimestamp } from "./timestamp.ts";
import { WitnessError } from "./witness-error.ts";
import { createRouter } from "./witness-router.ts";
import { normalizeTopic, WitnessStorage } from "./witness-storage.ts";

export interface WitnessOptions {
  /** Seed for the witness's own key. Its identifier is the non-transferable public key derived from this. */
  privateKey: Uint8Array;
  url?: string;
  store: Store;
  logger?: Logger;
}

const MAILBOX_ROLE_ROUTE = "/end/role/add";

/** Controllers whose logs are held between requests. */
const LOG_CACHE = 512;

/**
 * KERIpy's topic set, normalized. Retention is per-(id, topic) and `q.topic` on
 * a deposit is sender-chosen, so accepting an open-ended topic space hands the
 * sender a fresh retention budget per invented name — the cap would bound no
 * amount of storage at all.
 */
const MAILBOX_TOPICS = new Set([
  "receipt",
  "replay",
  "reply",
  "multisig",
  "credential",
  "delegate",
  "challenge",
  "oobi",
  "notification",
]);

function isRoute<K extends RoutedMessage["kind"]>(
  message: KeriMessage,
  kind: K,
  r: string,
): message is Extract<KeriMessage, { kind: K }> {
  return message.kind === kind && (message as RoutedMessage).body.r === r;
}

/** Signed with the latest keys, since a key that was rotated away may have been stolen */
function verified(message: RoutedMessage, log: PendingEvent): SignedMessage | Error {
  try {
    const signed = verifyMessage(message, log);
    return signed.current ? signed : new Error("Signed with keys that have been rotated away");
  } catch (error) {
    return error instanceof Error ? error : new Error(String(error));
  }
}

export class Witness {
  /**
   * So the witness itself is what a Web-standard runtime expects: `export
   * default witness`, `Deno.serve(witness)`. An own property rather than a
   * prototype method, so destructuring it off does not lose the binding.
   */
  readonly fetch: (request: Request) => Promise<Response>;

  readonly #storage: WitnessStorage;

  /**
   * The load, not its result. A write only has to delete the entry, and doing so
   * mid-flight drops the pending load with it rather than letting it settle into
   * a value that predates the write. Concurrent reads of one identifier also share a
   * single replay, which caching the resolved value could not do.
   */
  readonly #logs = new Map<string, Promise<PendingEvent | null>>();
  readonly #signer: Signer;
  readonly #url: string | null;
  readonly #kel: Identifier;
  readonly #log: Logger;
  #events: Promise<readonly KeriMessage[]> | null = null;

  get id(): string {
    return this.#kel.id;
  }

  /** Where a controller learns about this witness. Null without a `url`. */
  get oobi(): string | null {
    return this.#url && `${this.#url}/oobi/${this.id}`;
  }

  constructor(options: WitnessOptions) {
    const signer = ed25519Signer(options.privateKey, { nonTransferable: true });

    const kel = Identifier.from(incept({ keys: [signer.publicKey], next: [] }).sign(signer));

    // Trailing slash stripped, because a peer joins this with a path: KERIpy
    // would dial `//receipts`, which matches no route here, and the receipts
    // simply never arrive. The URL is signed into controller KELs, so a
    // deployment that gets it wrong cannot correct it afterwards.
    const url = options.url ? options.url.replace(/\/+$/, "") : null;
    if (url && !URL.canParse(url)) {
      throw new Error(`Invalid URL ${url}`);
    }

    this.#storage = new WitnessStorage(options.store);
    this.#signer = signer;
    this.#url = url;
    this.#kel = kel;
    this.#log = logger(options.logger);
    this.fetch = createRouter(this, { logger: options.logger });
  }

  /** The witness's own inception, and where it is when it has a `url`. Its OOBI serves these. */
  events(): Promise<readonly KeriMessage[]> {
    this.#events ??= this.#createEvents().catch((error) => {
      // So that the next request tries again
      this.#events = null;
      throw error;
    });
    return this.#events;
  }

  async #createEvents(): Promise<readonly KeriMessage[]> {
    const id = this.id;
    const url = this.#url;
    const timestamp = await this.#storage.announce(id, url);
    const inception = { ...this.#kel.messages[0], firstSeen: { ordinal: 0, timestamp: keriTimestamp(timestamp) } };

    if (!url) {
      return [inception];
    }

    const scheme = new URL(url).protocol.replace(":", "");
    const location = this.#kel.reply({ route: "/loc/scheme", data: { eid: id, scheme, url }, timestamp });
    const role = this.#kel.reply({
      route: "/end/role/add",
      data: { cid: id, role: "controller", eid: id },
      timestamp,
    });

    return [inception, ...[location, role].map((reply) => SignedMessage.from(reply.sign(this.#signer)).message)];
  }

  async receipt(message: KeyEventMessage): Promise<ReceiptMessage> {
    const body = message.body;

    if (message.signatures.length === 0) {
      this.#log.warn("rejecting receipt: no controller signatures", { id: body.i, s: body.s, d: body.d });
      throw new WitnessError("Missing controller signatures");
    }

    let event: PendingEvent;
    try {
      // A controller that lost the response asks again, and an event that is stored already is accepted again.
      event = propose(message, await this.#loadLog(body.i));
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.#log.warn("rejecting receipt: KEL append failed", { id: body.i, s: body.s, d: body.d, error: reason });
      throw new WitnessError(`Failed to append message to KEL: ${reason}`);
    }

    // Not `event.missing`, which is about the first incomplete event: often an earlier one, that lacks receipts.
    if (event.events.some(({ missing }) => missing.signatures.length > 0)) {
      this.#log.warn("rejecting receipt: signing threshold not met", { id: body.i, s: body.s, d: body.d });
      throw new WitnessError("Failed to append message to KEL: Threshold not met");
    }

    if (!event.state.witnesses.includes(this.id)) {
      this.#log.warn("rejecting receipt: not a backer for this identifier", { id: body.i, s: body.s, d: body.d });
      throw new WitnessError("Witness is not a backer for this identifier");
    }

    // Another worker can have loaded the same log, and be about to receipt a different event. Claimed only
    // now, since the claim is permanent and must not be given to an event that is not valid.
    if (!(await this.#storage.claimSequenceNumber(body.i, body.s, body.d))) {
      this.#log.warn("rejecting receipt: another event has this sequence number", {
        id: body.i,
        s: body.s,
        d: body.d,
      });
      throw new WitnessError(`Another event is already receipted at sequence number ${body.s}`);
    }

    this.#log.debug("issuing receipt", { id: body.i, s: body.s, d: body.d });

    const receipt = createReceipt(event, this.#signer);
    const stored = { ...event.attach(receipt).message, sourceSeals: [] };

    await this.#save(stored);

    return receipt;
  }

  /**
   * The intake dispatch. In KERIpy a witness is also a mailbox, so `POST /`
   * carries different things: earlier key events, cross-witness receipts, `exn
   * /fwd` deposits, and `qry mbx` polls. Only the poll produces a response body.
   *
   * Eager, not a generator: the receipt and deposit branches are side effects,
   * and a lazy result would skip them for any caller that ignores the return.
   */
  async handleMessage(message: KeriMessage): Promise<MailboxReply[]> {
    if (message.kind === "key-event") {
      await this.#handleKeyEvent(message);
      return [];
    }

    if (message.kind === "receipt") {
      await this.#handleReceipt(message);
      return [];
    }

    if (isRoute(message, "exchange", "/fwd")) {
      await this.#storeForward(message);
      return [];
    }

    if (isRoute(message, "query", "mbx")) {
      return this.#queryMailbox(message);
    }

    if (isRoute(message, "reply", MAILBOX_ROLE_ROUTE)) {
      await this.#storeMailboxRole(message);
      return [];
    }

    this.#log.debug("ignoring message", { kind: message.kind });
    return [];
  }

  /**
   * How a witness that a rotation adds gets the events from before it, which it cannot receipt, and how any
   * witness gets the receipts of the others. A new event is only stored with all its signatures and receipts:
   * what is stored claims its sequence number for good.
   */
  async #handleKeyEvent(message: KeyEventMessage): Promise<void> {
    const { i: id, s, d } = message.body;

    let log: PendingEvent | null;
    let event: PendingEvent;
    try {
      log = await this.#loadLog(id);
      event = propose(message, log);
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      this.#log.warn("ignoring key event: KEL append failed", { id, s, d, error: reason });
      return;
    }

    const stored = log?.events.some(({ digest }) => digest === d) ?? false;
    const missing = event.events.at(-1)?.missing;
    if (!stored && (!missing || missing.signatures.length > 0 || missing.receipts.length > 0)) {
      this.#log.debug("ignoring key event: it lacks signatures or receipts", { id, s, d });
      return;
    }

    if (!(await this.#storage.claimSequenceNumber(id, s, d))) {
      this.#log.warn("ignoring key event: another event has this sequence number", { id, s, d });
      return;
    }

    this.#log.debug("storing key event", { id, s, d });
    await this.#save({ ...event.message, sourceSeals: [] });
  }

  async #handleReceipt(message: ReceiptMessage): Promise<void> {
    const { body } = message;

    const log = await this.#loadLog(body.i);
    const stored = log?.messages.find((event) => event.body.d === body.d);
    if (!log || !stored) {
      this.#log.debug("ignoring receipt: no matching stored event", { id: body.i, d: body.d });
      return;
    }

    // Up to the receipted event, since a later rotation can change the witnesses.
    const event = propose(stored, log);
    if (!event.state.witnesses.includes(this.id)) {
      this.#log.debug("ignoring receipt: not a backer", { id: body.i, d: body.d });
      return;
    }

    // One signature at a time, so that a forged one does not cost the valid ones next to it.
    const parts = [
      ...message.nonTransferableSignatures.map((signature) => ({
        ...message,
        nonTransferableSignatures: [signature],
        witnessSignatures: [],
      })),
      ...message.witnessSignatures.map((signature) => ({
        ...message,
        nonTransferableSignatures: [],
        witnessSignatures: [signature],
      })),
    ];

    let receipted = event;
    for (const part of parts) {
      try {
        receipted = receipted.attach(part);
      } catch (error) {
        this.#log.warn("ignoring witness signature: verification failed", {
          id: body.i,
          d: body.d,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }

    // Each signature is stored under its own witness index, so this adds keys rather than rewriting the
    // event. Two witnesses reporting at the same moment write different keys and neither can lose the other's.
    await this.#storage.saveEvent(receipted.message, new Date());

    this.#log.debug("stored witness sigs", { id: body.i, d: body.d });
    this.#invalidate(body.i);
  }

  /**
   * Records a controller authorizing this witness to hold its mailbox.
   *
   * KERIpy's sender reads this role off the *recipient's* OOBI to decide between
   * a direct send and an `exn /fwd` deposit, so without storing and later serving
   * it the mailbox is never addressed at all. `kli ends add --role mailbox`
   * POSTs it here.
   */
  async #storeMailboxRole(message: ReplyMessage): Promise<void> {
    // Who it claims to be from, which says whose keys to verify it with
    const cid = message.body.a.cid as string | undefined;

    if (cid === undefined) {
      this.#log.warn("ignoring end role: missing a.cid");
      return;
    }

    const log = await this.#authority(cid);
    if (!log?.state.witnesses.includes(this.id)) {
      this.#log.warn("ignoring end role: not a backer for the controller", { cid });
      return;
    }

    const signed = verified(message, log);
    if (signed instanceof Error) {
      this.#log.warn("ignoring end role: reply verification failed", { cid, error: signed.message });
      return;
    }

    const { eid, role } = signed.data;
    if (eid !== this.id || role !== "mailbox") {
      this.#log.debug("ignoring end role: not a mailbox role for this witness", { role, eid });
      return;
    }

    const existing = await this.#storage.getRole(cid, "mailbox", this.id);
    if (existing !== null && existing.body.dt >= message.body.dt) {
      this.#log.debug("ignoring end role: not newer than the stored one", { cid });
      return;
    }

    this.#log.debug("storing mailbox role", { cid });
    await this.#storage.putRole(message);
  }

  /** Stores the inner message of an `exn /fwd` under the recipient and topic it names. */
  async #storeForward(message: ExchangeMessage): Promise<void> {
    const { q } = message.body;
    const id = q.pre as string | undefined;
    const topic = q.topic as string | undefined;

    if (!id || !topic) {
      this.#log.warn("ignoring forward: missing q.pre or q.topic");
      return;
    }

    // Open to the controllers this witness already witnesses and to nobody else:
    // otherwise `POST /` is an unauthenticated write into shared storage, which
    // is a spam relay and a storage DoS.
    if (!(await this.#authority(id))?.state.witnesses.includes(this.id)) {
      this.#log.warn("ignoring forward: not a backer for the recipient", { id, topic });
      return;
    }

    if (!MAILBOX_TOPICS.has(normalizeTopic(topic))) {
      this.#log.warn("ignoring forward: unknown topic", { id, topic });
      return;
    }

    const innerMessage = message.embeds.evt;
    if (!innerMessage) {
      this.#log.warn("ignoring forward: missing e.evt", { id, topic });
      return;
    }

    this.#log.debug("saving mailbox entry", { id, topic });
    await this.#storage.saveMailboxEntry(id, topic, innerMessage);
  }

  /**
   * Answers a `qry mbx`: entries per queried topic from the given inclusive
   * offset. The signature is verified against the KEL of the identifier whose mailbox
   * the query names — the one on the signature group is a claim, so trusting
   * it leaves every mailbox on the host readable by anyone willing to rewrite
   * that one field, and these carry IPEX credential delivery.
   */
  async #queryMailbox(message: QueryMessage): Promise<MailboxReply[]> {
    // Whose mailbox it claims to read, which says whose keys to verify it with
    const i = message.body.q.i as string | undefined;
    if (!i) {
      this.#log.warn("ignoring query: missing q.i");
      return [];
    }

    const log = await this.#authority(i);
    if (!log?.state.witnesses.includes(this.id)) {
      this.#log.warn("ignoring query: not a backer for the mailbox owner", { id: i });
      return [];
    }

    const signed = verified(message, log);
    if (signed instanceof Error) {
      this.#log.warn("ignoring query: not signed by the mailbox owner", { id: i, error: signed.message });
      return [];
    }

    const topics = signed.query.topics as Record<string, number> | undefined;
    if (!topics) {
      this.#log.warn("ignoring query: missing q.topics");
      return [];
    }

    this.#log.debug("querying mailbox", { id: i, topics });

    // Each topic is its own key range, so the scans are independent — and a poll
    // routinely names every topic KERIpy subscribes to, which is nine.
    const perTopic = await Promise.all(
      Object.entries(topics).map(async ([topic, offset]) =>
        (await Array.fromAsync(this.#storage.getMailboxEntries(i, topic, offset))).map((entry) => ({
          id: entry.id,
          topic,
          message: entry.message,
        })),
      ),
    );

    return perTopic.flat();
  }

  /**
   * Everything this witness has stored is pending by construction: it saves an event the moment it
   * receipts it, long before the other witnesses have. So it is never an `Identifier`.
   */
  async #loadLog(id: string): Promise<PendingEvent | null> {
    let log: PendingEvent | null = null;
    for await (const message of this.#storage.getKeyEvents(id)) {
      log = propose(message, log);
    }
    return log;
  }

  /**
   * Memoized: `POST /` carries a batch, and every message in it is authorized
   * against this, so without a cache one request replays the same KEL — and
   * re-verifies every signature in it — once per message.
   *
   * Only for authorizing: `#handleReceipt` adds to the event it reads back, and a
   * cached log would hand it a copy that predates the last write.
   */
  #authority(id: string): Promise<PendingEvent | null> {
    const cached = this.#logs.get(id);
    if (cached !== undefined) {
      return cached;
    }

    const load = this.#loadLog(id).catch(() => null);

    // Bounded because a witness backs an unbounded number of controllers.
    // Evicting costs a replay, never correctness.
    if (this.#logs.size >= LOG_CACHE) {
      const oldest = this.#logs.keys().next();
      if (!oldest.done) {
        this.#logs.delete(oldest.value);
      }
    }
    this.#logs.set(id, load);
    return load;
  }

  /** A stored event can change the state later reads are authorized against, so every write ends here. */
  #invalidate(id: string): void {
    this.#logs.delete(id);
  }

  async #save(message: KeyEventMessage): Promise<void> {
    await this.#storage.saveEvent(message, new Date());
    this.#invalidate(message.body.i);
  }

  async *getKeyEvents(id: string): AsyncGenerator<KeyEventMessage> {
    yield* this.#storage.getKeyEvents(id);
  }

  /**
   * The `/end/role/add` naming this witness as `cid`'s mailbox. Served in the
   * controller's OOBI: it is how a sender learns to deposit here rather than
   * trying to reach the controller directly.
   */
  mailboxRole(cid: string): Promise<ReplyMessage | null> {
    return this.#storage.getRole(cid, "mailbox", this.id);
  }

  /** This witness's own `/loc/scheme`, which a peer needs to dial the mailbox it just learned about. */
  async location(): Promise<ReplyMessage | null> {
    const events = await this.events();
    return events.find((message) => isRoute(message, "reply", "/loc/scheme")) ?? null;
  }
}
