import { decodePrimitive, decodeUtf8, indexedSignatures } from "../cesr/main.ts";
import { encode, type KeriMessage, type KeyEventMessage, parse, type ReplyMessage } from "../main.ts";
import type { Store } from "./store.ts";
import { keriTimestamp } from "./timestamp.ts";

/** Newest entries retained per (pre, topic). See `#prune`. */
const MAILBOX_RETENTION = 1000;

/** Stale entries removed per deposit, so a backlog drains over several writes rather than in one. */
const PRUNE_BATCH = 8;

/**
 * Ordinals are zero-padded so that lexical key order matches numeric order —
 * `scan` is the only ordering there is.
 */
const ORDINAL_WIDTH = 16;

/** Signature indices, padded for the same reason as ordinals. */
const INDEX_WIDTH = 4;

/**
 * Ordinals tried before a deposit gives up. Each loss means another writer took
 * the slot, so exhausting this many in a row is contention no retry budget
 * fixes — better to fail loudly than to keep spinning while the caller waits.
 */
const ORDINAL_ATTEMPTS = 16;

/**
 * The parts an event is stored in, ordered so that a single ascending scan hands
 * them back with the body first. KERIpy keeps the same split across LMDB
 * sub-databases — `evts` for the body, `sigs` and `wigs` as dupsort tables, and
 * `dtss` for the first-seen stamp.
 */
const Part = { body: "0", sig: "1", wig: "2", dt: "3" } as const;

export interface MailboxEntry {
  /** Dense per-(pre, topic) ordinal starting at 0 — what KERIpy calls `fn` and the SSE `id:` field carries. */
  id: number;
  message: KeriMessage;
}

/** KERIpy names the topic bare on a deposit (`credential`) and as a path on a poll (`/credential`). */
export function normalizeTopic(topic: string): string {
  return topic.replace(/^\//, "");
}

function ordinal(value: number): string {
  return value.toString(16).padStart(ORDINAL_WIDTH, "0");
}

function readOrdinal(key: string, prefix: string): number {
  return parseInt(key.slice(prefix.length), 16);
}

function index(value: number): string {
  return value.toString(16).padStart(INDEX_WIDTH, "0");
}

function kelPrefix(aid: string): string {
  return `kel:${aid}:`;
}

function eventPrefix(aid: string, sn: string, digest: string): string {
  return `${kelPrefix(aid)}${ordinal(parseInt(sn, 16))}:${digest}:`;
}

function claimKey(aid: string, sn: string): string {
  return `seen:${aid}:${ordinal(parseInt(sn, 16))}`;
}

function roleKey(cid: string, role: string, eid: string): string {
  return `end:${cid}:${role}:${eid}`;
}

function announcementPrefix(aid: string): string {
  return `url:${aid}:`;
}

function mailboxPrefix(pre: string, topic: string): string {
  return `mbx:${pre}:${normalizeTopic(topic)}:`;
}

/** An event's parts as they come back off a scan, before being reassembled. */
interface EventParts {
  sn: string;
  digest: string;
  body?: string;
  dt?: string;
  sigs: string[];
  wigs: string[];
}

function assign(parts: EventParts, part: string, value: string): void {
  switch (part) {
    case Part.body:
      parts.body = value;
      break;
    case Part.dt:
      parts.dt = value;
      break;
    case Part.sig:
      parts.sigs.push(value);
      break;
    case Part.wig:
      parts.wigs.push(value);
      break;
  }
}

async function reassemble(parts: EventParts): Promise<KeyEventMessage | null> {
  if (parts.body === undefined) {
    return null;
  }

  const message = await readMessage(parts.body);
  if (message?.kind !== "key-event") {
    return null;
  }

  return {
    ...message,
    signatures: parts.sigs,
    witnessSignatures: parts.wigs,
    sourceSeals: [],
    firstSeen: { ordinal: Number.parseInt(parts.sn, 16), timestamp: keriTimestamp(new Date(parts.dt ?? 0)) },
  };
}

function encodeMessage(message: KeriMessage): string {
  return decodeUtf8(encode([message]));
}

async function readMessage(value: string): Promise<KeriMessage | undefined> {
  const { value: message } = await parse(value).next();
  return message;
}

async function decodeMessage(value: string): Promise<KeriMessage> {
  const message = await readMessage(value);
  if (message === undefined) {
    throw new Error("Stored value is not a CESR message");
  }
  return message;
}

export class WitnessStorage {
  readonly #store: Store;

  constructor(store: Store) {
    this.#store = store;
  }

  /** False when another digest has already claimed the sequence number. The same digest can claim it again. */
  async claimSequenceNumber(aid: string, sn: string, digest: string): Promise<boolean> {
    const key = claimKey(aid, sn);
    return (await this.#store.create(key, digest)) || (await this.#store.get(key)) === digest;
  }

  /**
   * The body under its own digest, each signature under its own index, and the
   * first-seen stamp beside them — never one blob. Every write is therefore an
   * idempotent put at a key nothing else claims, so re-receipting an event or
   * two witnesses reporting at once cannot lose anything: there is no state to
   * read, modify and write back.
   */
  async saveEvent(message: KeyEventMessage, firstSeen: Date): Promise<void> {
    const { i, s, d } = message.body;
    const prefix = eventPrefix(i, s, d);

    // Disjoint keys, none of them read-modify-write, and no reader may scan a
    // prefix while it is being written — so the order these land in is nobody's
    // business, and serializing them would cost a round trip apiece.
    await Promise.all([
      this.#store.put(`${prefix}${Part.body}`, decodeUtf8(message.raw)),
      // First seen has to mean first: a replayed receipt of an event already
      // held would otherwise stamp it again and walk the time forward. Losing
      // that race is the correct outcome, so the result is not worth checking.
      this.#store.create(`${prefix}${Part.dt}`, firstSeen.toISOString()),
      ...this.#putSignatures(`${prefix}${Part.sig}`, message.signatures),
      ...this.#putSignatures(`${prefix}${Part.wig}`, message.witnessSignatures),
    ]);
  }

  /**
   * Keyed by the index the signature itself carries, never by its position in
   * the message. A receipt may carry any subset in any order, so a position
   * would let a later partial set overwrite a different signer's signature.
   */
  #putSignatures(prefix: string, sigs: readonly string[]): Promise<void>[] {
    return sigs.map((sig) => this.#store.put(`${prefix}:${index(decodePrimitive(indexedSignatures, sig).index)}`, sig));
  }

  /** In order, one for each sequence number, since `claimSequenceNumber` lets only one digest have it. */
  async *getKeyEvents(aid: string): AsyncGenerator<KeyEventMessage> {
    for await (const parts of this.#scanEvents(aid)) {
      const message = await reassemble(parts);
      if (message) {
        yield message;
      }
    }
  }

  /** Groups a scan into one `EventParts` per (sn, digest), in key order. */
  async *#scanEvents(aid: string): AsyncGenerator<EventParts> {
    const prefix = kelPrefix(aid);
    let current: EventParts | null = null;

    for await (const entry of this.#store.scan(prefix)) {
      const [sn, digest, part] = entry.key.slice(prefix.length).split(":");
      if (sn === undefined || digest === undefined || part === undefined) {
        continue;
      }

      if (current !== null && (current.sn !== sn || current.digest !== digest)) {
        yield current;
        current = null;
      }
      current ??= { sn, digest, sigs: [], wigs: [] };

      assign(current, part, entry.value);
    }

    if (current !== null) {
      yield current;
    }
  }

  /**
   * A `rpy` supersedes by `dt`, and `kli ends add` stamps a fresh one per run.
   * The key is the (cid, role, eid) identity rather than the SAID, so a
   * re-registration replaces its predecessor instead of accumulating beside it.
   */
  async putRole(message: ReplyMessage): Promise<void> {
    const { cid, role, eid } = message.body.a as { cid: string; role: string; eid: string };
    await this.#store.put(roleKey(cid, role, eid), encodeMessage(message));
  }

  async getRole(cid: string, role: string, eid: string): Promise<ReplyMessage | null> {
    const value = await this.#store.get(roleKey(cid, role, eid));
    const message = value === null ? null : await decodeMessage(value);
    return message?.kind === "reply" ? message : null;
  }

  /**
   * When the witness first announced the URL it has now. Going back to an earlier URL is a new
   * announcement, since the newest one is the one that counts. Workers that start at once all get
   * the time of whoever claims the slot.
   */
  async announce(aid: string, url: string | null): Promise<Date> {
    const prefix = announcementPrefix(aid);

    for (let attempt = 0; attempt < ORDINAL_ATTEMPTS; attempt++) {
      const tail = await this.#store.last(prefix);
      const value = tail === null ? null : await this.#store.get(tail);
      const latest = value === null ? null : (JSON.parse(value) as { url: string | null; timestamp: string });
      if (latest?.url === url) {
        return new Date(latest.timestamp);
      }

      const timestamp = new Date();
      const next = tail === null ? 0 : readOrdinal(tail, prefix) + 1;
      if (await this.#store.create(`${prefix}${ordinal(next)}`, JSON.stringify({ url, timestamp }))) {
        return timestamp;
      }
    }

    throw new Error(`Could not store the URL of ${aid} after ${ORDINAL_ATTEMPTS} attempts`);
  }

  /**
   * The ordinal is read from the tail and written one past it, which two
   * concurrent deposits would both resolve to the same value, so the slot is
   * claimed rather than written and a loss moves up to the next one. On a store
   * with one writer the first attempt always wins and this is a plain insert.
   */
  async saveMailboxEntry(pre: string, topic: string, message: KeriMessage): Promise<void> {
    const prefix = mailboxPrefix(pre, topic);
    const value = encodeMessage(message);
    const tail = await this.#store.last(prefix);
    let next = tail === null ? 0 : readOrdinal(tail, prefix) + 1;

    for (let attempt = 0; attempt < ORDINAL_ATTEMPTS; attempt++) {
      if (await this.#store.create(`${prefix}${ordinal(next)}`, value)) {
        await this.#prune(prefix, next);
        return;
      }
      next++;
    }

    throw new Error(`Could not claim a mailbox ordinal for ${pre} after ${ORDINAL_ATTEMPTS} attempts`);
  }

  // `offset` is the inclusive start ordinal — KERIpy's poller sends
  // lastSeenId + 1 and expects that entry to be the first one back.
  async *getMailboxEntries(pre: string, topic: string, offset: number): AsyncGenerator<MailboxEntry> {
    const prefix = mailboxPrefix(pre, topic);
    for await (const entry of this.#store.scan(prefix, { start: `${prefix}${ordinal(offset)}` })) {
      yield { id: readOrdinal(entry.key, prefix), message: await decodeMessage(entry.value) };
    }
  }

  /**
   * Nothing acknowledges a mailbox entry — the cursor lives on the client — so
   * without a cap a mailbox grows forever.
   *
   * The newest entry is never pruned: the next ordinal is derived from the
   * surviving tail, so emptying a (pre, topic) would restart the sequence at 0
   * and silently invalidate every client cursor pointing past it.
   */
  async #prune(prefix: string, latest: number): Promise<void> {
    const cutoff = latest - MAILBOX_RETENTION;
    if (cutoff < 0) {
      return;
    }

    // Collected before deleting: `scan` may not be read while the same keys are
    // being written, and an adapter is free to back it with a live cursor.
    const stale: string[] = [];
    for await (const entry of this.#store.scan(prefix, { limit: PRUNE_BATCH })) {
      if (readOrdinal(entry.key, prefix) > cutoff) {
        break;
      }
      stale.push(entry.key);
    }

    await Promise.all(stale.map((key) => this.#store.delete(key)));
  }
}
