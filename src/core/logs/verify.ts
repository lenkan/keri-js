import {
  type CredentialMessage,
  type Encodable,
  isMessageType,
  type KeriMessage,
  type KeyEventMessage,
  type ParseInput,
  parse,
  type ReceiptMessage,
  type RegistryMessage,
  type RoutedMessage,
  readEdges,
  signedBody,
  type UnknownMessage,
} from "../messages/main.ts";
import { Credential, copyCredential, findRevoked, loadCredential, loadRevocation } from "./credential.ts";
import { Identifier } from "./identifier.ts";
import { getEntries, KeyEvent } from "./key-event.ts";
import {
  attachMessage,
  combine,
  type Entries,
  findMissing,
  getLog,
  isComplete,
  lastEntry,
  propose,
  tryAnchor,
} from "./key-event-log.ts";
import { loadRegistry, Registry } from "./registry.ts";
import { type RoutedEvent, verifyMessage } from "./routed-event.ts";

export interface Verification {
  readonly identifiers: ReadonlyMap<string, Identifier>;
  /** Valid events that still lack something. `identifiers` has the ones before them, if they are complete. */
  readonly pending: ReadonlyMap<string, KeyEvent>;
  readonly registries: ReadonlyMap<string, Registry>;
  /** By the SAID of the credential */
  readonly credentials: ReadonlyMap<string, Credential>;
  /** Signed by a sender that is in `identifiers`. Only those that are new in this call. */
  readonly messages: readonly RoutedEvent[];
  /**
   * Every identifier, registry and credential that the input mentions, whether it was there or not. For a
   * caller that cannot hold everything: load these, and verify again. Load all of them and not only what is
   * missing, since a sender can leave out a revocation, and then nothing looks missing.
   */
  readonly referenced: readonly string[];
  /**
   * The identifiers, registries and credentials that are not as they were in what was given, or were not there.
   * These are what to store.
   */
  readonly changed: ReadonlySet<string>;
  readonly problems: readonly Problem[];
}

/** Something in the input that did not verify. More kinds may come. */
export interface Problem {
  /** `stream` when the rest of one cannot be read, and `malformed` when a message is not what it says it is */
  readonly kind: "stream" | "malformed" | "identifier" | "registry" | "credential" | "message";
  /** The `id` of the identifier or registry, or the SAID of the credential or message, when it is known */
  readonly subject: string | null;
  /** For people to read. The text can change. */
  readonly detail: string;
}

/** A stream, or a list of what `encode` takes */
export type VerifyInput = ParseInput | readonly Encodable[];

/** An earlier result, or a list of what is in one */
export type VerifyKnown = Verification | readonly KnownItem[];

type KnownItem = Identifier | KeyEvent | Registry | Credential;

/**
 * Verifies all of `input`, also an identifier that is in it. Only what is `known` is taken as verified already, and
 * it wins over the input. Without it, a sender can leave out a revocation that you have seen before.
 *
 * Where two in the input disagree the first one wins, and so does the first of two that are known. A pending event
 * gives way to one that has come further: a complete one, or a signed one when it is not signed.
 */
export async function verify(input: VerifyInput, known: VerifyKnown = []): Promise<Verification> {
  // Before the first await, so that what is committed while a stream is read does not get in
  const start = new Known(known);

  const received: KeriMessage[] = [];
  const unreadable: Problem[] = [];

  if (isStream(input)) {
    try {
      for await (const message of parse(input)) {
        received.push(message);
      }
    } catch (error) {
      const detail = `The rest of the stream cannot be read: ${describe(error)}`;
      unreadable.push({ kind: "stream", subject: null, detail });
    }
  } else {
    received.push(...readList(input));
  }

  const verified = new Run(start, received).run();
  return { ...verified, problems: [...unreadable, ...verified.problems] };
}

class Known {
  readonly identifiers = new Map<string, Identifier>();
  readonly pending = new Map<string, KeyEvent>();
  readonly registries = new Map<string, Registry>();
  readonly credentials = new Map<string, Credential>();
  readonly referenced = new Set<string>();

  constructor(known: VerifyKnown) {
    if (isResult(known)) {
      this.#addResult(known);
    } else if (Array.isArray(known)) {
      for (const item of known) {
        this.#add(item);
      }
    } else {
      throw new TypeError(`Expected an earlier result as what is known, or a list, got ${typeName(known)}`);
    }
  }

  #addResult(result: Verification): void {
    for (const identifier of result.identifiers.values()) {
      this.#add(identifier);
    }
    for (const pending of result.pending.values()) {
      this.#add(pending);
    }
    for (const registry of result.registries.values()) {
      this.#add(registry);
    }
    for (const credential of result.credentials.values()) {
      this.#add(credential);
    }
    for (const reference of result.referenced) {
      this.referenced.add(reference);
    }
  }

  #add(item: KnownItem): void {
    if (item instanceof Identifier) {
      keep(this.identifiers, item.id, createIdentifier(getLog(item)));
    } else if (item instanceof KeyEvent) {
      keep(this.pending, item.id, new KeyEvent(getEntries(item)));
    } else if (item instanceof Registry) {
      keep(this.registries, item.id, item);
    } else if (item instanceof Credential) {
      keep(this.credentials, item.said, copyCredential(item));
    } else {
      throw new TypeError("Not an identifier, key event, registry or credential made by keri");
    }
  }
}

class Run {
  readonly #known: Known;
  readonly #identifiers: Map<string, Identifier>;
  readonly #pending: Map<string, KeyEvent>;
  readonly #registries: Map<string, Registry>;
  readonly #credentials: Map<string, Credential>;
  readonly #messages: RoutedEvent[] = [];
  readonly #referenced: Set<string>;
  readonly #problems: Problem[] = [];

  readonly #keyEvents = new Map<string, KeyEventMessage[]>();
  readonly #receipts = new Map<string, ReceiptMessage[]>();
  readonly #inceptions = new Map<string, RegistryMessage>();
  /** Issuances and revocations, by the SAID of the credential */
  readonly #transactions = new Map<string, RegistryMessage[]>();
  readonly #containers = new Map<string, CredentialMessage>();
  readonly #routed: RoutedMessage[] = [];
  readonly #loaded = new Set<string>();

  constructor(known: Known, received: readonly KeriMessage[]) {
    this.#known = known;
    this.#identifiers = new Map(known.identifiers);
    this.#pending = new Map(known.pending);
    this.#registries = new Map(known.registries);
    this.#credentials = new Map(known.credentials);
    this.#referenced = new Set(known.referenced);

    for (const message of received) {
      this.#sort(message);
    }
  }

  run(): Verification {
    for (const id of this.#pending.keys()) {
      this.#reconcile(id);
    }
    // Also what was pending, since its delegator can have anchored it by now
    for (const id of new Set([...this.#keyEvents.keys(), ...this.#receipts.keys(), ...this.#pending.keys()])) {
      this.#loadIdentifier(id);
    }
    for (const [id, inception] of this.#inceptions) {
      this.#loadRegistry(id, inception);
    }
    for (const said of new Set([...this.#containers.keys(), ...this.#transactions.keys()])) {
      this.#loadCredential(said);
    }
    this.#dropRevoked();
    for (const message of this.#routed) {
      this.#verifyMessage(message);
    }

    return {
      identifiers: this.#identifiers,
      pending: this.#pending,
      registries: this.#registries,
      credentials: this.#credentials,
      messages: this.#messages,
      referenced: [...this.#referenced],
      changed: this.#changed(),
      problems: this.#problems,
    };
  }

  #changed(): Set<string> {
    const known = this.#known;
    return new Set([
      ...changedIn(this.#identifiers, known.identifiers),
      ...changedIn(this.#pending, known.pending),
      ...changedIn(this.#registries, known.registries),
      ...changedIn(this.#credentials, known.credentials),
    ]);
  }

  #report(kind: Problem["kind"], subject: unknown, error: unknown): void {
    this.#problems.push({ kind, subject: typeof subject === "string" ? subject : null, detail: describe(error) });
  }

  #sort(message: KeriMessage): void {
    try {
      switch (message.kind) {
        case "key-event": {
          const body = signedBody(message);
          this.#refer(body.i, "di" in body ? body.di : undefined);
          add(this.#keyEvents, body.i, message);
          break;
        }
        case "receipt": {
          const { i } = signedBody(message);
          this.#refer(i);
          add(this.#receipts, i, message);
          break;
        }
        case "registry": {
          const body = signedBody(message);
          if (body.t === "vcp" && "ii" in body) {
            this.#refer(body.i, body.ii);
            keep(this.#inceptions, body.i, message);
          } else if ("ri" in body) {
            this.#refer(body.i, body.ri);
            add(this.#transactions, body.i, message);
          }
          break;
        }
        case "credential": {
          const body = signedBody(message);
          this.#refer(body.d, body.i, body.ri, ...Object.values(readEdges(body)));
          keep(this.#containers, body.d, message);
          break;
        }
        case "query":
        case "reply":
        case "exchange":
          this.#refer(claimedSender(message));
          this.#routed.push(message);
          for (const embed of message.kind === "exchange" ? Object.values(message.embeds) : []) {
            this.#sort(embed);
          }
          break;
        case "unknown":
          if (isMalformed(message)) {
            this.#report("malformed", claimedSaid(message), message.problem);
          }
          break;
      }
    } catch (error) {
      this.#report("malformed", claimedSaid(message), error);
    }
  }

  #refer(...references: (string | null | undefined)[]): void {
    for (const reference of references) {
      if (reference) {
        this.#referenced.add(reference);
      }
    }
  }

  /** A known identifier can have been committed to since the pending event next to it was made */
  #reconcile(id: string): void {
    const identifier = this.#identifiers.get(id);
    const pending = this.#pending.get(id);
    if (!identifier || !pending) {
      return;
    }

    const [log, entries] = [getLog(identifier), getEntries(pending)];
    let joined: Entries;
    try {
      joined = combine(log, entries);
    } catch (error) {
      this.#pending.delete(id);
      this.#report("identifier", id, error);
      return;
    }

    const complete = takeComplete(joined);
    if (fingerprint(complete) !== fingerprint(log)) {
      this.#identifiers.set(id, createIdentifier(complete));
    }
    if (complete.length === joined.length) {
      this.#pending.delete(id);
    } else if (fingerprint(joined) !== fingerprint(entries)) {
      this.#pending.set(id, new KeyEvent(joined));
    }
  }

  #loadIdentifier(id: string): Identifier | null {
    if (this.#loaded.has(id)) {
      return this.#identifiers.get(id) ?? null;
    }
    this.#loaded.add(id);

    const pending = this.#pending.get(id);
    const identifier = this.#identifiers.get(id);
    // What is pending has all the events of the identifier, since they are reconciled
    const before = pending ? getEntries(pending) : identifier ? getLog(identifier) : [];
    let current = before;

    const events = (this.#keyEvents.get(id) ?? []).toSorted((a, b) => sequenceNumber(a) - sequenceNumber(b));
    for (const event of events) {
      try {
        current = next(current, event);
      } catch (error) {
        this.#report("identifier", id, error);
      }
    }

    for (const receipt of this.#receipts.get(id) ?? []) {
      try {
        if (current.length === 0) {
          throw new Error(`The receipt is for ${signedBody(receipt).d}, and there is no log`);
        }
        current = attachMessage(current, receipt);
      } catch (error) {
        this.#report("identifier", id, error);
      }
    }

    if (current.length === 0) {
      return null;
    }

    const { state } = lastEntry(current);
    if (state.delegator && !current.every(isComplete)) {
      const delegator = this.#loadIdentifier(state.delegator);
      if (delegator?.state.doNotDelegate) {
        // Not when both are only known, or one such log would be a problem in every later call
        if (this.#keyEvents.has(id) || this.#keyEvents.has(delegator.id)) {
          this.#report("identifier", id, `Its delegator ${delegator.id} does not delegate`);
        }
      } else if (delegator) {
        current = tryAnchor(current, getLog(delegator));
      }
    }

    if (fingerprint(current) !== fingerprint(before)) {
      this.#identifiers.delete(id);
      this.#pending.delete(id);

      const complete = takeComplete(current);
      if (complete.length > 0) {
        this.#identifiers.set(id, createIdentifier(complete));
      }
      if (complete.length < current.length) {
        this.#pending.set(id, new KeyEvent(current));
      }
    }

    return this.#identifiers.get(id) ?? null;
  }

  #loadRegistry(id: string, inception: RegistryMessage): void {
    if (this.#registries.has(id)) {
      return;
    }

    try {
      const body = signedBody(inception);
      const issuer = "ii" in body ? this.#identifiers.get(body.ii) : undefined;
      if (!issuer) {
        throw new Error(`The log of its issuer is not known`);
      }
      this.#registries.set(id, loadRegistry(inception, getLog(issuer)));
    } catch (error) {
      this.#report("registry", id, error);
    }
  }

  #loadCredential(said: string): void {
    const transactions = this.#transactions.get(said) ?? [];
    const issuances = transactions.filter((event) => signedBody(event).t === "iss");
    const revocations = transactions.filter((event) => signedBody(event).t === "rev");
    let credential = this.#credentials.get(said);

    try {
      if (!credential) {
        const container = this.#containers.get(said);
        if (!container) {
          throw new Error("The credential is not in the input");
        }
        const { ri } = signedBody(container);
        if (ri === undefined) {
          throw new Error("It has no registry, so its status cannot be checked");
        }
        if (issuances.length === 0) {
          throw new Error("Its issuance is not in the input");
        }

        const registry = this.#registries.get(ri);
        if (!registry) {
          throw new Error(`Registry ${ri} is not known`);
        }

        const issuer = this.#issuer(registry.issuer);
        credential = loadFirst(issuances, (event) => loadCredential(container, event, issuer));
        this.#credentials.set(said, credential);
      }

      if (revocations.length > 0 && credential.status === "issued") {
        const current = credential;
        const issuer = this.#issuer(current.issuer);
        this.#credentials.set(
          said,
          loadFirst(revocations, (event) => loadRevocation(current, event, issuer)),
        );
      }
    } catch (error) {
      this.#report("credential", said, error);
    }
  }

  /** A sender can leave out a revocation, but not its anchor in the log of the issuer. */
  #dropRevoked(): void {
    const revoked = new Map<string, ReadonlySet<unknown>>();

    for (const [said, credential] of this.#credentials) {
      const issuer = this.#identifiers.get(credential.issuer);
      if (credential.status === "revoked" || !issuer) {
        continue;
      }

      const anchored = revoked.get(issuer.id) ?? findRevoked(getLog(issuer));
      revoked.set(issuer.id, anchored);
      if (anchored.has(said)) {
        this.#credentials.delete(said);
        this.#report("credential", said, `${issuer.id} has revoked it, and the revocation is not in the input`);
      }
    }
  }

  #issuer(id: string): Entries {
    const issuer = this.#identifiers.get(id);
    if (!issuer) {
      throw new Error(`The log of issuer ${id} is not known`);
    }
    return getLog(issuer);
  }

  #verifyMessage(message: RoutedMessage): void {
    const said = claimedSaid(message);
    try {
      if (this.#messages.some((signed) => signed.said === said)) {
        return;
      }

      const id = claimedSender(message);
      const sender = id && this.#identifiers.get(id);
      if (!sender) {
        throw new Error(`The log of its sender ${id ?? ""} is not known`);
      }
      this.#messages.push(verifyMessage(message, sender));
    } catch (error) {
      this.#report("message", said, error);
    }
  }
}

function readList(input: readonly Encodable[]): KeriMessage[] {
  if (!Array.isArray(input)) {
    throw new TypeError(`Expected a stream, or a list of messages and logs, got ${typeName(input)}`);
  }

  return input.flatMap((item: unknown) => {
    if (!isEncodable(item)) {
      throw new TypeError(
        `Expected a list of messages and logs, got ${typeName(item)} in it. A stream goes by itself, as in verify(stream, known)`,
      );
    }
    return "messages" in item ? item.messages : [item];
  });
}

function isStream(input: unknown): input is ParseInput {
  return (
    typeof input === "string" ||
    input instanceof Uint8Array ||
    input instanceof ArrayBuffer ||
    input instanceof ReadableStream ||
    (typeof input === "object" && input !== null && Symbol.asyncIterator in input)
  );
}

/** A result has `messages` too, but those are not all that is in it */
function isEncodable(item: unknown): item is Encodable {
  return (
    typeof item === "object" &&
    item !== null &&
    !isResult(item) &&
    ("messages" in item || ("kind" in item && typeof item.kind === "string"))
  );
}

function isResult(value: unknown): value is Verification {
  return typeof value === "object" && value !== null && "referenced" in value;
}

function typeName(value: unknown): string {
  return Object.prototype.toString.call(value);
}

/** First seen holds a sequence number only against an event that has come less far. */
function next(current: Entries, event: KeyEventMessage): Entries {
  const { d } = signedBody(event);
  const sequence = sequenceNumber(event);
  const existing = current.at(sequence);

  if (!existing) {
    return propose(current, event);
  }
  if (existing.body.d === d) {
    return attachMessage(current, event);
  }

  const candidate = propose(current.slice(0, sequence), event);
  if (getStanding(candidate, sequence) > getStanding(current, sequence)) {
    return candidate;
  }
  throw new Error(`Event ${d} disagrees with ${existing.body.d}, which came first`);
}

/** How far the event at `sequence` has come: 2 when it is complete, 1 when it is signed, 0 when it is not */
function getStanding(entries: Entries, sequence: number): number {
  const entry = entries[sequence];
  if (isComplete(entry)) {
    return 2;
  }
  return findMissing(entry).signatures.length === 0 ? 1 : 0;
}

/** The events before the first one that lacks something */
function takeComplete(entries: Entries): Entries {
  const incomplete = entries.findIndex((entry) => !isComplete(entry));
  return incomplete === -1 ? entries : entries.slice(0, incomplete);
}

function createIdentifier(entries: Entries): Identifier {
  return Identifier.from(new KeyEvent(entries));
}

/** Changes with every event, signature, receipt and anchor, and when a pending event is replaced */
function fingerprint(entries: Entries): string {
  return entries
    .map(
      ({ body, message }) =>
        `${body.d}:${message.signatures.length}:${message.witnessSignatures.length}:${message.sourceSeals.length}`,
    )
    .join(",");
}

/** Who a routed message says it is from. KERIpy leaves the sender out of a v1 reply, and the signer says it. */
function claimedSender(message: RoutedMessage): string | null {
  const body = signedBody(message);
  if ("i" in body && typeof body.i === "string" && body.i !== "") {
    return body.i;
  }
  return message.endorsements[0]?.id ?? message.nonTransferableSignatures[0]?.publicKey ?? null;
}

/** Null when the bytes are not a message of its kind, which only one written by hand can be */
function claimedSaid(message: KeriMessage): unknown {
  try {
    return signedBody(message).d;
  } catch {
    return null;
  }
}

function sequenceNumber(event: KeyEventMessage): number {
  return Number.parseInt(signedBody(event).s, 16);
}

function isMalformed({ body }: UnknownMessage): boolean {
  return isMessageType(body.t) || (typeof body.v === "string" && body.v.startsWith("ACDC"));
}

/**
 * The first event that loads. Registry events are not signed, so anyone can put one that is not anchored before the
 * real one, and it must not hide it. Throws why the first one failed when none loads.
 */
function loadFirst<T>(events: readonly RegistryMessage[], load: (event: RegistryMessage) => T): T {
  const failures: unknown[] = [];
  for (const event of events) {
    try {
      return load(event);
    } catch (error) {
      failures.push(error);
    }
  }
  throw failures[0];
}

function add<T>(map: Map<string, T[]>, key: string, value: T): void {
  map.set(key, [...(map.get(key) ?? []), value]);
}

function keep<T>(map: Map<string, T>, key: string, value: T): void {
  if (!map.has(key)) {
    map.set(key, value);
  }
}

function changedIn<T>(result: ReadonlyMap<string, T>, known: ReadonlyMap<string, T>): string[] {
  return [...result.keys()].filter((key) => result.get(key) !== known.get(key));
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
