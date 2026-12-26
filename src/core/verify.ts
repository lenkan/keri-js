import {
  copyIssuance,
  Issuance,
  loadIssuance,
  loadRegistry,
  loadRevocation,
  Registry,
  readEdges,
} from "./credentials/main.ts";
import {
  before,
  copyIdentifier,
  findAnchoredLogs,
  getStanding,
  Identifier,
  isPending,
  join,
  type PendingEvent,
  propose,
  reopen,
  type SignedMessage,
  settle,
  verifyMessage,
} from "./identifiers/main.ts";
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
  signedBody,
  type UnknownMessage,
} from "./messages/main.ts";

/** A credential is issued by event 0 of its log */
const REVOCATION_SEQUENCE = 1;

export interface Verification {
  readonly identifiers: ReadonlyMap<string, Identifier>;
  /** Valid events that still lack something. `identifiers` has the ones before them, if they are complete. */
  readonly pending: ReadonlyMap<string, PendingEvent>;
  readonly registries: ReadonlyMap<string, Registry>;
  /** By the SAID of the credential. Not one that its issuer has revoked in a log without the revocation itself. */
  readonly issuances: ReadonlyMap<string, Issuance>;
  /** Signed by a sender that is in `identifiers`. Only those that are new in this call. */
  readonly messages: readonly SignedMessage[];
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
  readonly kind: "stream" | "malformed" | "identifier" | "registry" | "issuance" | "message";
  /** The `id` of the identifier or registry, or the SAID of the credential or message, when it is known */
  readonly subject: string | null;
  /** For people to read. The text can change. */
  readonly detail: string;
}

/** A stream, or a list of what `encode` takes */
export type VerifyInput = ParseInput | readonly Encodable[];

/** An earlier result, or a list of what is in one */
export type VerifyKnown = Verification | readonly KnownItem[];

type KnownItem = Identifier | PendingEvent | Registry | Issuance;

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
  readonly pending = new Map<string, PendingEvent>();
  readonly registries = new Map<string, Registry>();
  readonly issuances = new Map<string, Issuance>();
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
    for (const issuance of result.issuances.values()) {
      this.#add(issuance);
    }
    for (const reference of result.referenced) {
      this.referenced.add(reference);
    }
  }

  #add(item: KnownItem): void {
    if (item instanceof Identifier) {
      keep(this.identifiers, item.id, copyIdentifier(item));
    } else if (isPending(item)) {
      keep(this.pending, item.id, item);
    } else if (item instanceof Registry) {
      keep(this.registries, item.id, item);
    } else if (item instanceof Issuance) {
      keep(this.issuances, item.credential.said, copyIssuance(item));
    } else {
      throw new TypeError("Not an identifier, pending event, registry or issuance made by keri");
    }
  }
}

class Run {
  readonly #known: Known;
  readonly #identifiers: Map<string, Identifier>;
  readonly #pending: Map<string, PendingEvent>;
  readonly #registries: Map<string, Registry>;
  readonly #issuances: Map<string, Issuance>;
  readonly #messages: SignedMessage[] = [];
  readonly #referenced: Set<string>;
  readonly #problems: Problem[] = [];

  readonly #keyEvents = new Map<string, KeyEventMessage[]>();
  readonly #receipts = new Map<string, ReceiptMessage[]>();
  readonly #inceptions = new Map<string, RegistryMessage>();
  /** Issuances and revocations, by the SAID of the credential */
  readonly #transactions = new Map<string, RegistryMessage[]>();
  readonly #credentials = new Map<string, CredentialMessage>();
  readonly #routed: RoutedMessage[] = [];
  readonly #loaded = new Set<string>();

  constructor(known: Known, received: readonly KeriMessage[]) {
    this.#known = known;
    this.#identifiers = new Map(known.identifiers);
    this.#pending = new Map(known.pending);
    this.#registries = new Map(known.registries);
    this.#issuances = new Map(known.issuances);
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
    for (const said of new Set([...this.#credentials.keys(), ...this.#transactions.keys()])) {
      this.#loadIssuance(said);
    }
    this.#dropRevoked();
    for (const message of this.#routed) {
      this.#verifyMessage(message);
    }

    return {
      identifiers: this.#identifiers,
      pending: this.#pending,
      registries: this.#registries,
      issuances: this.#issuances,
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
      ...changedIn(this.#issuances, known.issuances),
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
          keep(this.#credentials, body.d, message);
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

    let joined: PendingEvent;
    try {
      joined = join(identifier, pending);
    } catch (error) {
      this.#pending.delete(id);
      this.#report("identifier", id, error);
      return;
    }

    const settled = settle(joined);
    if (settled.identifier && fingerprint(settled.identifier) !== fingerprint(identifier)) {
      this.#identifiers.set(id, settled.identifier);
    }
    if (!settled.pending) {
      this.#pending.delete(id);
    } else if (fingerprint(settled.pending) !== fingerprint(pending)) {
      this.#pending.set(id, settled.pending);
    }
  }

  #loadIdentifier(id: string): Identifier | null {
    if (this.#loaded.has(id)) {
      return this.#identifiers.get(id) ?? null;
    }
    this.#loaded.add(id);

    // What is pending has all the events of the identifier, since they are reconciled
    const before = this.#pending.get(id) ?? this.#identifiers.get(id) ?? null;
    let current: PendingEvent | null = before instanceof Identifier ? reopen(before) : before;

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
        if (!current) {
          throw new Error(`The receipt is for ${signedBody(receipt).d}, and there is no log`);
        }
        current = current.attach(receipt);
      } catch (error) {
        this.#report("identifier", id, error);
      }
    }

    if (current && !current.complete && current.state.delegator) {
      const delegator = this.#loadIdentifier(current.state.delegator);
      if (delegator?.state.doNotDelegate) {
        // Not when both are only known, or one such log would be a problem in every later call
        if (this.#keyEvents.has(id) || this.#keyEvents.has(delegator.id)) {
          this.#report("identifier", id, `Its delegator ${delegator.id} does not delegate`);
        }
      } else if (delegator) {
        try {
          current = current.anchor(delegator);
        } catch {
          // Stays pending, which says what is missing.
        }
      }
    }

    if (current && before && fingerprint(current) !== fingerprint(before)) {
      this.#identifiers.delete(id);
      this.#pending.delete(id);
    }

    if (current && !this.#identifiers.has(id) && !this.#pending.has(id)) {
      const { identifier, pending } = settle(current);
      if (identifier) {
        this.#identifiers.set(id, identifier);
      }
      if (pending) {
        this.#pending.set(id, pending);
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
      this.#registries.set(id, loadRegistry(inception, issuer));
    } catch (error) {
      this.#report("registry", id, error);
    }
  }

  #loadIssuance(said: string): void {
    const transactions = this.#transactions.get(said) ?? [];
    const issuances = transactions.filter((event) => signedBody(event).t === "iss");
    const revocations = transactions.filter((event) => signedBody(event).t === "rev");
    let issuance = this.#issuances.get(said);

    try {
      if (!issuance) {
        const credential = this.#credentials.get(said);
        if (!credential) {
          throw new Error("The credential is not in the input");
        }
        const { ri } = signedBody(credential);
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
        issuance = loadFirst(issuances, (event) => loadIssuance(credential, event, registry, issuer));
        this.#issuances.set(said, issuance);
      }

      if (revocations.length > 0 && issuance.status === "issued") {
        const current = issuance;
        const issuer = this.#issuer(current.credential.issuer);
        this.#issuances.set(
          said,
          loadFirst(revocations, (event) => loadRevocation(current, event, issuer)),
        );
      }
    } catch (error) {
      this.#report("issuance", said, error);
    }
  }

  /**
   * The log of the issuer can say that a credential is revoked when the revocation itself was left out. Also for what
   * is known, since the log can be newer.
   */
  #dropRevoked(): void {
    const revoked = new Map<string, Set<unknown>>();

    for (const [said, { credential, status }] of this.#issuances) {
      const issuer = this.#identifiers.get(credential.issuer);
      if (status === "revoked" || !issuer) {
        continue;
      }

      const anchored = revoked.get(issuer.id) ?? findAnchoredLogs(issuer, REVOCATION_SEQUENCE);
      revoked.set(issuer.id, anchored);
      if (anchored.has(said)) {
        this.#issuances.delete(said);
        this.#report("issuance", said, `${issuer.id} has revoked it, and the revocation is not in the input`);
      }
    }
  }

  #issuer(id: string): Identifier {
    const issuer = this.#identifiers.get(id);
    if (!issuer) {
      throw new Error(`The log of issuer ${id} is not known`);
    }
    return issuer;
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
function next(current: PendingEvent | null, event: KeyEventMessage): PendingEvent {
  const { d } = signedBody(event);
  const sequence = sequenceNumber(event);
  const existing = current && sequence <= current.state.sequence ? current.messages[sequence] : undefined;

  if (!current || !existing) {
    return propose(event, current);
  }
  if (signedBody(existing).d === d) {
    return current.attach(event);
  }

  const candidate = propose(event, before(current, sequence));
  if (getStanding(candidate, sequence) > getStanding(current, sequence)) {
    return candidate;
  }
  throw new Error(`Event ${d} disagrees with ${signedBody(existing).d}, which came first`);
}

/** Changes with every event, signature, receipt and anchor, and when a pending event is replaced */
function fingerprint(identifier: Identifier | PendingEvent): string {
  return identifier.messages
    .map(
      (message) =>
        `${signedBody(message).d}:${message.signatures.length}:${message.witnessSignatures.length}:${message.sourceSeals.length}`,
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
