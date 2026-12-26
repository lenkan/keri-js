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
} from "../events/main.ts";
import { readEdges } from "./credential.ts";
import {
  before,
  copyLog,
  getStanding,
  type Identifier,
  isLog,
  isPending,
  join,
  type PendingEvent,
  propose,
  reopen,
  settle,
} from "./identifier.ts";
import { copyIssuance, type Issuance, isIssuance, loadIssuance, loadRevocation } from "./issuance.ts";
import { isRegistry, loadRegistry, type Registry } from "./registry.ts";
import type { SignedMessage } from "./signed-message.ts";
import { verifyMessage } from "./verify-message.ts";

export interface Verification {
  readonly identifiers: ReadonlyMap<string, Identifier>;
  /** Logs with valid events that still lack something. `identifiers` has the part before them, if there is one. */
  readonly pending: ReadonlyMap<string, PendingEvent>;
  readonly registries: ReadonlyMap<string, Registry>;
  /** By the SAID of the credential */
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
   * The identifiers, registries and credentials that are not as they were in the logs and earlier results that
   * were given, or were not there. These are what to store.
   */
  readonly changed: ReadonlySet<string>;
  readonly problems: readonly Problem[];
}

/** Something in the input that did not verify. More kinds may come. */
export interface Problem {
  /** `stream` when the rest of one cannot be read, and `malformed` when a message is not what it says it is */
  readonly kind: "stream" | "malformed" | "identifier" | "registry" | "issuance" | "message";
  /** The identifier of the log or registry, or the SAID of the credential or message, when it is known */
  readonly subject: string | null;
  /** For people to read. The text can change. */
  readonly detail: string;
}

export type VerifyInput = ParseInput | Encodable | Verification;

/**
 * Logs and earlier results are known: they are verified already, and win over the streams and messages that
 * are received, wherever they are in the list. Where two that are known disagree the first one wins, and so
 * does the first of two that are received. A pending event gives way to one that has come further: a complete
 * one, or a signed one when it is not signed.
 */
export async function verify(input: readonly VerifyInput[]): Promise<Verification> {
  if (!Array.isArray(input)) {
    throw new TypeError("Expected a list, such as verify([stream])");
  }

  const known = new Known();
  const received: KeriMessage[] = [];
  const unreadable: Problem[] = [];

  for (const item of input) {
    if (!isInput(item)) {
      throw new TypeError(
        `Expected a list of streams, bytes, messages, logs and results, got ${Object.prototype.toString.call(item)}`,
      );
    }
  }

  // Before the first await, so that what is committed while a stream is read does not get in
  for (const item of input) {
    if (isStream(item)) {
      continue;
    }
    if (typeof item === "object" && "referenced" in item) {
      known.addResult(item);
    } else if (isKnown(item)) {
      known.add(item);
    }
  }

  for (const item of input) {
    if (isStream(item)) {
      try {
        for await (const message of parse(item)) {
          received.push(message);
        }
      } catch (error) {
        const detail = `The rest of a stream cannot be read: ${describe(error)}`;
        unreadable.push({ kind: "stream", subject: null, detail });
      }
    } else if (!("referenced" in item) && !isKnown(item)) {
      if ("messages" in item) {
        received.push(...item.messages);
      } else {
        received.push(item);
      }
    }
  }

  const verified = new Run(known, received).run();
  return { ...verified, problems: [...unreadable, ...verified.problems] };
}

class Known {
  readonly logs = new Map<string, Identifier>();
  readonly pending = new Map<string, PendingEvent>();
  readonly registries = new Map<string, Registry>();
  readonly issuances = new Map<string, Issuance>();
  readonly referenced = new Set<string>();

  addResult(result: Verification): void {
    for (const log of result.identifiers.values()) {
      this.add(log);
    }
    for (const pending of result.pending.values()) {
      this.add(pending);
    }
    for (const registry of result.registries.values()) {
      this.add(registry);
    }
    for (const issuance of result.issuances.values()) {
      this.add(issuance);
    }
    for (const reference of result.referenced) {
      this.referenced.add(reference);
    }
  }

  add(item: Identifier | PendingEvent | Registry | Issuance): void {
    if (isLog(item)) {
      keep(this.logs, item.id, copyLog(item));
    } else if (isPending(item)) {
      keep(this.pending, item.id, item);
    } else if (isRegistry(item)) {
      keep(this.registries, item.id, item);
    } else if (isIssuance(item)) {
      keep(this.issuances, item.credential.said, copyIssuance(item));
    } else {
      throw new TypeError("Not a log, pending event, registry or issuance made by keri");
    }
  }
}

class Run {
  readonly #known: Known;
  readonly #logs: Map<string, Identifier>;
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
    this.#logs = new Map(known.logs);
    this.#pending = new Map(known.pending);
    this.#registries = new Map(known.registries);
    this.#issuances = new Map(known.issuances);
    this.#referenced = new Set(known.referenced);

    for (const message of received) {
      this.#sort(message);
    }
  }

  run(): Verification {
    for (const identifier of this.#pending.keys()) {
      this.#reconcile(identifier);
    }
    for (const identifier of new Set([...this.#keyEvents.keys(), ...this.#receipts.keys()])) {
      this.#loadLog(identifier);
    }
    for (const [identifier, inception] of this.#inceptions) {
      this.#loadRegistry(identifier, inception);
    }
    for (const said of new Set([...this.#credentials.keys(), ...this.#transactions.keys()])) {
      this.#loadIssuance(said);
    }
    for (const message of this.#routed) {
      this.#verifyMessage(message);
    }

    return {
      identifiers: this.#logs,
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
      ...changedIn(this.#logs, known.logs),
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

  /** A known log can have been committed to since the pending event next to it was made */
  #reconcile(identifier: string): void {
    const log = this.#logs.get(identifier);
    const pending = this.#pending.get(identifier);
    if (!log || !pending) {
      return;
    }

    let joined: PendingEvent;
    try {
      joined = join(log, pending);
    } catch (error) {
      this.#pending.delete(identifier);
      this.#report("identifier", identifier, error);
      return;
    }

    const settled = settle(joined);
    if (settled.log && fingerprint(settled.log) !== fingerprint(log)) {
      this.#logs.set(identifier, settled.log);
    }
    if (!settled.pending) {
      this.#pending.delete(identifier);
    } else if (fingerprint(settled.pending) !== fingerprint(pending)) {
      this.#pending.set(identifier, settled.pending);
    }
  }

  #loadLog(identifier: string): Identifier | null {
    if (this.#loaded.has(identifier)) {
      return this.#logs.get(identifier) ?? null;
    }
    this.#loaded.add(identifier);

    // What is pending has all of the log, since they are reconciled
    const before = this.#pending.get(identifier) ?? this.#logs.get(identifier) ?? null;
    let current: PendingEvent | null = before && isLog(before) ? reopen(before) : before;

    const events = (this.#keyEvents.get(identifier) ?? []).toSorted((a, b) => sequenceNumber(a) - sequenceNumber(b));
    for (const event of events) {
      try {
        current = next(current, event);
      } catch (error) {
        this.#report("identifier", identifier, error);
      }
    }

    for (const receipt of this.#receipts.get(identifier) ?? []) {
      try {
        if (!current) {
          throw new Error(`The receipt is for ${signedBody(receipt).d}, and there is no log`);
        }
        current = current.attach(receipt);
      } catch (error) {
        this.#report("identifier", identifier, error);
      }
    }

    const delegator = current?.state.delegator;
    if (current && !current.complete && delegator) {
      const log = this.#loadLog(delegator);
      if (log?.state.doNotDelegate) {
        this.#report("identifier", identifier, `Its delegator ${delegator} does not delegate`);
      } else if (log) {
        try {
          current = current.anchor(log);
        } catch {
          // Stays pending, which says what is missing.
        }
      }
    }

    if (current && before && fingerprint(current) !== fingerprint(before)) {
      this.#logs.delete(identifier);
      this.#pending.delete(identifier);
    }

    if (current && !this.#logs.has(identifier) && !this.#pending.has(identifier)) {
      const { log, pending } = settle(current);
      if (log) {
        this.#logs.set(identifier, log);
      }
      if (pending) {
        this.#pending.set(identifier, pending);
      }
    }

    return this.#logs.get(identifier) ?? null;
  }

  #loadRegistry(identifier: string, inception: RegistryMessage): void {
    if (this.#registries.has(identifier)) {
      return;
    }

    try {
      const body = signedBody(inception);
      const issuer = "ii" in body ? this.#logs.get(body.ii) : undefined;
      if (!issuer) {
        throw new Error(`The log of its issuer is not known`);
      }
      this.#registries.set(identifier, loadRegistry(inception, issuer));
    } catch (error) {
      this.#report("registry", identifier, error);
    }
  }

  #loadIssuance(said: string): void {
    const transactions = this.#transactions.get(said) ?? [];
    const revocation = transactions.find((event) => signedBody(event).t === "rev");
    let issuance = this.#issuances.get(said);

    try {
      if (!issuance) {
        const credential = this.#credentials.get(said);
        const iss = transactions.find((event) => signedBody(event).t === "iss");
        if (!credential) {
          throw new Error("The credential is not in the input");
        }
        const { ri } = signedBody(credential);
        if (ri === undefined) {
          throw new Error("It has no registry, so its status cannot be checked");
        }
        if (!iss) {
          throw new Error("Its issuance is not in the input");
        }

        const registry = this.#registries.get(ri);
        if (!registry) {
          throw new Error(`Registry ${ri} is not known`);
        }

        issuance = loadIssuance(credential, iss, registry, this.#issuer(registry.issuer));
        this.#issuances.set(said, issuance);
      }

      if (revocation && issuance.status === "issued") {
        this.#issuances.set(said, loadRevocation(issuance, revocation, this.#issuer(issuance.credential.issuer)));
      }
    } catch (error) {
      this.#report("issuance", said, error);
    }
  }

  #issuer(identifier: string): Identifier {
    const log = this.#logs.get(identifier);
    if (!log) {
      throw new Error(`The log of issuer ${identifier} is not known`);
    }
    return log;
  }

  #verifyMessage(message: RoutedMessage): void {
    const said = claimedSaid(message);
    try {
      if (this.#messages.some((signed) => signed.said === said)) {
        return;
      }

      const sender = claimedSender(message);
      const log = sender && this.#logs.get(sender);
      if (!log) {
        throw new Error(`The log of its sender ${sender ?? ""} is not known`);
      }
      this.#messages.push(verifyMessage(message, log));
    } catch (error) {
      this.#report("message", said, error);
    }
  }
}

function isKnown(item: VerifyInput): item is Identifier | PendingEvent | Registry | Issuance {
  return typeof item === "object" && (isLog(item) || isPending(item) || isRegistry(item) || isIssuance(item));
}

function isStream(item: VerifyInput): item is ParseInput {
  return (
    typeof item === "string" ||
    item instanceof Uint8Array ||
    item instanceof ArrayBuffer ||
    item instanceof ReadableStream ||
    Symbol.asyncIterator in item
  );
}

function isInput(item: unknown): item is VerifyInput {
  if (typeof item === "string") {
    return true;
  }
  if (typeof item !== "object" || item === null) {
    return false;
  }
  return (
    isStream(item as VerifyInput) ||
    "referenced" in item ||
    "messages" in item ||
    ("kind" in item && typeof item.kind === "string")
  );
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
function fingerprint(log: Identifier | PendingEvent): string {
  return log.messages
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
