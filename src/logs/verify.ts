import {
  bodyOf,
  type CredentialMessage,
  type Encodable,
  type KeriMessage,
  type KeyEventMessage,
  type ParseInput,
  parse,
  type ReceiptMessage,
  type RegistryMessage,
  type RoutedMessage,
  type UnknownMessage,
} from "../events/main.ts";
import { isKelEventType } from "../key-events/main.ts";
import { isTelEventType } from "../registries/main.ts";
import {
  before,
  isLog,
  isPending,
  type KeyEventLog,
  type PendingEvent,
  propose,
  settle,
  standingOf,
} from "./key-event-log.ts";
import { type SignedMessage, verifyMessage } from "./routed-message.ts";
import {
  edgesOf,
  type Issuance,
  isIssuance,
  isRegistry,
  loadIssuance,
  loadRegistry,
  loadRevocation,
  type Registry,
} from "./transaction-log.ts";

export interface Verification {
  readonly logs: ReadonlyMap<string, KeyEventLog>;
  /** Logs with valid events that still lack something. `logs` has the part before them, if there is one. */
  readonly pending: ReadonlyMap<string, PendingEvent>;
  readonly registries: ReadonlyMap<string, Registry>;
  /** By the SAID of the credential */
  readonly issuances: ReadonlyMap<string, Issuance>;
  /** Signed by a sender that is in `logs`. Only those that are new in this call. */
  readonly messages: readonly SignedMessage[];
  /**
   * Every identifier, registry and credential that the input mentions, whether it was there or not. For a
   * caller that cannot hold everything: load these, and verify again. Load all of them and not only what is
   * missing, since a sender can leave out a revocation, and then nothing looks missing.
   */
  readonly referenced: readonly string[];
  readonly problems: readonly string[];
}

export type VerifyInput = ParseInput | Encodable | Verification;

/**
 * Where two items disagree, the first one wins, so put what is known before what is received. A pending event
 * gives way to one that has come further: a complete one, or a signed one when it is not signed.
 *
 * Logs and earlier results are verified already, so they are not verified again. A log that did not change
 * is the same object in the result.
 */
export async function verify(input: readonly VerifyInput[]): Promise<Verification> {
  if (!Array.isArray(input)) {
    throw new TypeError("verify takes a list, such as verify([stream])");
  }

  const known = new Known();
  const received: KeriMessage[] = [];
  const unreadable: string[] = [];

  for (const item of input) {
    if (!isInput(item)) {
      throw new TypeError(
        `verify takes streams, bytes, messages, logs and results, and not ${Object.prototype.toString.call(item)}`,
      );
    }

    if (isStream(item)) {
      try {
        for await (const message of parse(item)) {
          received.push(message);
        }
      } catch (error) {
        unreadable.push(`The rest of a stream cannot be read: ${describe(error)}`);
      }
    } else if ("referenced" in item) {
      known.addResult(item);
    } else if (isLog(item) || isPending(item) || isRegistry(item) || isIssuance(item)) {
      known.add(item);
    } else if ("messages" in item) {
      received.push(...item.messages);
    } else {
      received.push(item);
    }
  }

  const verified = new Run(known, received).run();
  return { ...verified, problems: [...unreadable, ...verified.problems] };
}

class Known {
  readonly logs = new Map<string, KeyEventLog>();
  readonly pending = new Map<string, PendingEvent>();
  readonly registries = new Map<string, Registry>();
  readonly issuances = new Map<string, Issuance>();
  readonly referenced = new Set<string>();

  addResult(result: Verification): void {
    for (const log of result.logs.values()) this.add(log);
    for (const pending of result.pending.values()) this.add(pending);
    for (const registry of result.registries.values()) this.add(registry);
    for (const issuance of result.issuances.values()) this.add(issuance);
    for (const reference of result.referenced) this.referenced.add(reference);
  }

  add(item: KeyEventLog | PendingEvent | Registry | Issuance): void {
    if (isLog(item)) {
      keep(this.logs, item.identifier, item);
    } else if (isPending(item)) {
      keep(this.pending, item.identifier, item);
    } else if (isRegistry(item)) {
      keep(this.registries, item.identifier, item);
    } else if (isIssuance(item)) {
      keep(this.issuances, item.credential.said, item);
    } else {
      throw new TypeError("Not a log, pending event, registry or issuance made by keri");
    }
  }
}

class Run {
  readonly #known: Known;
  readonly #logs: Map<string, KeyEventLog>;
  readonly #pending: Map<string, PendingEvent>;
  readonly #registries: Map<string, Registry>;
  readonly #issuances: Map<string, Issuance>;
  readonly #messages: SignedMessage[] = [];
  readonly #referenced: Set<string>;
  readonly #problems: string[] = [];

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
      logs: this.#logs,
      pending: this.#pending,
      registries: this.#registries,
      issuances: this.#issuances,
      messages: this.#messages,
      referenced: [...this.#referenced],
      problems: this.#problems,
    };
  }

  #sort(message: KeriMessage): void {
    try {
      switch (message.kind) {
        case "key-event": {
          const body = bodyOf(message);
          this.#refer(body.i, "di" in body ? body.di : undefined);
          add(this.#keyEvents, body.i, message);
          break;
        }
        case "receipt": {
          const { i } = bodyOf(message);
          this.#refer(i);
          add(this.#receipts, i, message);
          break;
        }
        case "registry": {
          const body = bodyOf(message);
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
          const body = bodyOf(message);
          this.#refer(body.d, body.i, body.ri, ...Object.values(edgesOf(body)));
          keep(this.#credentials, body.d, message);
          break;
        }
        case "query":
        case "reply":
        case "exchange":
          this.#refer(senderOf(message));
          this.#routed.push(message);
          for (const embed of Object.values(message.embeds)) {
            this.#sort(embed);
          }
          break;
        case "unknown":
          if (isMalformed(message)) {
            this.#problems.push(`Malformed message ${String(message.body.d)}: ${message.problem}`);
          }
          break;
      }
    } catch (error) {
      this.#problems.push(`Malformed ${message.kind} message: ${describe(error)}`);
    }
  }

  #refer(...references: (string | null | undefined)[]): void {
    for (const reference of references) {
      if (reference) {
        this.#referenced.add(reference);
      }
    }
  }

  #loadLog(identifier: string): KeyEventLog | null {
    if (this.#loaded.has(identifier)) {
      return this.#logs.get(identifier) ?? null;
    }
    this.#loaded.add(identifier);

    const before = this.#known.pending.get(identifier) ?? this.#known.logs.get(identifier) ?? null;
    let current: KeyEventLog | PendingEvent | null = before;

    const events = (this.#keyEvents.get(identifier) ?? []).toSorted((a, b) => sequenceOf(a) - sequenceOf(b));
    for (const event of events) {
      try {
        current = next(current, event);
      } catch (error) {
        this.#problems.push(`Identifier ${identifier}: ${describe(error)}`);
      }
    }

    for (const receipt of this.#receipts.get(identifier) ?? []) {
      try {
        if (!current) {
          throw new Error(`The receipt is for ${bodyOf(receipt).d}, and there is no log`);
        }
        current = current.addReceipt(receipt);
      } catch (error) {
        this.#problems.push(`Identifier ${identifier}: ${describe(error)}`);
      }
    }

    const delegator = current?.state.delegator;
    if (current && isPending(current) && !current.complete && delegator) {
      const log = this.#loadLog(delegator);
      if (log?.state.doNotDelegate) {
        this.#problems.push(`Identifier ${identifier}: ${delegator} does not delegate`);
      } else if (log) {
        try {
          current = current.addAnchor(log);
        } catch {
          // Stays pending, which says what is missing.
        }
      }
    }

    if (current && before && evidenceOf(current) !== evidenceOf(before)) {
      this.#logs.delete(identifier);
      this.#pending.delete(identifier);
    }

    if (current && !this.#logs.has(identifier) && !this.#pending.has(identifier)) {
      const { log, pending } = isPending(current) ? settle(current) : { log: current, pending: null };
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
      const body = bodyOf(inception);
      const issuer = "ii" in body ? this.#logs.get(body.ii) : undefined;
      if (!issuer) {
        throw new Error(`The log of its issuer is not known`);
      }
      this.#registries.set(identifier, loadRegistry(inception, issuer));
    } catch (error) {
      this.#problems.push(`Registry ${identifier}: ${describe(error)}`);
    }
  }

  #loadIssuance(said: string): void {
    const transactions = this.#transactions.get(said) ?? [];
    const revocation = transactions.find((event) => bodyOf(event).t === "rev");
    let issuance = this.#issuances.get(said);

    try {
      if (!issuance) {
        const credential = this.#credentials.get(said);
        const iss = transactions.find((event) => bodyOf(event).t === "iss");
        if (!credential) {
          throw new Error("The credential is not in the input");
        }
        const { ri } = bodyOf(credential);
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
      this.#problems.push(`Credential ${said}: ${describe(error)}`);
    }
  }

  #issuer(identifier: string): KeyEventLog {
    const log = this.#logs.get(identifier);
    if (!log) {
      throw new Error(`The log of issuer ${identifier} is not known`);
    }
    return log;
  }

  #verifyMessage(message: RoutedMessage): void {
    let said: unknown;
    try {
      said = bodyOf(message).d;
      if (this.#messages.some((signed) => signed.said === said)) {
        return;
      }

      const sender = senderOf(message);
      const log = sender && this.#logs.get(sender);
      if (!log) {
        throw new Error(`The log of its sender ${sender ?? ""} is not known`);
      }
      this.#messages.push(verifyMessage(message, log));
    } catch (error) {
      this.#problems.push(`Message ${String(said)}: ${describe(error)}`);
    }
  }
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
function next(current: KeyEventLog | PendingEvent | null, event: KeyEventMessage): KeyEventLog | PendingEvent {
  const { d } = bodyOf(event);
  const sequence = sequenceOf(event);
  const existing = current && sequence <= current.state.sequence ? current.messages[sequence] : undefined;

  if (!current || !existing) {
    return propose(event, current);
  }
  if (bodyOf(existing).d === d) {
    return current.merge(event);
  }

  const candidate = propose(event, before(current, sequence));
  if (standingOf(candidate, sequence) > standingOf(current, sequence)) {
    return candidate;
  }
  throw new Error(`Event ${d} disagrees with ${bodyOf(existing).d}, which came first`);
}

/** Changes with every event, signature, receipt and anchor, and when a pending event is replaced */
function evidenceOf(log: KeyEventLog | PendingEvent): string {
  return log.messages
    .map(
      (message) =>
        `${bodyOf(message).d}:${message.signatures.length}:${message.witnessSignatures.length}:${message.sourceSeals.length}`,
    )
    .join(",");
}

/** Who a routed message says it is from. KERIpy leaves the sender out of a v1 reply, and the signer says it. */
function senderOf(message: RoutedMessage): string | null {
  const body = bodyOf(message);
  if ("i" in body && typeof body.i === "string" && body.i !== "") {
    return body.i;
  }
  return message.endorsements[0]?.i ?? message.couples[0]?.publicKey ?? null;
}

function sequenceOf(event: KeyEventMessage): number {
  return Number.parseInt(bodyOf(event).s, 16);
}

function isMalformed({ body }: UnknownMessage): boolean {
  return isKelEventType(body.t) || isTelEventType(body.t) || (typeof body.v === "string" && body.v.startsWith("ACDC"));
}

function add<T>(map: Map<string, T[]>, key: string, value: T): void {
  map.set(key, [...(map.get(key) ?? []), value]);
}

function keep<T>(map: Map<string, T>, key: string, value: T): void {
  if (!map.has(key)) {
    map.set(key, value);
  }
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
