import * as Credentials from "../credentials/main.ts";
import {
  bodyOf,
  type CredentialMessage,
  type IssueEventBody,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryMessage,
} from "../events/main.ts";
import { attachSourceSeal } from "../key-events/internal.ts";
import * as Registries from "../registries/main.ts";
import { type EventSeal, findAnchoring, type KeyEventLog } from "./key-event-log.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingTransaction<Log> {
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  addAnchor(issuer: KeyEventLog): PendingTransaction<Log>;
  /** Throws until it is anchored. */
  commit(): Log;
}

export interface Registry {
  readonly identifier: string;
  readonly issuer: string;
  readonly messages: readonly KeriMessage[];
}

/** A document, and nothing about its status */
export interface Credential {
  readonly said: string;
  readonly schema: string;
  readonly registry: string;
  readonly issuer: string;
  readonly issuee: string | null;
  readonly claims: Record<string, unknown>;
  readonly messages: readonly KeriMessage[];
}

export interface Issuance {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  /** The event of the issuer that anchors the issuance, which a grant embeds */
  readonly anchor: KeyEventMessage;
  /** The credential, and its issuance and revocation */
  readonly messages: readonly KeriMessage[];
  revoke(args?: { timestamp?: Date }): PendingTransaction<Issuance>;
}

export interface CredentialArgs {
  registry: Registry;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  timestamp?: Date;
}

// Registries and credentials are only made here, so one that is not in these maps was not anchored.
const registries = new WeakSet<Registry>();
const credentials = new WeakMap<Credential, CredentialMessage>();

/** The labels of the attribute section that are not claims */
const RESERVED = ["d", "i", "dt", "u"];

export function createRegistry(args: { issuer: string }): PendingTransaction<Registry> {
  const event = Registries.incept({ ii: args.issuer });

  return new Pending(args.issuer, event, [], (anchored) => {
    const registry: Registry = { identifier: bodyOf(event).i, issuer: args.issuer, messages: [anchored] };
    registries.add(registry);
    return registry;
  });
}

export function createCredential(args: CredentialArgs): Credential {
  if (!registries.has(args.registry)) {
    throw new Error("Not a registry made by keri");
  }

  const reserved = Object.keys(args.claims).find((name) => RESERVED.includes(name));
  if (reserved) {
    throw new Error(`"${reserved}" is not a claim, it is a field of the attribute section`);
  }

  const message = Credentials.create({
    i: args.registry.issuer,
    ri: args.registry.identifier,
    s: args.schema,
    a: {
      ...(args.issuee && { i: args.issuee }),
      dt: args.timestamp ?? new Date(),
      ...(args.claims as Record<string, string>),
    },
    e: args.edges,
    r: args.rules,
  });

  const credential: Credential = {
    said: message.body.d,
    schema: args.schema,
    registry: args.registry.identifier,
    issuer: args.registry.issuer,
    issuee: args.issuee ?? null,
    claims: Object.fromEntries(Credentials.disclosedAttributes(message.body)),
    messages: [message],
  };

  credentials.set(credential, message);
  return credential;
}

export function issue(credential: Credential, args: { timestamp?: Date } = {}): PendingTransaction<Issuance> {
  const message = credentials.get(credential);
  if (!message) {
    throw new Error("Not a credential made by keri");
  }

  const event = Registries.issue({ i: credential.said, ri: credential.registry, dt: args.timestamp });

  return new Pending(credential.issuer, event, [message], (anchored, anchoring) => {
    return new IssuanceLog(credential, "issued", anchoring, [
      attachSourceSeal(message, anchored as RegistryMessage<IssueEventBody>),
      anchored,
    ]);
  });
}

class IssuanceLog implements Issuance {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly anchor: KeyEventMessage;
  readonly messages: readonly KeriMessage[];

  constructor(
    credential: Credential,
    status: "issued" | "revoked",
    anchor: KeyEventMessage,
    messages: readonly KeriMessage[],
  ) {
    this.credential = credential;
    this.status = status;
    this.anchor = anchor;
    this.messages = messages;
  }

  revoke(args: { timestamp?: Date } = {}): PendingTransaction<Issuance> {
    if (this.status === "revoked") {
      throw new Error(`${this.credential.said} is revoked already`);
    }

    const [, issuance] = this.messages as [CredentialMessage, RegistryMessage];
    const event = Registries.revoke({
      i: this.credential.said,
      ri: this.credential.registry,
      p: bodyOf(issuance).d,
      dt: args.timestamp,
    });

    return new Pending(this.credential.issuer, event, this.messages, (anchored) => {
      return new IssuanceLog(this.credential, "revoked", this.anchor, [...this.messages, anchored]);
    });
  }
}

class Pending<Log> implements PendingTransaction<Log> {
  readonly #issuer: string;
  readonly #event: RegistryMessage;
  readonly #before: readonly KeriMessage[];
  readonly #finish: (anchored: RegistryMessage, anchoring: KeyEventMessage) => Log;
  readonly #anchoring: KeyEventMessage | null;

  constructor(
    issuer: string,
    event: RegistryMessage,
    before: readonly KeriMessage[],
    finish: (anchored: RegistryMessage, anchoring: KeyEventMessage) => Log,
    anchoring: KeyEventMessage | null = null,
  ) {
    this.#issuer = issuer;
    this.#event = event;
    this.#before = before;
    this.#finish = finish;
    this.#anchoring = anchoring;
  }

  get seal(): EventSeal {
    const { i, s, d } = bodyOf(this.#event);
    return { identifier: i, sequence: Number.parseInt(s, 16), digest: d };
  }

  get messages(): readonly KeriMessage[] {
    return [...this.#before, this.#anchored()];
  }

  addAnchor(issuer: KeyEventLog): PendingTransaction<Log> {
    if (issuer.identifier !== this.#issuer) {
      throw new Error(`The issuer is ${this.#issuer}, not ${issuer.identifier}`);
    }

    const anchoring = findAnchoring(issuer, bodyOf(this.#event));
    if (!anchoring) {
      throw new Error(`${issuer.identifier} has not anchored ${this.seal.digest}`);
    }

    return new Pending(this.#issuer, this.#event, this.#before, this.#finish, anchoring);
  }

  commit(): Log {
    if (!this.#anchoring) {
      throw new Error(`${this.seal.digest} needs an anchor from ${this.#issuer}`);
    }

    return this.#finish(this.#anchored(), this.#anchoring);
  }

  #anchored(): RegistryMessage {
    return this.#anchoring ? attachSourceSeal(this.#event, this.#anchoring) : this.#event;
  }
}
