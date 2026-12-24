import * as Credentials from "../credentials/main.ts";
import { credentialIssuee, verifyCredentialSaid } from "../credentials/main.ts";
import {
  bodyOf,
  type CredentialBody,
  type CredentialMessage,
  type IssueEventBody,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryEventBody,
  type RegistryMessage,
} from "../events/main.ts";
import { attachSourceSeal } from "../key-events/main.ts";
import * as Registries from "../registries/main.ts";
import { verifyRegistryEventSaid } from "../registries/main.ts";
import { type EventSeal, findAnchoring, type KeyEventLog } from "./key-event-log.ts";
import { verifyKeyOrder } from "./key-order.ts";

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
  /** The SAIDs of the credentials it points at, by the label of the edge */
  readonly edges: Readonly<Record<string, string>>;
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

// Registries are only made here, so one that is not in this set was not anchored.
const registries = new WeakSet<Registry>();

/** The labels of the attribute section that are not claims */
const RESERVED = ["d", "i", "dt", "u"];

/**
 * Throws on an issuer in version 2, whose registries, credentials and grants are not supported yet. The nonce
 * makes the identifier of the registry. Random when left out.
 */
export function createRegistry(args: { issuer: KeyEventLog; nonce?: string }): PendingTransaction<Registry> {
  const { identifier: issuer, state } = args.issuer;
  if (state.version !== 1) {
    throw new Error(`${issuer} is in version ${state.version}, and registries are only supported in version 1`);
  }

  const event = Registries.incept({ ii: issuer, n: args.nonce });

  return new Pending(issuer, event, [], (anchored) => {
    const registry: Registry = { identifier: bodyOf(event).i, issuer, messages: [anchored] };
    registries.add(registry);
    return registry;
  });
}

export function createCredential(args: CredentialArgs): Credential {
  const reserved = Object.keys(args.claims).find((name) => RESERVED.includes(name));
  if (reserved) {
    throw new Error(`"${reserved}" is not a claim, it is a field of the attribute section`);
  }

  verifyKeyOrder(args.claims, "claims");
  verifyKeyOrder(args.edges, "edges");
  verifyKeyOrder(args.rules, "rules");

  const message = Credentials.createCredential({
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

  return credentialOf(message, args.registry.identifier);
}

function credentialOf(message: CredentialMessage, registry: string): Credential {
  const body = bodyOf(message);
  const credential: Credential = {
    said: body.d,
    schema: body.s,
    registry,
    issuer: body.i,
    issuee: credentialIssuee(body),
    claims: Object.fromEntries(Credentials.disclosedAttributes(body)),
    edges: edgesOf(body),
    messages: [message],
  };

  return credential;
}

export function edgesOf(body: CredentialBody): Record<string, string> {
  const section: unknown = body.e;
  if (typeof section !== "object" || section === null) {
    return {};
  }

  const edges: Record<string, string> = {};
  for (const [label, edge] of Object.entries(section)) {
    if (typeof edge === "object" && edge !== null && typeof edge.n === "string") {
      edges[label] = edge.n;
    }
  }
  return edges;
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: KeyEventLog): Registry {
  const body = bodyOf(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifySaid(body);
  if (body.ii !== issuer.identifier) {
    throw new Error(`The issuer is ${body.ii}, not ${issuer.identifier}`);
  }

  const registry: Registry = { identifier: body.i, issuer: body.ii, messages: [anchored(event, issuer)] };
  registries.add(registry);
  return registry;
}

/** The issuance of a credential, from its events and the log of the issuer. Throws when it is not anchored. */
export function loadIssuance(
  credential: CredentialMessage,
  issuance: RegistryMessage,
  registry: Registry,
  issuer: KeyEventLog,
): Issuance {
  if (!registries.has(registry)) {
    throw new Error("Not a registry made by keri");
  }

  const body = bodyOf(credential);
  const said = verifyCredentialSaid(body);
  for (const result of [said.body, said.sections]) {
    if (result && !result.ok) {
      throw new Error(result.error);
    }
  }

  if (body.ri !== registry.identifier || body.i !== registry.issuer) {
    throw new Error(`It is not issued in registry ${registry.identifier} by ${registry.issuer}`);
  }

  const event = bodyOf(issuance);
  if (event.t !== "iss" || event.i !== body.d || event.ri !== registry.identifier) {
    throw new Error(`Event ${event.d} is not the issuance of ${body.d}`);
  }
  verifySaid(event);

  const iss = anchored(issuance, issuer);
  const anchoring = anchorOf(issuer, event);
  const document = attachSourceSeal({ ...credential, sourceSeals: [] }, iss as RegistryMessage<IssueEventBody>);
  return new IssuanceLog(credentialOf(document, registry.identifier), "issued", anchoring, [document, iss]);
}

/** Throws when it is not the revocation of `issuance`, anchored by the issuer. */
export function loadRevocation(issuance: Issuance, revocation: RegistryMessage, issuer: KeyEventLog): Issuance {
  if (!(issuance instanceof IssuanceLog)) {
    throw new Error("Not an issuance made by keri");
  }
  if (issuance.status === "revoked") {
    throw new Error(`${issuance.credential.said} is revoked already`);
  }

  const [, iss] = issuance.messages as [CredentialMessage, RegistryMessage];
  const event = bodyOf(revocation);
  if (event.t !== "rev" || event.i !== issuance.credential.said || !("p" in event) || event.p !== bodyOf(iss).d) {
    throw new Error(`Event ${event.d} is not the revocation of ${bodyOf(iss).d}`);
  }
  verifySaid(event);

  const { credential, anchor, messages } = issuance;
  return new IssuanceLog(credential, "revoked", anchor, [...messages, anchored(revocation, issuer)]);
}

export function isRegistry(value: object): value is Registry {
  return registries.has(value as Registry);
}

export function isIssuance(value: object): value is Issuance {
  return value instanceof IssuanceLog;
}

function verifySaid(body: RegistryEventBody): void {
  const result = verifyRegistryEventSaid(body);
  if (!result.ok) {
    throw new Error(result.error);
  }
}

function anchorOf(issuer: KeyEventLog, event: RegistryEventBody): KeyEventMessage {
  const anchoring = findAnchoring(issuer, event);
  if (!anchoring) {
    throw new Error(`${issuer.identifier} has not anchored ${event.d}`);
  }
  return anchoring;
}

function anchored(event: RegistryMessage, issuer: KeyEventLog): RegistryMessage {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchorOf(issuer, bodyOf(event)));
}

export function issue(credential: Credential, args: { timestamp?: Date } = {}): PendingTransaction<Issuance> {
  const [message] = credential.messages;
  if (message?.kind !== "credential") {
    throw new Error(`${credential.said} has no credential message`);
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
    return { kind: "event", identifier: i, sequence: Number.parseInt(s, 16), digest: d };
  }

  get messages(): readonly KeriMessage[] {
    return [...this.#before, this.#anchored()];
  }

  addAnchor(issuer: KeyEventLog): PendingTransaction<Log> {
    if (issuer.identifier !== this.#issuer) {
      throw new Error(`The issuer is ${this.#issuer}, not ${issuer.identifier}`);
    }

    const anchoring = anchorOf(issuer, bodyOf(this.#event));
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
