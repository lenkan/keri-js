import * as Credentials from "../credentials/main.ts";
import {
  type CredentialBody,
  type CredentialMessage,
  type IssueEventBody,
  isFieldMap,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryEventBody,
  type RegistryMessage,
  type RevokeEventBody,
  signedBody,
  verifyEventSaid,
} from "../events/main.ts";
import { attachSourceSeal, type EventSeal } from "../key-events/main.ts";
import * as Registries from "../registries/main.ts";
import { findAnchoring, type KeyEventLog } from "./key-event-log.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingTransaction<Log> {
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: KeyEventLog): PendingTransaction<Log>;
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
  /** When the issuer says it was made */
  readonly timestamp: Date | null;
  readonly claims: Record<string, unknown>;
  /** The SAIDs of the credentials it points at, by the label of the edge */
  readonly edges: Readonly<Record<string, string>>;
  readonly rules: Readonly<Record<string, unknown>>;
  readonly messages: readonly KeriMessage[];
}

/** Made by `issue` and `verify`. The times are what the issuer says. */
export interface Issuance {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  /** The event of the issuer that anchors the issuance, which a grant embeds */
  readonly anchor: KeyEventMessage;
  /** The credential, and its issuance and revocation */
  readonly messages: readonly KeriMessage[];
}

export interface RegistryOptions {
  /** Makes the identifier of the registry. Random when left out. */
  nonce?: string;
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

export interface IssueOptions {
  timestamp?: Date;
}

export interface RevokeOptions {
  timestamp?: Date;
}

// Registries and issuances are only made here, so one that is not of these classes was not anchored.
class RegistryLog implements Registry {
  readonly identifier: string;
  readonly issuer: string;
  readonly messages: readonly KeriMessage[];

  constructor(identifier: string, issuer: string, messages: readonly KeriMessage[]) {
    this.identifier = identifier;
    this.issuer = issuer;
    this.messages = messages;
  }
}

class IssuanceLog implements Issuance {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  readonly anchor: KeyEventMessage;
  readonly messages: readonly KeriMessage[];

  constructor(issuance: Issuance) {
    this.credential = issuance.credential;
    this.status = issuance.status;
    this.issuedAt = issuance.issuedAt;
    this.revokedAt = issuance.revokedAt;
    this.anchor = issuance.anchor;
    this.messages = issuance.messages;
  }
}

/** Throws on an issuer in version 2, whose registries, credentials and grants are not supported yet. */
export function createRegistry(issuer: KeyEventLog, options: RegistryOptions = {}): PendingTransaction<Registry> {
  const { identifier, state } = issuer;
  if (state.version !== 1) {
    throw new Error(`${identifier} is in version ${state.version}, and registries are only supported in version 1`);
  }

  const event = Registries.incept({ issuer: identifier, nonce: options.nonce });
  return new Pending(identifier, event, [], (anchoring) => {
    return new RegistryLog(signedBody(event).i, identifier, [attachSourceSeal(event, anchoring)]);
  });
}

export function createCredential(args: CredentialArgs): Credential {
  const { identifier: registry, issuer } = args.registry;
  return readCredential(Credentials.createCredential({ ...args, issuer, registry }));
}

export function issue(credential: Credential, options: IssueOptions = {}): PendingTransaction<Issuance> {
  const [message] = credential.messages;
  if (message?.kind !== "credential") {
    throw new Error(`${credential.said} has no credential message`);
  }

  // From the message and not from the other fields, which someone can have changed in a copy
  const { said, registry, issuer } = readCredential(message);
  const event = Registries.issue({ credential: said, registry, timestamp: options.timestamp });
  return new Pending(issuer, event, [message], (anchoring) => issued(message, event, anchoring));
}

/** Throws when it is revoked already, or not an issuance that `issue` or `verify` made. */
export function revoke(issuance: Issuance, options: RevokeOptions = {}): PendingTransaction<Issuance> {
  verifyIssued(issuance);

  const { credential, messages } = issuance;
  const event = Registries.revoke({
    credential: credential.said,
    registry: credential.registry,
    issuance: signedBody(readIssuanceEvent(issuance)).d,
    timestamp: options.timestamp,
  });
  return new Pending(credential.issuer, event, messages, (anchoring) => revoked(issuance, event, anchoring));
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: KeyEventLog): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifyEventSaid(body);
  if (body.ii !== issuer.identifier) {
    throw new Error(`The issuer is ${body.ii}, not ${issuer.identifier}`);
  }

  return new RegistryLog(body.i, body.ii, [seal(event, requireAnchoring(issuer, body))]);
}

/** The issuance of a credential, from its events and the log of the issuer. Throws when it is not anchored. */
export function loadIssuance(
  message: CredentialMessage,
  issuance: RegistryMessage,
  registry: Registry,
  issuer: KeyEventLog,
): Issuance {
  if (!isRegistry(registry)) {
    throw new Error("Not a registry made by keri");
  }

  const credential = readCredential(message);
  if (credential.registry !== registry.identifier || credential.issuer !== registry.issuer) {
    throw new Error(`It is not issued in registry ${registry.identifier} by ${registry.issuer}`);
  }

  const body = signedBody(issuance);
  if (!isIssue(issuance) || body.i !== credential.said || !("ri" in body) || body.ri !== registry.identifier) {
    throw new Error(`Event ${body.d} is not the issuance of ${credential.said}`);
  }
  verifyEventSaid(body);

  return issued(message, issuance, requireAnchoring(issuer, body));
}

/** Throws when it is not the revocation of `issuance`, anchored by the issuer. */
export function loadRevocation(issuance: Issuance, revocation: RegistryMessage, issuer: KeyEventLog): Issuance {
  verifyIssued(issuance);

  const { d } = signedBody(readIssuanceEvent(issuance));
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== issuance.credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  verifyEventSaid(body);

  return revoked(issuance, revocation, requireAnchoring(issuer, body));
}

export function isRegistry(value: object): value is Registry {
  return value instanceof RegistryLog;
}

export function isIssuance(value: object): value is Issuance {
  return value instanceof IssuanceLog;
}

export function readEdges(body: CredentialBody): Record<string, string> {
  const edges: Record<string, string> = {};
  for (const [label, edge] of Object.entries(readSection(body.e))) {
    if (isFieldMap(edge) && typeof edge.n === "string") {
      edges[label] = edge.n;
    }
  }
  return edges;
}

/** Without its SAID. Empty when it is left out, or not disclosed. */
function readSection(section: CredentialBody["e" | "r"]): Record<string, unknown> {
  if (!isFieldMap(section)) {
    return {};
  }
  const { d: _, ...fields } = section;
  return fields;
}

/** Throws when its SAID is wrong, or when it is in no registry. */
function readCredential(message: CredentialMessage): Credential {
  const body = signedBody(message);
  Credentials.verifyCredentialSaid(body);
  if (body.ri === undefined) {
    throw new Error(`${body.d} has no registry`);
  }

  const timestamp = Credentials.credentialTimestamp(body);
  return {
    said: body.d,
    schema: body.s,
    registry: body.ri,
    issuer: body.i,
    issuee: Credentials.credentialIssuee(body),
    timestamp: timestamp === null ? null : new Date(timestamp),
    claims: Object.fromEntries(Credentials.disclosedAttributes(body)),
    edges: readEdges(body),
    rules: readSection(body.r),
    messages: [message],
  };
}

function issued(
  message: CredentialMessage,
  issuance: RegistryMessage<IssueEventBody>,
  anchor: KeyEventMessage,
): Issuance {
  const iss = seal(issuance, anchor);
  const document = attachSourceSeal({ ...message, sourceSeals: [] }, iss);
  return new IssuanceLog({
    credential: readCredential(document),
    status: "issued",
    issuedAt: new Date(signedBody(iss).dt),
    revokedAt: null,
    anchor,
    messages: [document, iss],
  });
}

function revoked(
  issuance: Issuance,
  revocation: RegistryMessage<RevokeEventBody>,
  anchoring: KeyEventMessage,
): Issuance {
  return new IssuanceLog({
    ...issuance,
    status: "revoked",
    revokedAt: new Date(signedBody(revocation).dt),
    messages: [...issuance.messages, seal(revocation, anchoring)],
  });
}

function verifyIssued(issuance: Issuance): void {
  if (!isIssuance(issuance)) {
    throw new Error("Not an issuance made by keri");
  }
  if (issuance.status === "revoked") {
    throw new Error(`${issuance.credential.said} is revoked already`);
  }
}

function readIssuanceEvent({ messages }: Issuance): RegistryMessage<IssueEventBody> {
  const [, iss] = messages as [CredentialMessage, RegistryMessage<IssueEventBody>];
  return iss;
}

function isIssue(message: RegistryMessage): message is RegistryMessage<IssueEventBody> {
  return signedBody(message).t === "iss";
}

function isRevoke(message: RegistryMessage): message is RegistryMessage<RevokeEventBody> {
  return signedBody(message).t === "rev";
}

function requireAnchoring(issuer: KeyEventLog, event: RegistryEventBody): KeyEventMessage {
  const anchoring = findAnchoring(issuer, event);
  if (!anchoring) {
    throw new Error(`${issuer.identifier} has not anchored ${event.d}`);
  }
  return anchoring;
}

function seal<M extends RegistryMessage>(event: M, anchoring: KeyEventMessage): M {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchoring);
}

class Pending<Log> implements PendingTransaction<Log> {
  readonly #issuer: string;
  readonly #event: RegistryMessage;
  readonly #before: readonly KeriMessage[];
  readonly #finish: (anchoring: KeyEventMessage) => Log;
  readonly #anchoring: KeyEventMessage | null;

  constructor(
    issuer: string,
    event: RegistryMessage,
    before: readonly KeriMessage[],
    finish: (anchoring: KeyEventMessage) => Log,
    anchoring: KeyEventMessage | null = null,
  ) {
    this.#issuer = issuer;
    this.#event = event;
    this.#before = before;
    this.#finish = finish;
    this.#anchoring = anchoring;
  }

  get seal(): EventSeal {
    const { i, s, d } = signedBody(this.#event);
    return { kind: "event", identifier: i, sequence: Number.parseInt(s, 16), digest: d };
  }

  get messages(): readonly KeriMessage[] {
    return [...this.#before, this.#anchoring ? seal(this.#event, this.#anchoring) : this.#event];
  }

  anchor(issuer: KeyEventLog): PendingTransaction<Log> {
    if (issuer.identifier !== this.#issuer) {
      throw new Error(`The issuer is ${this.#issuer}, not ${issuer.identifier}`);
    }

    const anchoring = requireAnchoring(issuer, signedBody(this.#event));
    return new Pending(this.#issuer, this.#event, this.#before, this.#finish, anchoring);
  }

  commit(): Log {
    if (!this.#anchoring) {
      throw new Error(`${this.seal.digest} needs an anchor from ${this.#issuer}`);
    }

    return this.#finish(this.#anchoring);
  }
}
