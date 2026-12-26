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
import { findAnchoring, type Identifier } from "./key-event-log.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingRegistry {
  /** Of the registry */
  readonly id: string;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingRegistry;
}

/** An issuance or a revocation. Not signed: it counts when the issuer has anchored its seal. */
export interface PendingIssuance {
  readonly credential: Credential;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingIssuance;
}

export interface Registry {
  readonly id: string;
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

/** Made by `Issuance.from` and `verify`. The times are what the issuer says. */
export interface Issuance {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  /** The event of the issuer that anchors the issuance, which a grant embeds */
  readonly anchor: KeyEventMessage;
  /** The credential, and its issuance and revocation */
  readonly messages: readonly KeriMessage[];

  /** Throws when it is revoked already. */
  revoke(options?: RevokeOptions): PendingIssuance;
  /**
   * The issuance or the revocation of this credential, once it is anchored. One that is here already is accepted
   * again. Throws, and changes nothing, when it disagrees or is not anchored.
   */
  commit(event: PendingIssuance): void;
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
  readonly id: string;
  readonly issuer: string;
  readonly messages: readonly KeriMessage[];

  constructor(id: string, issuer: string, messages: readonly KeriMessage[]) {
    this.id = id;
    this.issuer = issuer;
    this.messages = messages;
  }
}

type IssuanceState = Pick<Issuance, "credential" | "status" | "issuedAt" | "revokedAt" | "anchor" | "messages">;

class IssuanceLog implements Issuance {
  #state: IssuanceState;

  constructor(state: IssuanceState) {
    this.#state = state;
  }

  get credential(): Credential {
    return this.#state.credential;
  }

  get status(): "issued" | "revoked" {
    return this.#state.status;
  }

  get issuedAt(): Date {
    return this.#state.issuedAt;
  }

  get revokedAt(): Date | null {
    return this.#state.revokedAt;
  }

  get anchor(): KeyEventMessage {
    return this.#state.anchor;
  }

  get messages(): readonly KeriMessage[] {
    return this.#state.messages;
  }

  revoke(options: RevokeOptions = {}): PendingIssuance {
    verifyIssued(this);

    const state = this.#state;
    const { credential, messages } = state;
    const event = Registries.revoke({
      credential: credential.said,
      registry: credential.registry,
      issuance: signedBody(readIssuanceEvent(this)).d,
      timestamp: options.timestamp,
    });

    return new PendingIssuanceEvent(credential, {
      issuer: credential.issuer,
      event,
      before: messages,
      finish: (anchoring) => revoked(state, event, anchoring),
      anchoring: null,
    });
  }

  commit(event: PendingIssuance): void {
    const next = finishIssuance(event);
    if (next.credential.said !== this.credential.said) {
      throw new Error(`It is of ${next.credential.said}, not ${this.credential.said}`);
    }

    // The issuance, and then the revocation
    for (const position of [1, 2]) {
      const [mine, theirs] = [this.messages[position], next.messages[position]];
      if (mine && theirs && signedBody(mine).d !== signedBody(theirs).d) {
        throw new Error(`Event ${signedBody(theirs).d} disagrees with ${signedBody(mine).d}, which the log has`);
      }
    }

    if (next.status === "revoked" && this.status === "issued") {
      const messages = [...this.messages, ...next.messages.slice(this.messages.length)];
      this.#state = { ...this.#state, status: next.status, revokedAt: next.revokedAt, messages };
    }
  }
}

export const Registry: { from(event: PendingRegistry): Registry } = {
  from(event) {
    if (!(event instanceof PendingRegistryEvent)) {
      throw new Error("Not a pending registry made by keri");
    }
    return finish(event.transaction);
  },
};

export const Issuance: { from(event: PendingIssuance): Issuance } = {
  from(event) {
    return new IssuanceLog(finishIssuance(event));
  },
};

/** Throws on an issuer in version 2, whose registries, credentials and grants are not supported yet. */
export function createRegistry(issuer: Identifier, options: RegistryOptions = {}): PendingRegistry {
  const { id, state } = issuer;
  if (state.version !== 1) {
    throw new Error(`${id} is in version ${state.version}, and registries are only supported in version 1`);
  }

  const event = Registries.incept({ issuer: id, nonce: options.nonce });
  return new PendingRegistryEvent({
    issuer: id,
    event,
    before: [],
    finish: (anchoring) => new RegistryLog(signedBody(event).i, id, [attachSourceSeal(event, anchoring)]),
    anchoring: null,
  });
}

export function createCredential(args: CredentialArgs): Credential {
  const { id: registry, issuer } = args.registry;
  return readCredential(Credentials.createCredential({ ...args, issuer, registry }));
}

export function issue(credential: Credential, options: IssueOptions = {}): PendingIssuance {
  const [message] = credential.messages;
  if (message?.kind !== "credential") {
    throw new Error(`${credential.said} has no credential message`);
  }

  // From the message and not from the other fields, which someone can have changed in a copy
  const read = readCredential(message);
  const event = Registries.issue({ credential: read.said, registry: read.registry, timestamp: options.timestamp });
  return new PendingIssuanceEvent(read, {
    issuer: read.issuer,
    event,
    before: [message],
    finish: (anchoring) => issued(message, event, anchoring),
    anchoring: null,
  });
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: Identifier): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifyEventSaid(body);
  if (body.ii !== issuer.id) {
    throw new Error(`The issuer is ${body.ii}, not ${issuer.id}`);
  }

  return new RegistryLog(body.i, body.ii, [seal(event, requireAnchoring(issuer, body))]);
}

/** The issuance of a credential, from its events and the log of the issuer. Throws when it is not anchored. */
export function loadIssuance(
  message: CredentialMessage,
  issuance: RegistryMessage,
  registry: Registry,
  issuer: Identifier,
): Issuance {
  if (!isRegistry(registry)) {
    throw new Error("Not a registry made by keri");
  }

  const credential = readCredential(message);
  if (credential.registry !== registry.id || credential.issuer !== registry.issuer) {
    throw new Error(`It is not issued in registry ${registry.id} by ${registry.issuer}`);
  }

  const body = signedBody(issuance);
  if (!isIssue(issuance) || body.i !== credential.said || !("ri" in body) || body.ri !== registry.id) {
    throw new Error(`Event ${body.d} is not the issuance of ${credential.said}`);
  }
  verifyEventSaid(body);

  return new IssuanceLog(issued(message, issuance, requireAnchoring(issuer, body)));
}

/** Throws when it is not the revocation of `issuance`, anchored by the issuer. */
export function loadRevocation(issuance: Issuance, revocation: RegistryMessage, issuer: Identifier): Issuance {
  verifyIssued(issuance);

  const { d } = signedBody(readIssuanceEvent(issuance));
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== issuance.credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  verifyEventSaid(body);

  return new IssuanceLog(revoked(snapshot(issuance), revocation, requireAnchoring(issuer, body)));
}

export function isRegistry(value: object): value is Registry {
  return value instanceof RegistryLog;
}

export function isIssuance(value: object): value is Issuance {
  return value instanceof IssuanceLog;
}

/** The same issuance, apart from what is committed to the other one later */
export function copyIssuance(issuance: Issuance): Issuance {
  return new IssuanceLog(snapshot(issuance));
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
): IssuanceState {
  const iss = seal(issuance, anchor);
  const document = attachSourceSeal({ ...message, sourceSeals: [] }, iss);
  return {
    credential: readCredential(document),
    status: "issued",
    issuedAt: new Date(signedBody(iss).dt),
    revokedAt: null,
    anchor,
    messages: [document, iss],
  };
}

function revoked(
  issuance: IssuanceState,
  revocation: RegistryMessage<RevokeEventBody>,
  anchoring: KeyEventMessage,
): IssuanceState {
  return {
    ...issuance,
    status: "revoked",
    revokedAt: new Date(signedBody(revocation).dt),
    messages: [...issuance.messages, seal(revocation, anchoring)],
  };
}

function snapshot({ credential, status, issuedAt, revokedAt, anchor, messages }: Issuance): IssuanceState {
  return { credential, status, issuedAt, revokedAt, anchor, messages };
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

function requireAnchoring(issuer: Identifier, event: RegistryEventBody): KeyEventMessage {
  const anchoring = findAnchoring(issuer, event);
  if (!anchoring) {
    throw new Error(`${issuer.id} has not anchored ${event.d}`);
  }
  return anchoring;
}

function seal<M extends RegistryMessage>(event: M, anchoring: KeyEventMessage): M {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchoring);
}

interface Transaction<Result> {
  readonly issuer: string;
  readonly event: RegistryMessage;
  /** The messages of the log before this event */
  readonly before: readonly KeriMessage[];
  readonly finish: (anchoring: KeyEventMessage) => Result;
  readonly anchoring: KeyEventMessage | null;
}

function anchorTransaction<Result>(transaction: Transaction<Result>, issuer: Identifier): Transaction<Result> {
  if (issuer.id !== transaction.issuer) {
    throw new Error(`The issuer is ${transaction.issuer}, not ${issuer.id}`);
  }
  return { ...transaction, anchoring: requireAnchoring(issuer, signedBody(transaction.event)) };
}

function finish<Result>({ event, issuer, anchoring, finish }: Transaction<Result>): Result {
  if (!anchoring) {
    throw new Error(`${signedBody(event).d} needs an anchor from ${issuer}`);
  }
  return finish(anchoring);
}

function finishIssuance(event: PendingIssuance): IssuanceState {
  if (!(event instanceof PendingIssuanceEvent)) {
    throw new Error("Not a pending issuance or revocation made by keri");
  }
  return finish(event.transaction);
}

class Pending<Result> {
  readonly transaction: Transaction<Result>;

  constructor(transaction: Transaction<Result>) {
    this.transaction = transaction;
  }

  get seal(): EventSeal {
    const { i, s, d } = signedBody(this.transaction.event);
    return { kind: "event", id: i, sequence: Number.parseInt(s, 16), digest: d };
  }

  get messages(): readonly KeriMessage[] {
    const { before, event, anchoring } = this.transaction;
    return [...before, anchoring ? seal(event, anchoring) : event];
  }
}

class PendingRegistryEvent extends Pending<Registry> implements PendingRegistry {
  get id(): string {
    return signedBody(this.transaction.event).i;
  }

  anchor(issuer: Identifier): PendingRegistry {
    return new PendingRegistryEvent(anchorTransaction(this.transaction, issuer));
  }
}

class PendingIssuanceEvent extends Pending<IssuanceState> implements PendingIssuance {
  readonly credential: Credential;

  constructor(credential: Credential, transaction: Transaction<IssuanceState>) {
    super(transaction);
    this.credential = credential;
  }

  anchor(issuer: Identifier): PendingIssuance {
    return new PendingIssuanceEvent(this.credential, anchorTransaction(this.transaction, issuer));
  }
}
