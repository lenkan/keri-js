import {
  attachSourceSeal,
  type Container,
  type CredentialMessage,
  createCredential,
  createIssuance,
  createRevocation,
  type IssuanceEventBody,
  type IssueArgs,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryMessage,
  type RevocationEventBody,
  readCredential,
  signedBody,
  verifyEventSaid,
} from "../messages/main.ts";
import { KeyEvent } from "./key-event.ts";
import { type Entries, findAnchoredLogs, lastEntry } from "./key-event-log.ts";
import { anchorIn, attachAnchor, requireAnchoring, requireRegistry, requireVersion1 } from "./registry.ts";

/** A credential is issued by event 0 of its log */
const REVOCATION_SEQUENCE = 1;

export interface RevokeOptions {
  timestamp?: Date;
}

/** Never changes. A revocation gives a new one. */
interface CredentialState {
  readonly container: Container;
  readonly acdc: CredentialMessage;
  readonly iss: RegistryMessage<IssuanceEventBody>;
  readonly rev: RegistryMessage<RevocationEventBody> | null;
  /** Of the issuance */
  readonly anchor: KeyEventMessage;
}

// Set by `Credential`, since only this package may see them
let readState: (credential: Credential) => CredentialState;
let writeState: (credential: Credential, state: CredentialState) => void;

/**
 * An ACDC that is issued, and maybe revoked, together with its log. The times are what the issuer says. It changes
 * when its revocation is committed to the log of the issuer.
 */
export class Credential {
  #state: CredentialState;

  constructor(state: CredentialState) {
    this.#state = state;
  }

  static {
    readState = (credential) => credential.#state;
    writeState = (credential, state) => {
      credential.#state = state;
    };
  }

  get said(): string {
    return this.#state.container.said;
  }

  get schema(): string {
    return this.#state.container.schema;
  }

  /** The identifier of the registry */
  get registry(): string {
    return this.#state.container.registry;
  }

  get issuer(): string {
    return this.#state.container.issuer;
  }

  get issuee(): string | null {
    return this.#state.container.issuee;
  }

  /** When the issuer says it was made */
  get timestamp(): Date | null {
    return this.#state.container.timestamp;
  }

  get claims(): Record<string, unknown> {
    return this.#state.container.claims;
  }

  /** The SAIDs of the credentials it points at, by the label of the edge */
  get edges(): Readonly<Record<string, string>> {
    return this.#state.container.edges;
  }

  get rules(): Readonly<Record<string, unknown>> {
    return this.#state.container.rules;
  }

  get status(): "issued" | "revoked" {
    return this.#state.rev ? "revoked" : "issued";
  }

  get issuedAt(): Date {
    return new Date(signedBody(this.#state.iss).dt);
  }

  get revokedAt(): Date | null {
    const { rev } = this.#state;
    return rev && new Date(signedBody(rev).dt);
  }

  /** The event of the issuer that anchors the issuance, which a grant embeds */
  get anchor(): KeyEventMessage {
    return this.#state.anchor;
  }

  /** The document itself, whose `body` has the fields as they are written */
  get acdc(): CredentialMessage {
    return this.#state.acdc;
  }

  /** The ACDC, and its issuance and revocation */
  get messages(): readonly KeriMessage[] {
    const { acdc, iss, rev } = this.#state;
    return rev ? [acdc, iss, rev] : [acdc, iss];
  }
}

/** The key event that anchors the issuance of a credential */
export class Issuance extends KeyEvent {
  // Not in `messages`, which are the key event log: witnesses get that, and must not get the credential.
  readonly acdc: CredentialMessage;
  readonly iss: RegistryMessage<IssuanceEventBody>;

  constructor(entries: Entries, acdc: CredentialMessage, iss: RegistryMessage<IssuanceEventBody>) {
    super(entries);
    this.acdc = acdc;
    this.iss = iss;
  }
}

/** The key event that anchors the revocation of a credential */
export class Revocation extends KeyEvent {
  /** Becomes revoked when this is committed */
  readonly credential: Credential;
  /** Not in `messages`, which are the key event log */
  readonly rev: RegistryMessage<RevocationEventBody>;

  constructor(entries: Entries, credential: Credential, rev: RegistryMessage<RevocationEventBody>) {
    super(entries);
    this.credential = credential;
    this.rev = rev;
  }
}

/** Throws when the log has not anchored the registry. */
export function issue(issuer: Entries, args: IssueArgs): Issuance {
  const { id } = requireVersion1(issuer);
  const { registry, timestamp = new Date() } = args;

  const acdc = createCredential({ ...args, issuer: id, timestamp });
  requireRegistry(issuer, registry);

  const iss = createIssuance({ credential: signedBody(acdc).d, registry, timestamp });
  return new Issuance(anchorIn(issuer, iss), acdc, iss);
}

/** Throws when the log has not anchored the issuance, or has anchored a revocation already. */
export function revoke(issuer: Entries, credential: Credential, options: RevokeOptions): Revocation {
  const { said, registry, iss } = requireCredential(credential);
  const { id } = lastEntry(issuer).state;
  if (credential.issuer !== id) {
    throw new Error(`The issuer is ${credential.issuer}, not ${id}`);
  }
  requireAnchoring(issuer, iss);
  requireNotRevoked(issuer, said);

  const { timestamp } = options;
  const rev = createRevocation({ credential: said, registry, issuance: signedBody(iss).d, timestamp });
  return new Revocation(anchorIn(issuer, rev), credential, rev);
}

/** A credential, from its events and the log of the issuer. Throws when it or its registry is not anchored. */
export function loadCredential(message: CredentialMessage, issuance: RegistryMessage, issuer: Entries): Credential {
  const container = readCredential(message);
  const { id } = lastEntry(issuer).state;
  if (container.issuer !== id) {
    throw new Error(`The issuer is ${container.issuer}, not ${id}`);
  }

  const body = signedBody(issuance);
  if (!isIssue(issuance) || body.i !== container.said || !("ri" in body) || body.ri !== container.registry) {
    throw new Error(`Event ${body.d} is not the issuance of ${container.said}`);
  }
  verifyEventSaid(body);
  requireRegistry(issuer, container.registry);

  const anchor = requireAnchoring(issuer, issuance);
  const iss = attachAnchor(issuance, anchor);
  const acdc = attachSourceSeal({ ...message, sourceSeals: [] }, iss);
  // Read again, since a caller can hold the container of the other
  return new Credential({ container: readCredential(acdc), acdc, iss, rev: null, anchor });
}

/** `credential` with its revocation, and does not change it. Throws when it is of another, or is not anchored. */
export function loadRevocation(credential: Credential, revocation: RegistryMessage, issuer: Entries): Credential {
  const state = readState(credential);
  const { d } = signedBody(state.iss);
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  if (state.rev && signedBody(state.rev).d !== body.d) {
    throw new Error(`${credential.said} is revoked already`);
  }
  verifyEventSaid(body);

  return new Credential({ ...state, rev: attachAnchor(revocation, requireAnchoring(issuer, revocation)) });
}

/** The same credential, apart from what is committed to the other one later */
export function copyCredential(credential: Credential): Credential {
  return new Credential(readState(credential));
}

/** Makes `credential` what `other` is */
export function replaceCredential(credential: Credential, other: Credential): void {
  writeState(credential, readState(other));
}

/** The SAIDs of the credentials that the log has revoked */
export function findRevoked(issuer: Entries): ReadonlySet<unknown> {
  return findAnchoredLogs(issuer, REVOCATION_SEQUENCE);
}

export function requireNotRevoked(issuer: Entries, said: string): void {
  if (findRevoked(issuer).has(said)) {
    throw new Error(`${said} is revoked already`);
  }
}

function requireCredential(credential: Credential) {
  if (!(credential instanceof Credential)) {
    throw new Error("Not a credential made by keri");
  }
  const { said, registry } = credential;
  return { said, registry, iss: readState(credential).iss };
}

function isIssue(message: RegistryMessage): message is RegistryMessage<IssuanceEventBody> {
  return signedBody(message).t === "iss";
}

function isRevoke(message: RegistryMessage): message is RegistryMessage<RevocationEventBody> {
  return signedBody(message).t === "rev";
}
