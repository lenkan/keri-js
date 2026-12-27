import { attachSourceSeal, type EventSeal, type Identifier } from "../identifiers/main.ts";
import {
  type CredentialMessage,
  type IssueEventBody,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryMessage,
  type RevokeEventBody,
  signedBody,
  verifyEventSaid,
} from "../messages/main.ts";
import { type Credential, readCredential } from "./credential.ts";
import { createCredential } from "./credential-message.ts";
import { createIssuance, createRevocation } from "./issuance-event.ts";
import type { Registry } from "./registry.ts";
import { finish, PendingTransaction, seal, type Transaction } from "./transaction.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingIssuance {
  readonly credential: Credential;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): Issuance;
}

/** Not signed. `Issuance.commit` takes it once the issuer has anchored its seal. */
export interface PendingRevocation {
  readonly credential: Credential;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
}

interface IssuanceState {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  readonly anchor: KeyEventMessage;
  readonly messages: readonly KeriMessage[];
}

// What each was made from, or was last changed by
const sources = new WeakMap<Issuance, { event: PendingIssuance | PendingRevocation; issuer: Identifier }>();

// Set by `Issuance`, whose constructor is private
let anchorIssuance: (event: PendingIssuance | PendingRevocation, issuer: Identifier) => Issuance;

/** A credential that is issued, and maybe revoked. The times are what the issuer says. */
export class Issuance {
  #state: IssuanceState;

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingIssuance | PendingRevocation, issuer: Identifier) {
    this.#state = finishIssuance(event, issuer);
    sources.set(this, { event, issuer });
  }

  static {
    anchorIssuance = (event, issuer) => new Issuance(event, issuer);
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

  /** The event of the issuer that anchors the issuance, which a grant embeds */
  get anchor(): KeyEventMessage {
    return this.#state.anchor;
  }

  /** The credential, and its issuance and revocation */
  get messages(): readonly KeriMessage[] {
    return this.#state.messages;
  }

  /** Throws when it is revoked already. */
  revoke(options: RevokeOptions = {}): PendingRevocation {
    const event = createRevocation({
      credential: this.credential.said,
      registry: this.credential.registry,
      issuance: signedBody(readIssuanceEvent(this.#state)).d,
      timestamp: options.timestamp,
    });
    return pendingRevocation(this, event);
  }

  /**
   * The revocation of this credential, with the log of the issuer that has anchored it. One that is here already is
   * accepted again. Throws, and changes nothing, when it disagrees or is not anchored.
   */
  commit(revocation: PendingRevocation, issuer: Identifier): void {
    if (!(revocation instanceof PendingRevocationEvent)) {
      throw new Error("Not a pending revocation made by keri");
    }
    const next = finishIssuance(revocation, issuer);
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

    if (this.status === "issued") {
      this.#state = next;
      sources.set(this, { event: revocation, issuer });
    }
  }
}

export interface IssueArgs {
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  /** Of the credential and of its issuance */
  timestamp?: Date;
}

export interface RevokeOptions {
  timestamp?: Date;
}

class PendingIssuanceEvent extends PendingTransaction<IssuanceState> implements PendingIssuance {
  readonly credential: Credential;

  constructor(credential: Credential, transaction: Transaction<IssuanceState>) {
    super(transaction);
    this.credential = credential;
  }

  anchor(issuer: Identifier): Issuance {
    return anchorIssuance(this, issuer);
  }
}

class PendingRevocationEvent extends PendingTransaction<IssuanceState> implements PendingRevocation {
  readonly credential: Credential;

  constructor(credential: Credential, transaction: Transaction<IssuanceState>) {
    super(transaction);
    this.credential = credential;
  }
}

/** `Registry.issue` */
export function issue(registry: Registry, args: IssueArgs): PendingIssuance {
  const { timestamp = new Date() } = args;
  const { id, issuer } = registry;
  const message = createCredential({ ...args, issuer, registry: id, timestamp });
  const { d } = signedBody(message);
  return pendingIssuance(message, createIssuance({ credential: d, registry: id, timestamp }));
}

/** The issuance of a credential, from its events and the log of the issuer. Throws when it is not anchored. */
export function loadIssuance(
  message: CredentialMessage,
  issuance: RegistryMessage,
  registry: Registry,
  issuer: Identifier,
): Issuance {
  const credential = readCredential(message);
  if (credential.registry !== registry.id || credential.issuer !== registry.issuer) {
    throw new Error(`It is not issued in registry ${registry.id} by ${registry.issuer}`);
  }

  const body = signedBody(issuance);
  if (!isIssue(issuance) || body.i !== credential.said || !("ri" in body) || body.ri !== registry.id) {
    throw new Error(`Event ${body.d} is not the issuance of ${credential.said}`);
  }
  verifyEventSaid(body);

  return pendingIssuance(message, issuance).anchor(issuer);
}

/** `issuance` with its revocation, and does not change it. Throws when it is of another, or is not anchored. */
export function loadRevocation(issuance: Issuance, revocation: RegistryMessage, issuer: Identifier): Issuance {
  const { d } = signedBody(readIssuanceEvent(issuance));
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== issuance.credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  verifyEventSaid(body);

  return anchorIssuance(pendingRevocation(issuance, revocation), issuer);
}

/** The same issuance, apart from what is committed to the other one later */
export function copyIssuance(issuance: Issuance): Issuance {
  const source = sources.get(issuance);
  if (!source) {
    throw new Error("Not an issuance made by keri");
  }
  return anchorIssuance(source.event, source.issuer);
}

function pendingIssuance(message: CredentialMessage, event: RegistryMessage<IssueEventBody>): PendingIssuance {
  const credential = readCredential(message);
  return new PendingIssuanceEvent(credential, {
    issuer: credential.issuer,
    event,
    before: [message],
    finish: (anchoring) => issued(message, event, anchoring),
  });
}

function pendingRevocation(issuance: Issuance, event: RegistryMessage<RevokeEventBody>): PendingRevocation {
  if (issuance.status === "revoked") {
    throw new Error(`${issuance.credential.said} is revoked already`);
  }

  // Read now, since the issuance can change before this is anchored
  const { credential, issuedAt, anchor, messages } = issuance;
  return new PendingRevocationEvent(credential, {
    issuer: credential.issuer,
    event,
    before: messages,
    finish: (anchoring) => ({
      credential,
      status: "revoked",
      issuedAt,
      revokedAt: new Date(signedBody(event).dt),
      anchor,
      messages: [...messages, seal(event, anchoring)],
    }),
  });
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

function finishIssuance(event: PendingIssuance | PendingRevocation, issuer: Identifier): IssuanceState {
  if (!(event instanceof PendingIssuanceEvent || event instanceof PendingRevocationEvent)) {
    throw new Error("Not a pending issuance or revocation made by keri");
  }
  return finish(event.transaction, issuer);
}

function readIssuanceEvent({ messages }: Pick<Issuance, "messages">): RegistryMessage<IssueEventBody> {
  const [, iss] = messages as [CredentialMessage, RegistryMessage<IssueEventBody>];
  return iss;
}

function isIssue(message: RegistryMessage): message is RegistryMessage<IssueEventBody> {
  return signedBody(message).t === "iss";
}

function isRevoke(message: RegistryMessage): message is RegistryMessage<RevokeEventBody> {
  return signedBody(message).t === "rev";
}
