import * as Credentials from "../credentials/main.ts";
import {
  type CredentialMessage,
  type IssueEventBody,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryMessage,
  type RevokeEventBody,
  signedBody,
  verifyEventSaid,
} from "../events/main.ts";
import { attachSourceSeal, type EventSeal } from "../key-events/main.ts";
import * as Registries from "../registries/main.ts";
import { type Credential, readCredential } from "./credential.ts";
import type { Identifier } from "./identifier.ts";
import { Registry } from "./registry.ts";
import { anchorTransaction, finish, PendingTransaction, seal, type Transaction } from "./transaction.ts";

/** An issuance or a revocation. Not signed: it counts when the issuer has anchored its seal. */
export interface PendingIssuance {
  readonly credential: Credential;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingIssuance;
}

interface IssuanceState {
  readonly credential: Credential;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  readonly anchor: KeyEventMessage;
  readonly messages: readonly KeriMessage[];
}

// The anchored event that each was made from, or was last changed by
const events = new WeakMap<Issuance, PendingIssuance>();

/** A credential that is issued, and maybe revoked. The times are what the issuer says. */
export class Issuance {
  #state: IssuanceState;

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingIssuance) {
    this.#state = finishIssuance(event);
    events.set(this, event);
  }

  /** Throws when it is not anchored. */
  static from(event: PendingIssuance): Issuance {
    return new Issuance(event);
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
  revoke(options: RevokeOptions = {}): PendingIssuance {
    const event = Registries.revoke({
      credential: this.credential.said,
      registry: this.credential.registry,
      issuance: signedBody(readIssuanceEvent(this.#state)).d,
      timestamp: options.timestamp,
    });
    return pendingRevocation(this, event);
  }

  /**
   * The issuance or the revocation of this credential, once it is anchored. One that is here already is accepted
   * again. Throws, and changes nothing, when it disagrees or is not anchored.
   */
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
      this.#state = next;
      events.set(this, event);
    }
  }
}

export interface IssueArgs {
  registry: Registry;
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

  anchor(issuer: Identifier): PendingIssuance {
    return new PendingIssuanceEvent(this.credential, anchorTransaction(this.transaction, issuer));
  }
}

/** Makes a credential, and its issuance in a registry. */
export function issue(args: IssueArgs): PendingIssuance {
  const { registry, timestamp = new Date() } = args;
  if (!(registry instanceof Registry)) {
    throw new Error("Not a registry made by keri");
  }

  const { id, issuer } = registry;
  const message = Credentials.createCredential({ ...args, issuer, registry: id, timestamp });
  const { d } = signedBody(message);
  return pendingIssuance(message, Registries.issue({ credential: d, registry: id, timestamp }));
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

  return Issuance.from(pendingIssuance(message, issuance).anchor(issuer));
}

/** `issuance` with its revocation, and does not change it. Throws when it is of another, or is not anchored. */
export function loadRevocation(issuance: Issuance, revocation: RegistryMessage, issuer: Identifier): Issuance {
  const { d } = signedBody(readIssuanceEvent(issuance));
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== issuance.credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  verifyEventSaid(body);

  return Issuance.from(pendingRevocation(issuance, revocation).anchor(issuer));
}

/** The same issuance, apart from what is committed to the other one later */
export function copyIssuance(issuance: Issuance): Issuance {
  const event = events.get(issuance);
  if (!event) {
    throw new Error("Not an issuance made by keri");
  }
  return Issuance.from(event);
}

function pendingIssuance(message: CredentialMessage, event: RegistryMessage<IssueEventBody>): PendingIssuance {
  const credential = readCredential(message);
  return new PendingIssuanceEvent(credential, {
    issuer: credential.issuer,
    event,
    before: [message],
    finish: (anchoring) => issued(message, event, anchoring),
    anchoring: null,
  });
}

function pendingRevocation(issuance: Issuance, event: RegistryMessage<RevokeEventBody>): PendingIssuance {
  if (issuance.status === "revoked") {
    throw new Error(`${issuance.credential.said} is revoked already`);
  }

  // Read now, since the issuance can change before this is anchored
  const { credential, issuedAt, anchor, messages } = issuance;
  return new PendingIssuanceEvent(credential, {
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
    anchoring: null,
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

function finishIssuance(event: PendingIssuance): IssuanceState {
  if (!(event instanceof PendingIssuanceEvent)) {
    throw new Error("Not a pending issuance or revocation made by keri");
  }
  return finish(event.transaction);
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
