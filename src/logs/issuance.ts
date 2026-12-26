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
import { isRegistry, type Registry } from "./registry.ts";
import {
  anchorTransaction,
  finish,
  PendingTransaction,
  requireAnchoring,
  seal,
  type Transaction,
} from "./transaction.ts";

/** An issuance or a revocation. Not signed: it counts when the issuer has anchored its seal. */
export interface PendingIssuance {
  readonly credential: Credential;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingIssuance;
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

export interface IssueOptions {
  timestamp?: Date;
}

export interface RevokeOptions {
  timestamp?: Date;
}

type IssuanceState = Pick<Issuance, "credential" | "status" | "issuedAt" | "revokedAt" | "anchor" | "messages">;

// Issuances are only made here, so one that is not of this class was not anchored.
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

export const Issuance: { from(event: PendingIssuance): Issuance } = {
  from(event) {
    return new IssuanceLog(finishIssuance(event));
  },
};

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

export function isIssuance(value: object): value is Issuance {
  return value instanceof IssuanceLog;
}

/** The same issuance, apart from what is committed to the other one later */
export function copyIssuance(issuance: Issuance): Issuance {
  return new IssuanceLog(snapshot(issuance));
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

function finishIssuance(event: PendingIssuance): IssuanceState {
  if (!(event instanceof PendingIssuanceEvent)) {
    throw new Error("Not a pending issuance or revocation made by keri");
  }
  return finish(event.transaction);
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
