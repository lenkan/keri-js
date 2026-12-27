import { attachSourceSeal, type EventSeal, findAnchoring, type Identifier } from "../identifiers/main.ts";
import {
  type CredentialMessage,
  type IssuanceEventBody,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryMessage,
  type RevocationEventBody,
  signedBody,
  verifyEventSaid,
} from "../messages/main.ts";
import { type Container, createCredential, readCredential } from "./credential-message.ts";
import { createIssuance, createRevocation } from "./issuance-event.ts";
import type { Registry } from "./registry.ts";
import { finish, PendingTransaction, seal, type Transaction } from "./transaction.ts";

/** Not signed. It counts when the issuer has anchored its seal, and `Credential.from` then takes it. */
export interface PendingCredential {
  /** Of the credential */
  readonly said: string;
  readonly seal: EventSeal;
  readonly acdc: CredentialMessage;
  /** The ACDC and its `iss` */
  readonly messages: readonly KeriMessage[];
}

/** Not signed. `Credential.commit` takes it once the issuer has anchored its seal. */
export interface PendingRevocation {
  /** Of the credential */
  readonly said: string;
  readonly seal: EventSeal;
  /** The ACDC, its `iss` and its `rev` */
  readonly messages: readonly KeriMessage[];
}

export interface IssueArgs {
  issuer: string;
  /** The identifier of the registry */
  registry: string;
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

interface CredentialState {
  readonly acdc: CredentialMessage;
  readonly container: Container;
  readonly status: "issued" | "revoked";
  readonly issuedAt: Date;
  readonly revokedAt: Date | null;
  readonly anchor: KeyEventMessage;
  readonly messages: readonly KeriMessage[];
}

// What each was made from, or was last changed by
const sources = new WeakMap<Credential, { event: PendingCredential | PendingRevocation; issuer: Identifier }>();

// Set by `Credential`, whose constructor is private
let anchorCredential: (event: PendingCredential | PendingRevocation, issuer: Identifier) => Credential;

/** An ACDC that is issued, and maybe revoked: the container and its log. The times are what the issuer says. */
export class Credential {
  #state: CredentialState;

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingCredential | PendingRevocation, issuer: Identifier) {
    this.#state = finishCredential(event, issuer);
    sources.set(this, { event, issuer });
  }

  /** A new credential, pending until the issuer has anchored it: `from` makes the `Credential` */
  static issue(args: IssueArgs): PendingCredential {
    const { timestamp = new Date() } = args;
    const message = createCredential({ ...args, timestamp });
    const { d } = signedBody(message);
    return pendingCredential(message, createIssuance({ credential: d, registry: args.registry, timestamp }));
  }

  /** Throws when the issuer has not anchored the issuance, or the registry. */
  static from(event: PendingCredential, issuer: Identifier): Credential {
    if (!(event instanceof PendingCredentialEvent)) {
      throw new Error("Not a pending credential made by keri");
    }
    const credential = new Credential(event, issuer);
    const { registry } = credential;
    // The identifier of a registry is the SAID of its inception
    if (!findAnchoring(issuer, { i: registry, s: "0", d: registry })) {
      throw new Error(`${issuer.id} has not anchored registry ${registry}`);
    }
    return credential;
  }

  static {
    anchorCredential = (event, issuer) => new Credential(event, issuer);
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

  /** The document itself, whose `body` has the fields as they are written */
  get acdc(): CredentialMessage {
    return this.#state.acdc;
  }

  /** The ACDC, and its issuance and revocation */
  get messages(): readonly KeriMessage[] {
    return this.#state.messages;
  }

  /** Throws when it is revoked already. */
  revoke(options: RevokeOptions = {}): PendingRevocation {
    const event = createRevocation({
      credential: this.said,
      registry: this.registry,
      issuance: signedBody(readIssuanceEvent(this.#state)).d,
      timestamp: options.timestamp,
    });
    return pendingRevocation(this, this.#state.container, event);
  }

  /**
   * The revocation of this credential, with the log of the issuer that has anchored it. One that is here already is
   * accepted again. Throws, and changes nothing, when it disagrees or is not anchored.
   */
  commit(revocation: PendingRevocation, issuer: Identifier): void {
    if (!(revocation instanceof PendingRevocationEvent)) {
      throw new Error("Not a pending revocation made by keri");
    }
    const next = finishCredential(revocation, issuer);
    if (next.container.said !== this.said) {
      throw new Error(`It is of ${next.container.said}, not ${this.said}`);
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

class PendingCredentialEvent extends PendingTransaction<CredentialState> implements PendingCredential {
  readonly acdc: CredentialMessage;

  constructor(acdc: CredentialMessage, transaction: Transaction<CredentialState>) {
    super(transaction);
    this.acdc = acdc;
  }

  get said(): string {
    return signedBody(this.transaction.event).i;
  }
}

class PendingRevocationEvent extends PendingTransaction<CredentialState> implements PendingRevocation {
  get said(): string {
    return signedBody(this.transaction.event).i;
  }
}

/** A credential, from its events and the log of the issuer. Throws when it is not anchored. */
export function loadCredential(
  message: CredentialMessage,
  issuance: RegistryMessage,
  registry: Registry,
  issuer: Identifier,
): Credential {
  const container = readCredential(message);
  if (container.registry !== registry.id || container.issuer !== registry.issuer) {
    throw new Error(`It is not issued in registry ${registry.id} by ${registry.issuer}`);
  }

  const body = signedBody(issuance);
  if (!isIssue(issuance) || body.i !== container.said || !("ri" in body) || body.ri !== registry.id) {
    throw new Error(`Event ${body.d} is not the issuance of ${container.said}`);
  }
  verifyEventSaid(body);

  return anchorCredential(pendingCredential(message, issuance), issuer);
}

/** `credential` with its revocation, and does not change it. Throws when it is of another, or is not anchored. */
export function loadRevocation(credential: Credential, revocation: RegistryMessage, issuer: Identifier): Credential {
  const { d } = signedBody(readIssuanceEvent(credential));
  const body = signedBody(revocation);
  if (!isRevoke(revocation) || body.i !== credential.said || !("p" in body) || body.p !== d) {
    throw new Error(`Event ${body.d} is not the revocation of ${d}`);
  }
  verifyEventSaid(body);

  const container = readCredential(credential.acdc);
  return anchorCredential(pendingRevocation(credential, container, revocation), issuer);
}

/** The same credential, apart from what is committed to the other one later */
export function copyCredential(credential: Credential): Credential {
  const source = sources.get(credential);
  if (!source) {
    throw new Error("Not a credential made by keri");
  }
  return anchorCredential(source.event, source.issuer);
}

function pendingCredential(message: CredentialMessage, event: RegistryMessage<IssuanceEventBody>): PendingCredential {
  return new PendingCredentialEvent(message, {
    issuer: readCredential(message).issuer,
    event,
    before: [message],
    finish: (anchoring) => issued(message, event, anchoring),
  });
}

function pendingRevocation(
  credential: Credential,
  container: Container,
  event: RegistryMessage<RevocationEventBody>,
): PendingRevocation {
  if (credential.status === "revoked") {
    throw new Error(`${credential.said} is revoked already`);
  }

  // Read now, since the credential can change before this is anchored
  const { acdc, issuedAt, anchor, messages } = credential;
  const transaction: Transaction<CredentialState> = {
    issuer: container.issuer,
    event,
    before: messages,
    finish: (anchoring) => ({
      acdc,
      container,
      status: "revoked",
      issuedAt,
      revokedAt: new Date(signedBody(event).dt),
      anchor,
      messages: [...messages, seal(event, anchoring)],
    }),
  };
  return new PendingRevocationEvent(transaction);
}

function issued(
  message: CredentialMessage,
  issuance: RegistryMessage<IssuanceEventBody>,
  anchor: KeyEventMessage,
): CredentialState {
  const iss = seal(issuance, anchor);
  const acdc = attachSourceSeal({ ...message, sourceSeals: [] }, iss);
  return {
    acdc,
    container: readCredential(acdc),
    status: "issued",
    issuedAt: new Date(signedBody(iss).dt),
    revokedAt: null,
    anchor,
    messages: [acdc, iss],
  };
}

function finishCredential(event: PendingCredential | PendingRevocation, issuer: Identifier): CredentialState {
  if (!(event instanceof PendingCredentialEvent || event instanceof PendingRevocationEvent)) {
    throw new Error("Not a pending credential or revocation made by keri");
  }
  return finish(event.transaction, issuer);
}

function readIssuanceEvent({ messages }: Pick<Credential, "messages">): RegistryMessage<IssuanceEventBody> {
  const [, iss] = messages as [CredentialMessage, RegistryMessage<IssuanceEventBody>];
  return iss;
}

function isIssue(message: RegistryMessage): message is RegistryMessage<IssuanceEventBody> {
  return signedBody(message).t === "iss";
}

function isRevoke(message: RegistryMessage): message is RegistryMessage<RevocationEventBody> {
  return signedBody(message).t === "rev";
}
