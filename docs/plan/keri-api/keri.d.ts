// The API that the seven programs are written against. Nothing here is implemented.

// ---- Keys

export interface Signature {
  publicKey: string;
  /** CESR text, or the plain bytes that a KMS returns. The key says which algorithm it is. */
  signature: string | Uint8Array;
}

export interface Signer {
  readonly publicKey: string;
  sign(raw: Uint8Array): Signature & { signature: string };
}

export interface KeyPair extends Signer {
  readonly privateKey: Uint8Array;
  readonly publicKeyDigest: string;
}

export function generateKeyPair(options?: { nonTransferable?: boolean }): KeyPair;
export function ed25519Signer(privateKey: Uint8Array, options?: { nonTransferable?: boolean }): Signer;
export function digest(input: Uint8Array | string): string;
/** From the plain bytes that WebCrypto or a KMS gives */
export function encodePublicKey(bytes: Uint8Array, options?: { nonTransferable?: boolean }): string;

/** A count, or one weight per key, such as ["1/2", "1/2", "1/2"] */
export type Threshold = number | string[];

// ---- Key event logs

export interface EventSeal {
  identifier: string;
  sequence: number;
  digest: string;
}

/** What a key event anchors: an event in some other log, or the digest of anything */
export type Seal = EventSeal | { digest: string };

export interface InceptArgs {
  /** 1 when left out */
  version?: 1 | 2;
  keys: string[];
  threshold?: Threshold;
  /** Digests of the next keys */
  next: string[];
  nextThreshold?: Threshold;
  witnesses?: string[];
  witnessThreshold?: number;
  delegator?: string;
  /** No interaction events, only rotations */
  establishmentOnly?: boolean;
  /** It may not delegate */
  doNotDelegate?: boolean;
}

export interface RotateArgs {
  keys: string[];
  threshold?: Threshold;
  next: string[];
  nextThreshold?: Threshold;
  /** The whole new set. Unchanged when left out. */
  witnesses?: string[];
  witnessThreshold?: number;
  anchors?: Seal[];
}

export interface KeyState {
  identifier: string;
  version: 1 | 2;
  sequence: number;
  /** The SAID of the last event */
  digest: string;
  keys: string[];
  threshold: Threshold;
  next: string[];
  nextThreshold: Threshold;
  witnesses: string[];
  witnessThreshold: number;
  delegator: string | null;
  establishmentOnly: boolean;
  doNotDelegate: boolean;
}

export function incept(args: InceptArgs): PendingEvent;

/**
 * An event made by someone else, as the next one in `log`, or as an inception without it. Signatures in
 * the message are verified and kept. An event that the log already has is accepted again.
 */
export function propose(message: KeyEventMessage, log?: KeyEventLog | PendingEvent | null): PendingEvent;

/** Every event in it has the signatures, receipts and delegator's anchor that it needs. */
export interface KeyEventLog {
  readonly identifier: string;
  readonly state: KeyState;
  /** The log that its events are anchored in, when it is delegated */
  readonly delegator: KeyEventLog | null;
  readonly messages: readonly KeyEventMessage[];

  rotate(args: RotateArgs): PendingEvent;
  interact(args: { anchors: Seal[] }): PendingEvent;

  exchange(args: ExchangeArgs): PendingMessage;
  reply(args: ReplyArgs): PendingMessage;
  query(args: QueryArgs): PendingMessage;

  /** Receipts that arrive after the commit. A receipt names its event. */
  addReceipt(...receipts: ReceiptMessage[]): KeyEventLog;
  /** Signatures that arrive after the commit, on a copy of an event that is in the log */
  merge(event: KeyEventMessage): KeyEventLog;
}

/** The next event of a log, until it has everything it needs. The events before it can be pending too. */
export interface PendingEvent {
  readonly identifier: string;
  readonly raw: Uint8Array;
  readonly seal: EventSeal;
  /** This event */
  readonly message: KeyEventMessage;
  /** The log, up to and including this event */
  readonly messages: readonly KeyEventMessage[];
  /** The key state as it will be when this is committed */
  readonly state: KeyState;
  readonly anchors: readonly Seal[];

  readonly complete: boolean;
  readonly missing: {
    /** Keys that can still sign. Empty when the threshold is met. */
    signatures: string[];
    /** Witnesses that can still sign. Empty when the threshold is met. */
    receipts: string[];
    /** The delegator, until it has anchored this */
    anchor: string | null;
  };

  // Each of them throws when what is added is not valid, or does not belong here.
  addSignature(signature: Signature): PendingEvent;
  addReceipt(...receipts: ReceiptMessage[]): PendingEvent;
  /** The log of the delegator, where the anchor is looked up */
  addAnchor(delegator: KeyEventLog): PendingEvent;
  /** A copy of this event, with signatures and receipts that someone else has collected */
  merge(event: KeyEventMessage): PendingEvent;

  /** Throws if something is missing. */
  commit(): KeyEventLog;
}

/** A receipt of an event, for a witness to send back */
export function createReceipt(event: PendingEvent, signature: Signature): ReceiptMessage;

// ---- Transaction event logs: a registry is one, and the issuance of a credential is one

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingTransaction<Log> {
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up */
  addAnchor(issuer: KeyEventLog): PendingTransaction<Log>;
  commit(): Log;
}

export interface Registry {
  readonly identifier: string;
  readonly issuer: string;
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

/** The nonce makes the identifier of the registry. Random when left out. */
export function createRegistry(args: { issuer: string; nonce?: string }): PendingTransaction<Registry>;
export function issue(credential: Credential, args?: { timestamp?: Date }): PendingTransaction<Issuance>;

// ---- Credentials: a document, and nothing about its status

export interface CredentialArgs {
  registry: Registry;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  timestamp?: Date;
}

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

export function createCredential(args: CredentialArgs): Credential;

// ---- Routed messages

export interface ExchangeArgs {
  route: string;
  recipient?: string;
  /** The exchange that this answers */
  prior?: string;
  data?: Record<string, unknown>;
  query?: Record<string, unknown>;
  embeds?: Record<string, KeriMessage>;
  timestamp?: Date;
}

export interface ReplyArgs {
  route: string;
  data: Record<string, unknown>;
  timestamp?: Date;
}

export interface QueryArgs {
  route: string;
  query: Record<string, unknown>;
  timestamp?: Date;
}

export interface PendingMessage {
  readonly raw: Uint8Array;
  readonly missing: { signatures: string[] };
  readonly messages: readonly KeriMessage[];
  addSignature(signature: Signature): PendingMessage;
  merge(message: RoutedMessage): PendingMessage;
  commit(): SignedMessage;
}

/** The signatures are verified. */
export interface SignedMessage {
  readonly said: string;
  readonly kind: "query" | "reply" | "exchange";
  readonly sender: string;
  readonly recipient: string | null;
  readonly timestamp: Date;
  readonly route: string;
  readonly query: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly embeds: Readonly<Record<string, KeriMessage>>;
  readonly messages: readonly KeriMessage[];
}

/** Throws if it is not signed by the current keys of `sender`. */
export function verifyMessage(message: RoutedMessage, sender: KeyEventLog | PendingEvent): SignedMessage;

// ---- What goes in and out, not verified

export interface KeyEventMessage {
  readonly kind: "key-event";
  readonly identifier: string;
  readonly sequence: number;
  readonly raw: Uint8Array;
}

export interface ReceiptMessage {
  readonly kind: "receipt";
  readonly identifier: string;
  readonly raw: Uint8Array;
}

export interface RoutedMessage {
  readonly kind: "query" | "reply" | "exchange";
  /** Who it claims to be from */
  readonly sender: string | null;
  readonly route: string;
  readonly query: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly embeds: Readonly<Record<string, KeriMessage>>;
  readonly raw: Uint8Array;
}

export interface OtherMessage {
  readonly kind: "registry" | "credential" | "unknown";
  readonly raw: Uint8Array;
}

export type KeriMessage = KeyEventMessage | ReceiptMessage | RoutedMessage | OtherMessage;

export type Bytes = Uint8Array | ReadableStream<Uint8Array> | string;

export function parse(input: Bytes): AsyncGenerator<KeriMessage>;

/** Anything that has messages: a log, a registry, an issuance, or something pending */
export type Encodable = KeriMessage | { readonly messages: readonly KeriMessage[] };

export function encode(items: readonly Encodable[]): Uint8Array<ArrayBuffer>;
/** For a `CESR-ATTACHMENT` header */
export function encodeAttachments(message: KeriMessage): string;

// ---- Verify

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

/**
 * Where two items disagree, the first one wins, so put what is known before what is received.
 *
 * Logs and earlier results are verified already, so they are not verified again. A log that did not change
 * is the same object in the result. A stream that cannot be read is a problem, not an error.
 */
export function verify(input: readonly (Bytes | Encodable | Verification)[]): Promise<Verification>;
