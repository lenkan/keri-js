/**
 * The public surface.
 *
 * You hold verified logs, propose events, and add the evidence they need: signatures, receipts and
 * anchors. An event that is not complete is a `PendingEvent`, and a `KeyEventLog` only has complete
 * ones:
 *
 *     const log = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key).commit();
 *
 * Messages are what goes in and out, and are read and written with `parse` and `encode`, so none of
 * this needs `keri/cesr`. A registry and the issuance of a credential are logs too, anchored by the
 * issuer instead of signed. What is received goes through `verify`, which gives logs and nothing that is
 * not verified.
 */

export type {
  CredentialBody,
  CredentialEdges,
  CredentialMessage,
  CredentialRules,
  CredentialSubject,
  DipEventBody,
  DrtEventBody,
  Encodable,
  Endorsement,
  ExchangeEventBody,
  ExchangeInceptEventBody,
  ExchangeMessage,
  InceptEventBody,
  InteractEventBody,
  IssueEventBody,
  KeriMessage,
  KeyEventBody,
  KeyEventMessage,
  Message,
  NonTransferableSignature,
  ParseInput,
  QueryEventBody,
  QueryMessage,
  ReceiptEventBody,
  ReceiptMessage,
  RegistryEventBody,
  RegistryInceptEventBody,
  RegistryMessage,
  ReplyEventBody,
  ReplyMessage,
  RevokeEventBody,
  RotateEventBody,
  RoutedEventBody,
  RoutedMessage,
  SourceSeal,
  UnknownMessage,
} from "./events/main.ts";
export { encode, encodeAttachments, parse } from "./events/main.ts";
export type { DigestSeal, EventSeal, InceptArgs, RotateArgs, Seal, UnknownSeal } from "./key-events/main.ts";
export type {
  Ed25519Signer,
  Ed25519SignerOptions,
  GenerateKeyPairOptions,
  KeyPair,
  PublicKeyOptions,
  Signature,
  Signer,
  Threshold,
} from "./keys/main.ts";
export { digest, ed25519Signer, encodePublicKey, generateKeyPair } from "./keys/main.ts";
export type {
  Credential,
  CredentialArgs,
  Issuance,
  IssueOptions,
  KeyEventLog,
  KeyState,
  LogEvent,
  PendingEvent,
  PendingMessage,
  PendingTransaction,
  Problem,
  Registry,
  RegistryOptions,
  RevokeOptions,
  SignedMessage,
  Verification,
  VerifyInput,
} from "./logs/main.ts";
export {
  createCredential,
  createReceipt,
  createRegistry,
  incept,
  issue,
  propose,
  revoke,
  verify,
  verifyMessage,
} from "./logs/main.ts";
export type { ExchangeArgs, QueryArgs, ReplyArgs } from "./routed-events/main.ts";
