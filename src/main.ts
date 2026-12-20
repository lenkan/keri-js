/**
 * The public surface.
 *
 * You hold verified logs, propose events, and add the evidence they need: signatures, receipts and
 * anchors. An event that is not complete is a `PendingEvent`, and a `KeyEventLog` only has complete
 * ones:
 *
 *     const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
 *     const log = inception.addSignature(key.sign(inception.raw)).commit();
 *
 * Messages are what goes in and out, and are read and written with `parse` and `encode`, so none of
 * this needs `keri/cesr`. A registry and the issuance of a credential are logs too, anchored by the
 * issuer instead of signed.
 */

export type {
  CredentialBody,
  CredentialEdges,
  CredentialMessage,
  CredentialRules,
  CredentialSubject,
  DipEventBody,
  DrtEventBody,
  ExchangeEventBody,
  ExchangeInceptEventBody,
  InceptEventBody,
  InteractEventBody,
  IssueEventBody,
  KeriMessage,
  KeyEventBody,
  KeyEventMessage,
  Message,
  ParseInput,
  QueryEventBody,
  ReceiptEventBody,
  ReceiptMessage,
  RegistryEventBody,
  RegistryInceptEventBody,
  RegistryMessage,
  ReplyEventBody,
  RevokeEventBody,
  RotateEventBody,
  RoutedEventBody,
  RoutedMessage,
  SourceSeal,
  UnknownMessage,
} from "./events/main.ts";
export { encode, encodeAttachments, parse, saidify } from "./events/main.ts";
export type {
  Ed25519SignerOptions,
  GenerateKeyPairOptions,
  KeyPair,
  Signature,
  Signer,
  VerifyResult,
} from "./keys/main.ts";
export { digest, ed25519Signer, generateKeyPair, verifySignature } from "./keys/main.ts";
export type {
  AddedSignature,
  Credential,
  CredentialArgs,
  EventSeal,
  ExchangeArgs,
  InceptArgs,
  Issuance,
  KeyEventLog,
  KeyState,
  PendingEvent,
  PendingMessage,
  PendingTransaction,
  QueryArgs,
  Registry,
  ReplyArgs,
  RotateArgs,
  Seal,
  SignedMessage,
  Threshold,
} from "./logs/main.ts";
export {
  createCredential,
  createReceipt,
  createRegistry,
  incept,
  issue,
  propose,
  verifyMessage,
} from "./logs/main.ts";
export type {
  CheckStatus,
  CredentialCheck,
  CredentialCheckId,
  CredentialEdge,
  CredentialVerification,
  IdentifierVerification,
  RegistryVerification,
  VerifyInput,
  VerifyReport,
} from "./verification/main.ts";
export { verify } from "./verification/main.ts";
