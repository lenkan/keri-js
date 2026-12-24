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
 * issuer instead of signed. What is received goes through `verify`, which gives logs and nothing that is
 * not verified.
 */

export type {
  Couple,
  CredentialBody,
  CredentialEdges,
  CredentialMessage,
  CredentialRules,
  CredentialSubject,
  DipEventBody,
  DrtEventBody,
  Encodable,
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
export { encode, encodeAttachments, parse } from "./events/main.ts";
export type {
  GenerateKeyPairOptions,
  KeyPair,
  PublicKeyOptions,
  Signature,
  Signer,
} from "./keys/main.ts";
export { digest, ed25519Signer, encodePublicKey, generateKeyPair } from "./keys/main.ts";
export type {
  Credential,
  CredentialArgs,
  DigestSeal,
  EventSeal,
  ExchangeArgs,
  InceptArgs,
  Issuance,
  KeyEventLog,
  KeyState,
  PendingEvent,
  PendingMessage,
  PendingTransaction,
  Problem,
  QueryArgs,
  Registry,
  ReplyArgs,
  RotateArgs,
  Seal,
  SignedMessage,
  Threshold,
  UnknownSeal,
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
  verify,
  verifyMessage,
} from "./logs/main.ts";
