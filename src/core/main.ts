/**
 * The public surface.
 *
 * You hold verified identifiers, propose events, and add the evidence they need: signatures, receipts and
 * anchors. An event that is not complete is a `PendingEvent`, and an `Identifier`, a verified key event
 * log, only has complete ones:
 *
 *     const icp = Identifier.incept({ keys: [key0.publicKey], next: [key1.publicKeyDigest] });
 *     const alice = Identifier.from(icp.sign(key0));
 *     alice.commit(alice.rotate({ keys: [key1.publicKey], next: [key2.publicKeyDigest] }).sign(key1));
 *
 * Messages are what goes in and out, and are read and written with `parse` and `encode`, so none of
 * this needs `keri/cesr`. A `Registry` and a `Credential` are logs too, anchored by the issuer instead
 * of signed, so `from` takes the log of the issuer. `commit` is all that changes a log. What is received
 * goes through `verify`, which gives nothing that is not verified.
 */

export type {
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
  KeyState,
  LogEvent,
  PendingCredential,
  PendingEvent,
  PendingMessage,
  PendingRegistry,
  PendingRevocation,
  Problem,
  RegistryOptions,
  RevokeOptions,
  Verification,
  VerifyInput,
  VerifyKnown,
} from "./logs/main.ts";
export {
  Credential,
  createReceipt,
  Identifier,
  propose,
  Registry,
  SignedMessage,
  verify,
  verifyMessage,
} from "./logs/main.ts";
export type {
  CredentialBody,
  CredentialEdges,
  CredentialMessage,
  CredentialRules,
  CredentialSubject,
  DelegatedInceptionEventBody,
  DelegatedRotationEventBody,
  DigestSeal,
  Encodable,
  Endorsement,
  EventSeal,
  ExchangeArgs,
  ExchangeEventBody,
  ExchangeInceptionEventBody,
  ExchangeMessage,
  InceptArgs,
  InceptionEventBody,
  InteractionEventBody,
  IssuanceEventBody,
  IssueArgs,
  KeriMessage,
  KeyEventBody,
  KeyEventMessage,
  Message,
  NonTransferableSignature,
  ParseInput,
  QueryArgs,
  QueryEventBody,
  QueryMessage,
  ReceiptEventBody,
  ReceiptMessage,
  RegistryEventBody,
  RegistryInceptionEventBody,
  RegistryMessage,
  ReplyArgs,
  ReplyEventBody,
  ReplyMessage,
  RevocationEventBody,
  RotateArgs,
  RotationEventBody,
  RoutedEventBody,
  RoutedMessage,
  Seal,
  SourceSeal,
  UnknownMessage,
  UnknownSeal,
} from "./messages/main.ts";
export { encode, encodeAttachments, parse } from "./messages/main.ts";
