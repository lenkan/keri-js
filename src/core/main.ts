/**
 * The public surface.
 *
 * You hold verified identifiers, propose events, and add the evidence they need: signatures, receipts and
 * anchors. An event that is not complete is a `PendingEvent`, and an `Identifier`, a verified key event
 * log, only has complete ones:
 *
 *     const inception = Identifier.incept({ keys: [key0.publicKey], next: [key1.publicKeyDigest] });
 *     const alice = Identifier.from(inception.sign(key0));
 *     alice.commit(alice.rotate({ keys: [key1.publicKey], next: [key2.publicKeyDigest] }).sign(key1));
 *
 * Messages are what goes in and out, and are read and written with `parse` and `encode`, so none of
 * this needs `keri/cesr`. A registry and the issuance of a credential are logs too, anchored by the
 * issuer instead of signed, so `anchor` on them gives a `Registry` or an `Issuance`. `commit` is all that
 * changes a log. What is received goes through `verify`,
 * which gives nothing that is not verified.
 */

export type {
  Credential,
  IssueArgs,
  PendingIssuance,
  PendingRegistry,
  PendingRevocation,
  RegistryOptions,
  RevokeOptions,
} from "./credentials/main.ts";
export { Issuance, Registry } from "./credentials/main.ts";
export type {
  DigestSeal,
  EventSeal,
  ExchangeArgs,
  InceptArgs,
  KeyState,
  LogEvent,
  PendingEvent,
  PendingMessage,
  QueryArgs,
  ReplyArgs,
  RotateArgs,
  Seal,
  UnknownSeal,
} from "./identifiers/main.ts";
export { createReceipt, Identifier, propose, SignedMessage, verifyMessage } from "./identifiers/main.ts";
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
} from "./messages/main.ts";
export { encode, encodeAttachments, parse } from "./messages/main.ts";
export { type Problem, type Verification, type VerifyInput, type VerifyKnown, verify } from "./verify.ts";
