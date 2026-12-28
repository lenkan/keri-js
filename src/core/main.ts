/**
 * The public surface.
 *
 * You hold an `Identifier`, a verified key event log, and everything starts from it. Each method on it makes an
 * event, which you sign. A `KeyEvent` goes into the log, with `commit`:
 *
 *     const icp = Identifier.incept({ keys: [key0.publicKey], next: [key1.publicKeyDigest] });
 *     const acme = Identifier.from(icp.sign(key0));
 *     const registry = acme.commit(acme.createRegistry().sign(key0));
 *     const credential = acme.commit(acme.issue({ registry: registry.id, schema, claims }).sign(key0));
 *
 * A `RoutedEvent` goes to someone else. `sign`, `attach` and `anchor` change an event, and only `commit` changes a
 * log. Messages are what goes in and out, and are read and written with `parse` and `encode`, so none of this needs
 * `keri/cesr`. What is received goes through `verify`, which gives nothing that is not verified.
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
  Credential,
  Issuance,
  KeyEvent,
  KeyState,
  Problem,
  Registration,
  Registry,
  RegistryOptions,
  Revocation,
  RevokeOptions,
  RoutedEvent,
  Verification,
  VerifyInput,
  VerifyKnown,
} from "./logs/main.ts";
export { createReceipt, Identifier, propose, verify, verifyMessage } from "./logs/main.ts";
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
