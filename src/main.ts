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
 * this needs `keri/cesr`. Registries and credentials are still made as messages, in the `Registry` and
 * `Credential` namespaces.
 */

export type {
  CredentialArgs,
  CredentialBody,
  CredentialEdges,
  CredentialRules,
  CredentialSubject,
} from "./credentials/main.ts";
export * as Credential from "./credentials/main.ts";
export type {
  CredentialMessage,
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
  EventSeal,
  ExchangeArgs,
  InceptArgs,
  KeyEventLog,
  KeyState,
  PendingEvent,
  PendingMessage,
  QueryArgs,
  ReplyArgs,
  RotateArgs,
  Seal,
  SignedMessage,
  Threshold,
} from "./logs/main.ts";
export { createReceipt, incept, propose, verifyMessage } from "./logs/main.ts";
export type {
  CredentialStatus,
  IssueEventArgs,
  RegistryInceptEventArgs,
  RevokeEventArgs,
} from "./registries/main.ts";
export * as Registry from "./registries/main.ts";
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
