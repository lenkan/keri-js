/**
 * The public surface.
 *
 * Message constructors are grouped by protocol into four namespaces. Each is an
 * ES module namespace, not a class — `KeyEvent.incept(...)` returns a
 * `KeyEventMessage`, so a class would promise an instance type it can never
 * produce.
 *
 * Namespaces are nouns — the messages. Everything at the top level is a verb or
 * the state a verb acts on, so a pipeline reads without a prefix:
 *
 *     KeyEventLog.empty().append(sign(KeyEvent.incept({ … }), { signers }))
 *
 * Messages are plain values and are never modified: `sign` and the other verbs
 * return a new one. Reading and writing them is `parse`, `encode` and
 * `encodeAttachments`, so none of this needs `keri/cesr`.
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
  Endorsement,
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
  AppendOptions,
  DelegatedInceptArgs,
  DelegatedRotateArgs,
  InceptArgs,
  InteractArgs,
  KeyState,
  ReceiptArgs,
  RotateArgs,
} from "./key-events/main.ts";
export * as KeyEvent from "./key-events/main.ts";
export { KeyEventLog } from "./key-events/main.ts";
export type {
  Ed25519SignerOptions,
  GenerateKeyPairOptions,
  KeyPair,
  Signature,
  Signer,
  Threshold,
  VerifyResult,
} from "./keys/main.ts";
export { ed25519Signer, generateKeyPair, nextKeyDigest, verifySignature } from "./keys/main.ts";
export type {
  CredentialStatus,
  IssueEventArgs,
  RegistryInceptEventArgs,
  RevokeEventArgs,
} from "./registries/main.ts";
export * as Registry from "./registries/main.ts";
export type {
  ExchangeEventArgs,
  ExchangeVerification,
  ExchangeVerificationFailure,
  QueryEventArgs,
  ReplyEventArgs,
} from "./routed-events/main.ts";
export * as RoutedEvent from "./routed-events/main.ts";
export type { SignOptions } from "./signing/main.ts";
export { sign } from "./signing/main.ts";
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
