/**
 * Turning a KERI message body into bytes: version string, canonical
 * serialisation, and the SAID that commits to the result.
 *
 * Shared by every protocol submodule — a `vcp` and an `icp` are sized and
 * saidified the same way.
 */
export type { ParseInput } from "../cesr/main.ts";
export type {
  CredentialBody,
  CredentialEdges,
  CredentialRules,
  CredentialSubject,
  DipEventBody,
  DrtEventBody,
  ExchangeEventBody,
  ExchangeInceptEventBody,
  InceptEventBody,
  InteractEventBody,
  IssueEventBody,
  KeyEventBody,
  QueryEventBody,
  ReceiptEventBody,
  RegistryEventBody,
  RegistryInceptEventBody,
  ReplyEventBody,
  RevokeEventBody,
  RotateEventBody,
  RoutedEventBody,
} from "./body.ts";
export {
  ACDC_VERSION_STRING,
  encodeEvent,
  KERI_VERSION_STRINGS,
  type KeriVersion,
  randomNonce,
  timestamp,
  verifyEventSaid,
} from "./encode.ts";
export { verifyKeyOrder } from "./key-order.ts";
export type {
  CredentialMessage,
  Endorsement,
  ExchangeMessage,
  KeriMessage,
  KeyEventMessage,
  Message,
  NonTransferableSignature,
  QueryMessage,
  ReceiptMessage,
  RegistryMessage,
  ReplyMessage,
  RoutedMessage,
  SourceSeal,
  UnknownMessage,
} from "./message.ts";
export {
  credentialMessage,
  exchangeMessage,
  isRouted,
  keyEventMessage,
  queryMessage,
  receiptMessage,
  registryMessage,
  replyMessage,
  serialize,
  signedBody,
} from "./message.ts";
export { parse } from "./read.ts";
export { saidify } from "./said.ts";
export { type Encodable, encode, encodeAttachments } from "./write.ts";
