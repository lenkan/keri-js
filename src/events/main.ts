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
export { isCredentialBody, isKeyEventBody, isReceiptBody, isRegistryBody, isRoutedBody } from "./body.ts";
export {
  DUMMY_SAID,
  DUMMY_VERSION,
  type EncodeEventArgs,
  encodeEvent,
  formatDate,
  randomNonce,
  timestamp,
  type VerifyEventSaidArgs,
  verifyEventSaid,
} from "./encode.ts";
export type {
  CredentialMessage,
  Endorsement,
  KeriMessage,
  KeyEventMessage,
  Message,
  ReceiptMessage,
  RegistryMessage,
  RoutedMessage,
  SourceSeal,
  UnknownMessage,
} from "./message.ts";
export {
  bodyOf,
  credentialMessage,
  keyEventMessage,
  receiptMessage,
  registryMessage,
  routedMessage,
  serialize,
} from "./message.ts";
export { parse } from "./read.ts";
export { type SaidArgs, saidify } from "./said.ts";
export { encode, encodeAttachments } from "./write.ts";
