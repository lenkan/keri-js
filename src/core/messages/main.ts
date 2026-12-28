/**
 * The messages of every protocol: the fields each version gives them, making, reading and writing them, and the
 * SAID that commits to a body. What they mean is up to `logs`.
 */
export type { ParseInput } from "../../cesr/main.ts";
export type {
  CredentialBody,
  CredentialEdges,
  CredentialRules,
  CredentialSubject,
  DelegatedInceptionEventBody,
  DelegatedRotationEventBody,
  ExchangeEventBody,
  ExchangeInceptionEventBody,
  InceptionEventBody,
  InteractionEventBody,
  IssuanceEventBody,
  KeyEventBody,
  QueryEventBody,
  ReceiptEventBody,
  RegistryEventBody,
  RegistryInceptionEventBody,
  ReplyEventBody,
  RevocationEventBody,
  RotationEventBody,
  RoutedEventBody,
} from "./body.ts";
export {
  type Container,
  createCredential,
  type IssueArgs,
  readCredential,
  readEdges,
} from "./credential-message.ts";
export { type Encodable, encode, encodeAttachments } from "./encode.ts";
export { encodeEvent, verifyEventSaid } from "./encode-event.ts";
export {
  createInception,
  createInteraction,
  createRotation,
  type InceptArgs,
  isDelegated,
  isInception,
  isRotation,
  type RotateArgs,
} from "./key-event.ts";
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
export { exchangeMessage, isRouted, keyEventMessage, requireMessage, serialize, signedBody } from "./message.ts";
export { parse } from "./parse.ts";
export { receipt } from "./receipt-event.ts";
export { createIssuance, createRegistryInception, createRevocation } from "./registry-event.ts";
export {
  createExchange,
  createQuery,
  createReply,
  type ExchangeArgs,
  type QueryArgs,
  type ReplyArgs,
} from "./routed-event.ts";
export { saidify } from "./said.ts";
export {
  attachSourceSeal,
  createSeal,
  type DigestSeal,
  decodeSeal,
  type EventSeal,
  type Seal,
  type UnknownSeal,
} from "./seal.ts";
export { isMessageType } from "./versions/resolve.ts";
