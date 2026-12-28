/**
 * The messages of every protocol: the fields each version gives them, making, reading and writing them, and the
 * SAID that commits to a body. What they mean is up to `logs`.
 */
export { serialize } from "../../cesr/internal.ts";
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
export { isDelegated, isInception, isRotation, saidifyBody, verifyBodySaid } from "./body.ts";
export {
  createCredential,
  createExchange,
  createInception,
  createInteraction,
  createIssuance,
  createQuery,
  createRegistryInception,
  createReply,
  createRevocation,
  createRotation,
  type ExchangeArgs,
  type InceptArgs,
  type IssueArgs,
  type QueryArgs,
  type ReplyArgs,
  type RotateArgs,
  receipt,
} from "./create-message.ts";
export { type Container, readCredential, readEdges } from "./credential-message.ts";
export { type Encodable, encode, encodeAttachments } from "./encode.ts";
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
export { isRouted, requireMessage, signedBody } from "./message.ts";
export { parse } from "./parse.ts";
export { saidify } from "./said.ts";
export {
  attachSourceSeal,
  type DigestSeal,
  decodeSeal,
  type EventSeal,
  type Seal,
  type UnknownSeal,
} from "./seal.ts";
export { isMessageType } from "./versions/resolve.ts";
