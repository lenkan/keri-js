import { decodeUtf8, encodeUtf8, VersionString } from "../../cesr/main.ts";
import {
  type CredentialBody,
  checkBody,
  type ExchangeEventBody,
  type ExchangeInceptionEventBody,
  isFieldMap,
  type KeyEventBody,
  type QueryEventBody,
  type ReceiptEventBody,
  type RegistryEventBody,
  type ReplyEventBody,
} from "./body.ts";

export interface Message<B = Record<string, unknown>> {
  readonly body: B;
  /** Exactly as received, and what is signed */
  readonly raw: Uint8Array<ArrayBuffer>;
}

/** Points at the event that proves a message */
export interface SourceSeal {
  /** Left out when the event is in the log of the identifier that is implied */
  readonly id?: string;
  readonly sequence: number;
  readonly digest: string;
}

/** By a key that is an identifier of its own and never rotates, such as a witness. Both are CESR text. */
export interface NonTransferableSignature {
  readonly publicKey: string;
  readonly signature: string;
}

/** Signatures by an identifier that has a log */
export interface Endorsement {
  readonly id: string;
  /** Left out when the signatures are of the latest establishment event */
  readonly establishment?: { readonly sequence: number; readonly digest: string };
  readonly signatures: readonly string[];
}

export interface KeyEventMessage<B extends KeyEventBody = KeyEventBody> extends Message<B> {
  readonly kind: "key-event";
  readonly signatures: readonly string[];
  readonly witnessSignatures: readonly string[];
  readonly sourceSeals: readonly SourceSeal[];
  /** When the sender of a replay saw the event, and as which one in its order */
  readonly firstSeen?: { readonly ordinal: number; readonly timestamp: string };
}

export interface ReceiptMessage extends Message<ReceiptEventBody> {
  readonly kind: "receipt";
  readonly witnessSignatures: readonly string[];
  readonly nonTransferableSignatures: readonly NonTransferableSignature[];
}

export interface QueryMessage extends Message<QueryEventBody> {
  readonly kind: "query";
  readonly endorsements: readonly Endorsement[];
  readonly nonTransferableSignatures: readonly NonTransferableSignature[];
}

export interface ReplyMessage extends Message<ReplyEventBody> {
  readonly kind: "reply";
  readonly endorsements: readonly Endorsement[];
  readonly nonTransferableSignatures: readonly NonTransferableSignature[];
}

export interface ExchangeMessage extends Message<ExchangeEventBody | ExchangeInceptionEventBody> {
  readonly kind: "exchange";
  readonly endorsements: readonly Endorsement[];
  readonly nonTransferableSignatures: readonly NonTransferableSignature[];
  readonly embeds: Readonly<Record<string, KeriMessage>>;
}

/** The messages that are addressed by a route */
export type RoutedMessage = QueryMessage | ReplyMessage | ExchangeMessage;

export interface RegistryMessage<B extends RegistryEventBody = RegistryEventBody> extends Message<B> {
  readonly kind: "registry";
  readonly sourceSeals: readonly SourceSeal[];
}

export interface CredentialMessage extends Message<CredentialBody> {
  readonly kind: "credential";
  readonly sourceSeals: readonly SourceSeal[];
}

/** Anything that is not a well formed message of a kind above. */
export interface UnknownMessage extends Message {
  readonly kind: "unknown";
  readonly problem: string;
}

export type KeriMessage =
  KeyEventMessage | ReceiptMessage | RoutedMessage | RegistryMessage | CredentialMessage | UnknownMessage;

/** Writes a body with the size its version string declares. */
export function serialize(body: { readonly v: string; readonly [key: string]: unknown }): Uint8Array<ArrayBuffer> {
  const version = VersionString.parse(body.v);
  const size = encodeUtf8(JSON.stringify(body)).length;
  return encodeUtf8(JSON.stringify({ ...body, v: new VersionString({ ...version, size }).text }));
}

export function keyEventMessage<B extends KeyEventBody>(body: B): KeyEventMessage<B> {
  return { kind: "key-event", body, raw: serialize(body), signatures: [], witnessSignatures: [], sourceSeals: [] };
}

export function receiptMessage(body: ReceiptEventBody): ReceiptMessage {
  return { kind: "receipt", body, raw: serialize(body), witnessSignatures: [], nonTransferableSignatures: [] };
}

export function queryMessage(body: QueryEventBody): QueryMessage {
  return { kind: "query", body, raw: serialize(body), endorsements: [], nonTransferableSignatures: [] };
}

export function replyMessage(body: ReplyEventBody): ReplyMessage {
  return { kind: "reply", body, raw: serialize(body), endorsements: [], nonTransferableSignatures: [] };
}

export function exchangeMessage(
  body: ExchangeEventBody | ExchangeInceptionEventBody,
  embeds: Readonly<Record<string, KeriMessage>> = {},
): ExchangeMessage {
  return { kind: "exchange", body, raw: serialize(body), endorsements: [], nonTransferableSignatures: [], embeds };
}

export function registryMessage<B extends RegistryEventBody>(body: B): RegistryMessage<B> {
  return { kind: "registry", body, raw: serialize(body), sourceSeals: [] };
}

export function credentialMessage(body: CredentialBody): CredentialMessage {
  return { kind: "credential", body, raw: serialize(body), sourceSeals: [] };
}

/** For what JavaScript can pass, such as the bytes that were received */
export function requireMessage(value: unknown): asserts value is KeriMessage {
  // A routed event has a kind too
  if (typeof value === "object" && value !== null && "kind" in value && !("message" in value)) {
    return;
  }

  const got =
    value instanceof Uint8Array
      ? "bytes"
      : typeof value === "object" && value !== null && "message" in value
        ? "an event, so pass its `message`"
        : value === null
          ? "null"
          : typeof value;
  throw new TypeError(`Expected a message, such as one from parse(), and got ${got}`);
}

export function isRouted(message: KeriMessage): message is RoutedMessage {
  return message.kind === "query" || message.kind === "reply" || message.kind === "exchange";
}

/**
 * The body of a message, read from the bytes that are signed.
 *
 * What a signature covers is `raw`, so anything that verifies must decide from this and not from
 * `message.body`, which a caller could have changed after the fact.
 */
export function signedBody<M extends KeriMessage>(message: M): M["body"] {
  const body: unknown = JSON.parse(decodeUtf8(message.raw));

  if (!isFieldMap(body) || (message.kind !== "unknown" && checkBody(body).kind !== message.kind)) {
    throw new Error(`The bytes of the message are not a ${message.kind} message`);
  }

  return body as M["body"];
}
