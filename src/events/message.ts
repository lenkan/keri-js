import { decodeUtf8, encodeUtf8, VersionString } from "../cesr/main.ts";
import {
  type CredentialBody,
  checkBody,
  type ExchangeEventBody,
  type ExchangeInceptEventBody,
  isFieldMap,
  type KeyEventBody,
  type QueryEventBody,
  type ReceiptEventBody,
  type RegistryEventBody,
  type ReplyEventBody,
  type RoutedEventBody,
} from "./body.ts";

export interface Message<B = Record<string, unknown>> {
  readonly body: B;
  /** Exactly as received, and what is signed */
  readonly raw: Uint8Array<ArrayBuffer>;
}

export interface SourceSeal {
  /** Only in a triple. A couple means the event is in the log of the identifier that is implied. */
  readonly i?: string;
  readonly s: string;
  readonly d: string;
}

/** A signature with the key that made it, both in CESR text, as a non-transferable signer attaches it */
export interface Couple {
  readonly publicKey: string;
  readonly signature: string;
}

export interface Endorsement {
  readonly i: string;
  /** Left out when the signatures are of the latest establishment event */
  readonly establishment?: { readonly s: string; readonly d: string };
  readonly signatures: readonly string[];
}

export interface KeyEventMessage<B extends KeyEventBody = KeyEventBody> extends Message<B> {
  readonly kind: "key-event";
  readonly signatures: readonly string[];
  readonly witnessSignatures: readonly string[];
  readonly sourceSeals: readonly SourceSeal[];
  readonly firstSeen?: { readonly fn: string; readonly dt: string };
}

export interface ReceiptMessage extends Message<ReceiptEventBody> {
  readonly kind: "receipt";
  readonly witnessSignatures: readonly string[];
  readonly couples: readonly Couple[];
}

type RoutedKind<B> = B extends { t: "qry" } ? "query" : B extends { t: "rpy" } ? "reply" : "exchange";

interface RoutedMessageOf<B extends RoutedEventBody> extends Message<B> {
  readonly kind: RoutedKind<B>;
  readonly endorsements: readonly Endorsement[];
  readonly couples: readonly Couple[];
  readonly embeds: Readonly<Record<string, KeriMessage>>;
}

/** A query, a reply or an exchange: the messages that are addressed by a route */
export type RoutedMessage<B extends RoutedEventBody = RoutedEventBody> = RoutedEventBody extends B
  ?
      | RoutedMessageOf<QueryEventBody>
      | RoutedMessageOf<ReplyEventBody>
      | RoutedMessageOf<ExchangeEventBody | ExchangeInceptEventBody>
  : RoutedMessageOf<B>;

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
  return { kind: "receipt", body, raw: serialize(body), witnessSignatures: [], couples: [] };
}

export function routedMessage<B extends RoutedEventBody>(
  body: B,
  embeds: Readonly<Record<string, KeriMessage>> = {},
): RoutedMessage<B> {
  const kind = body.t === "qry" ? "query" : body.t === "rpy" ? "reply" : "exchange";
  return { kind, body, raw: serialize(body), endorsements: [], couples: [], embeds } as unknown as RoutedMessage<B>;
}

export function registryMessage<B extends RegistryEventBody>(body: B): RegistryMessage<B> {
  return { kind: "registry", body, raw: serialize(body), sourceSeals: [] };
}

export function credentialMessage(body: CredentialBody): CredentialMessage {
  return { kind: "credential", body, raw: serialize(body), sourceSeals: [] };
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
export function bodyOf<M extends KeriMessage>(message: M): M["body"] {
  const body: unknown = JSON.parse(decodeUtf8(message.raw));

  if (!isFieldMap(body) || (message.kind !== "unknown" && checkBody(body).kind !== message.kind)) {
    throw new Error(`The bytes of the message are not a ${message.kind} message`);
  }

  return body as M["body"];
}
