import { decodeUtf8, encodeUtf8, VersionString } from "../cesr/main.ts";
import type { Signature } from "../keys/main.ts";
import {
  type CredentialBody,
  isCredentialBody,
  isKeyEventBody,
  isReceiptBody,
  isRegistryBody,
  isRoutedBody,
  type KeyEventBody,
  type ReceiptEventBody,
  type RegistryEventBody,
  type RoutedEventBody,
} from "./body.ts";

export interface Message<B = Record<string, unknown>> {
  readonly body: B;
  /** Exactly as received, and what is signed */
  readonly raw: Uint8Array;
}

export interface SourceSeal {
  /** Only in a triple. A couple means the event is in the log of the identifier that is implied. */
  readonly i?: string;
  readonly s: string;
  readonly d: string;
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
  readonly couples: readonly Signature[];
}

export interface RoutedMessage<B extends RoutedEventBody = RoutedEventBody> extends Message<B> {
  readonly kind: "routed";
  readonly endorsements: readonly Endorsement[];
  readonly couples: readonly Signature[];
  readonly embeds: Readonly<Record<string, KeriMessage>>;
}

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
}

export type KeriMessage =
  KeyEventMessage | ReceiptMessage | RoutedMessage | RegistryMessage | CredentialMessage | UnknownMessage;

/** Writes a body with the size its version string declares. */
export function serialize(body: { readonly v: string; readonly [key: string]: unknown }): Uint8Array {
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
  return { kind: "routed", body, raw: serialize(body), endorsements: [], couples: [], embeds };
}

export function registryMessage<B extends RegistryEventBody>(body: B): RegistryMessage<B> {
  return { kind: "registry", body, raw: serialize(body), sourceSeals: [] };
}

export function credentialMessage(body: CredentialBody): CredentialMessage {
  return { kind: "credential", body, raw: serialize(body), sourceSeals: [] };
}

/**
 * The body of a message, read from the bytes that are signed.
 *
 * What a signature covers is `raw`, so anything that verifies must decide from this and not from
 * `message.body`, which a caller could have changed after the fact.
 */
export function bodyOf<M extends KeriMessage>(message: M): M["body"] {
  const body: unknown = JSON.parse(decodeUtf8(message.raw));
  const fields = typeof body === "object" && body !== null && !Array.isArray(body) ? body : null;

  const valid =
    fields !== null &&
    {
      "key-event": isKeyEventBody,
      receipt: isReceiptBody,
      routed: isRoutedBody,
      registry: isRegistryBody,
      credential: isCredentialBody,
      unknown: () => true,
    }[message.kind](fields as Record<string, unknown>);

  if (!valid) {
    throw new Error(`The bytes of the message are not a ${message.kind} message`);
  }

  return body as M["body"];
}
