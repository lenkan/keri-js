import { encodeUtf8, VersionString } from "../cesr/main.ts";
import type { Signature } from "../keys/main.ts";
import type { CredentialBody, KeyEventBody, ReceiptEventBody, RegistryEventBody, RoutedEventBody } from "./body.ts";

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
