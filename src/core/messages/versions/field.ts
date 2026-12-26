import { type CodeTable, decodePrimitive, digests, identifiers, keys } from "../../../cesr/main.ts";
import type { EncodedThreshold } from "../../keys/main.ts";

export interface Field<T = unknown> {
  readonly name: string;
  /** Whether the value is the digest of the message. `derived` is only so when it holds a digest. */
  readonly said?: "always" | "derived";
  /** The only value it can hold */
  readonly value?: T;
  readonly is: (value: unknown) => value is T;
}

export interface OptionalField<T = unknown> extends Field<T> {
  readonly optional: true;
}

/** In the order they are written. */
export type Fields = Readonly<Record<string, Field>>;

export interface MessageDefinition {
  readonly kind: "key-event" | "receipt" | "query" | "reply" | "exchange" | "registry" | "credential";
  readonly fields: Fields;
}

export interface ProtocolVersion {
  readonly protocol: string;
  readonly major: number;
  /** By a name of our own, that is not in the message */
  readonly messages: Readonly<Record<string, MessageDefinition>>;
}

type FieldValue<F> = F extends Field<infer T> ? T : never;
type OptionalLabels<F extends Fields> = { [L in keyof F]: F[L] extends OptionalField ? L : never }[keyof F];

/** The body that a declaration describes */
export type DefinedBody<D extends MessageDefinition> = {
  -readonly [L in Exclude<keyof D["fields"], OptionalLabels<D["fields"]>>]: FieldValue<D["fields"][L]>;
} & {
  -readonly [L in OptionalLabels<D["fields"]>]?: FieldValue<D["fields"][L]>;
};

export type FieldMap = Record<string, unknown>;

const HEX = /^[0-9a-f]+$/;

function isText(value: unknown): value is string {
  return typeof value === "string";
}

function isHex(value: unknown): value is string {
  return isText(value) && HEX.test(value);
}

export function isFieldMap(value: unknown): value is FieldMap {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPrimitive(table: CodeTable): (value: unknown) => value is string {
  return (value): value is string => {
    if (!isText(value)) {
      return false;
    }
    try {
      decodePrimitive(table, value);
      return true;
    } catch {
      return false;
    }
  };
}

export const isDigest = isPrimitive(digests);

function isList<T>(is: (value: unknown) => value is T): (value: unknown) => value is T[] {
  return (value): value is T[] => Array.isArray(value) && value.every(is);
}

function isEmptyOr(is: (value: unknown) => value is string): (value: unknown) => value is string {
  return (value): value is string => value === "" || is(value);
}

function isThreshold(value: unknown): value is EncodedThreshold {
  return isHex(value) || isList(isText)(value);
}

function text(name: string): Field<string> {
  return { name, is: isText };
}

function hex(name: string): Field<string> {
  return { name, is: isHex };
}

function primitive(name: string, table: CodeTable): Field<string> {
  return { name, is: isPrimitive(table) };
}

function primitiveOrEmpty(name: string, table: CodeTable): Field<string> {
  return { name, is: isEmptyOr(isPrimitive(table)) };
}

function primitives(name: string, table: CodeTable): Field<string[]> {
  return { name, is: isList(isPrimitive(table)) };
}

function texts(name: string): Field<string[]> {
  return { name, is: isList(isText) };
}

function threshold(name: string): Field<EncodedThreshold> {
  return { name, is: isThreshold };
}

function map(name: string): Field<FieldMap> {
  return { name, is: isFieldMap };
}

/** A block, or only its SAID when it is not disclosed */
export function section<T extends object>(name: string): Field<string | T> {
  return { name, is: (value): value is string | T => isDigest(value) || isFieldMap(value) };
}

export function optional<T>(field: Field<T>): OptionalField<T> {
  return { ...field, optional: true };
}

export function type<T extends string>(value: T): Field<T> {
  return { name: "type", value, is: (other): other is T => other === value };
}

export const versionString = text("version string");
export const said: Field<string> = { ...primitive("SAID", digests), said: "always" };
export const timestamp = text("timestamp");
export const nonce = text("nonce");

export const identifier = primitive("identifier", identifiers);
/** The SAID of the inception, or the only key of the identifier */
export const inceptedIdentifier: Field<string> = { ...primitive("identifier", identifiers), said: "derived" };
/** Never a key, since a key alone would not commit to the delegator or the issuer */
export const derivedIdentifier: Field<string> = { ...primitive("identifier", digests), said: "always" };
export const delegator = primitive("delegator", identifiers);
export const sequenceNumber = hex("sequence number");
export const priorEvent = primitive("SAID of the prior event", digests);
export const signingThreshold = threshold("signing threshold");
export const signingKeys = primitives("signing keys", keys);
export const nextThreshold = threshold("next threshold");
export const nextKeyDigests = primitives("next key digests", digests);
export const backerThreshold = hex("backer threshold");
export const backers = primitives("backers", keys);
export const removedBackers = primitives("removed backers", keys);
export const addedBackers = primitives("added backers", keys);
export const configTraits = texts("configuration traits");
export const seals: Field<FieldMap[]> = { name: "seals", is: isList(isFieldMap) };

export const receiptedEvent = primitive("SAID of the receipted event", digests);

export const sender = primitive("sender", identifiers);
export const senderOrEmpty = primitiveOrEmpty("sender", identifiers);
export const recipientOrEmpty = primitiveOrEmpty("recipient", identifiers);
export const exchangeOrEmpty = primitiveOrEmpty("SAID of the first message of the exchange", digests);
export const priorMessageOrEmpty = primitiveOrEmpty("SAID of the prior message", digests);
export const route = text("route");
export const replyRoute = text("reply route");
export const query = map("query");
export const attributes = map("attributes");
export const embeds = map("embedded messages") as Field<Record<string, string | FieldMap>>;

export const issuer = primitive("issuer", identifiers);
export const registry = primitive("registry", digests);
export const credential = primitive("SAID of the credential", digests);
export const schema = primitive("SAID of the schema", digests);
