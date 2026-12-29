import { prepad } from "./array-utils.ts";
import { decodeBase64Int, decodeBase64Url, encodeBase64Int, encodeBase64Url } from "./base64.ts";
import type { IndexedSignature, Primitive, TablePrimitive } from "./frames.ts";
import { getCode, readCode, softLength } from "./tables/resolve.ts";
import type { Code, CodeTable, Format, IndexedCode, SoftPart } from "./tables/table.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";

const BASE64 = /^[A-Za-z0-9\-_]*$/;
const DATETIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}[+-]\d\d:\d\d$/;
const MAX_SMALL_SIZE = 64 ** 2 - 1;

function encodeInteger(value: bigint, length: number): Uint8Array {
  if (value < 0n || value >= 256n ** BigInt(length)) {
    throw new Error(`Expected an integer of at most ${length} bytes, got ${value}`);
  }

  const raw = new Uint8Array(length);
  for (let i = length - 1; i >= 0; i--) {
    raw[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return raw;
}

function decodeInteger(raw: Uint8Array): bigint {
  return raw.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
}

function encodeDatetime(value: string): Uint8Array {
  if (!DATETIME.test(value)) {
    throw new Error(`Expected a date like 2024-01-31T12:00:00.000000+00:00, got ${value}`);
  }
  return decodeBase64Url(value.replaceAll(":", "c").replace(".", "d").replace("+", "p"));
}

function decodeDatetime(raw: Uint8Array): string {
  return encodeBase64Url(raw).replaceAll("c", ":").replace("d", ".").replace("p", "+");
}

function encodeBase64Text(value: string): Uint8Array {
  if (!BASE64.test(value)) {
    throw new Error(`Expected base64 characters, got ${value}`);
  }

  const remainder = value.length % 4;
  if (remainder === 0 && value.startsWith("A")) {
    throw new Error(`A leading A is lost in text of this length: ${value}`);
  }
  if (remainder === 0) {
    return decodeBase64Url(value);
  }
  return decodeBase64Url("A".repeat(4 - remainder) + value).slice(3 - remainder);
}

function decodeBase64Text(raw: Uint8Array): string {
  const lead = (3 - (raw.length % 3)) % 3;
  const text = encodeBase64Url(prepad(raw, lead));
  return lead === 0 ? text.replace(/^A/, "") : text.slice(lead + 1);
}

type PlainFormat = Exclude<Format, "indexed">;

function isIndexed(table: CodeTable): table is CodeTable<"indexed"> {
  return table.format === "indexed";
}

/** Picks the code for the length of the value, among those that only differ in lead and size. */
function fitCode(table: CodeTable<PlainFormat>, code: string, length: number): string {
  const { soft, lead = 0 } = getCode(table, code);
  if (soft?.size === undefined) {
    return code;
  }

  const needed = (3 - (length % 3)) % 3;
  const quadlets = (length + needed) / 3;
  if (lead === needed && quadlets < 64 ** soft.size) {
    return code;
  }

  const type = code.slice(-1);
  return quadlets <= MAX_SMALL_SIZE ? `${4 + needed}${type}` : `${7 + needed}AA${type}`;
}

/** The number of bytes in a code of fixed size */
function rawLength(code: string, entry: Code | IndexedCode): number {
  const { size = 0, lead = 0 } = entry;
  const chars = code.length + softLength(entry);
  const pad = chars % 4;
  return ((size - chars + pad) / 4) * 3 - pad - lead;
}

function checkLength(code: string, entry: Code | IndexedCode, raw: Uint8Array): void {
  if (entry.size !== undefined && raw.length !== rawLength(code, entry)) {
    throw new Error(`Expected ${rawLength(code, entry)} bytes for code ${code}, got ${raw.length}`);
  }
}

/** The value fills the characters that the code and the soft part leave of a quadlet. */
function writeText(prefix: string, raw: Uint8Array, lead = 0): string {
  const pad = prefix.length % 4;
  return prefix + encodeBase64Url(prepad(raw, pad + lead)).slice(pad);
}

function readBytes(text: string, offset: number, lead = 0): Uint8Array {
  const pad = offset % 4;
  return decodeBase64Url("A".repeat(pad) + text.slice(offset)).slice(pad + lead);
}

function encodeRaw(format: PlainFormat, entry: Code, value: Primitive["value"], length: number): Uint8Array {
  if (format === "bytes" && value instanceof Uint8Array) {
    return value;
  }
  if (format === "integer" && typeof value === "bigint") {
    return encodeInteger(value, length);
  }
  if (format === "datetime" && typeof value === "string") {
    return encodeDatetime(value);
  }
  if (format === "text" && typeof value === "string") {
    return entry.text === "utf8" ? encodeUtf8(value) : encodeBase64Text(value);
  }
  throw new Error(`Expected a value of format ${format}`);
}

function checkOndex(code: string, entry: IndexedCode, { index, ondex }: IndexedSignature): void {
  if (entry.currentOnly) {
    if (ondex !== undefined) {
      throw new Error(`Expected no ondex for code ${code}, got ${ondex}`);
    }
  } else if (entry.soft.ondex !== undefined) {
    if (ondex === undefined) {
      throw new Error(`Expected an ondex for code ${code}`);
    }
  } else if (ondex !== undefined && ondex !== index) {
    throw new Error(`Expected ondex ${index} for code ${code}, got ${ondex}`);
  }
}

function encodeInt(value: number, chars: number): string {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Expected a positive integer, got ${value}`);
  }
  return encodeBase64Int(value, chars);
}

function encodeIndexed(table: CodeTable<"indexed">, signature: IndexedSignature): string {
  const { code, value, index, ondex = 0 } = signature;
  const entry = getCode(table, code);
  if (!(value instanceof Uint8Array)) {
    throw new Error("Expected a value of format indexed");
  }

  checkLength(code, entry, value);
  checkOndex(code, entry, signature);

  const { soft } = entry;
  const suffix = soft.ondex === undefined ? "" : encodeInt(ondex, soft.ondex);
  return writeText(code + encodeInt(index, soft.index) + suffix, value);
}

function decodeIndexed(table: CodeTable<"indexed">, code: string, text: string): IndexedSignature {
  const { soft, currentOnly } = getCode(table, code);
  const middle = code.length + soft.index;
  const end = middle + (soft.ondex ?? 0);

  const index = decodeBase64Int(text.slice(code.length, middle));
  const ondex = soft.ondex === undefined ? index : decodeBase64Int(text.slice(middle, end));
  return { code, value: readBytes(text, end), index, ...(currentOnly ? {} : { ondex }) };
}

function encodePlain(table: CodeTable<PlainFormat>, primitive: Primitive): string {
  const given = getCode(table, primitive.code);
  const isSoftText = given.soft?.text !== undefined;
  const { value } = primitive;

  if (isSoftText && (typeof value !== "string" || !BASE64.test(value))) {
    throw new Error(`Expected base64 characters for code ${primitive.code}`);
  }

  const raw = isSoftText
    ? new Uint8Array(0)
    : encodeRaw(table.format, given, value, given.size === undefined ? 0 : rawLength(primitive.code, given));

  const code = fitCode(table, primitive.code, raw.length);
  const entry = getCode(table, code);
  const { lead = 0, soft = {} } = entry;
  checkLength(code, entry, raw);

  function encodePart([name, chars]: [string, number]): string {
    switch (name) {
      case "size":
        return encodeInt((raw.length + lead) / 3, chars);
      case "pad":
        return "_".repeat(chars);
      case "text":
        if (String(value).length !== chars) {
          throw new Error(`Expected ${chars} characters for code ${code}, got ${value}`);
        }
        return String(value);
      default:
        throw new Error(`Cannot encode the ${name} of code ${code}`);
    }
  }

  return writeText(code + Object.entries<number>(soft).map(encodePart).join(""), raw, lead);
}

function decodePlain(table: CodeTable<PlainFormat>, code: string, text: string): Primitive {
  const entry = getCode(table, code);
  const { lead = 0, soft = {} } = entry;

  const parts: Partial<Record<SoftPart, string>> = {};
  let offset = code.length;
  for (const [name, chars] of Object.entries<number>(soft)) {
    parts[name as SoftPart] = text.slice(offset, offset + chars);
    offset += chars;
  }

  const raw = readBytes(text, offset, lead);

  switch (table.format) {
    case "bytes":
      return { code, value: raw };
    case "integer":
      return { code, value: decodeInteger(raw) };
    case "datetime":
      return { code, value: decodeDatetime(raw) };
    case "text":
      return { code, value: parts.text ?? (entry.text === "utf8" ? decodeUtf8(raw) : decodeBase64Text(raw)) };
  }
}

/**
 * Encodes one primitive as text
 *
 * @example
 *
 * ```ts
 * const publicKey = encodePrimitive(keys, { code: "D", value: bytes });
 * ```
 */
export function encodePrimitive<T extends CodeTable>(table: T, primitive: TablePrimitive<T>): string;
export function encodePrimitive(table: CodeTable, primitive: Primitive | IndexedSignature): string {
  return isIndexed(table)
    ? encodeIndexed(table, primitive as IndexedSignature)
    : encodePlain(table as CodeTable<PlainFormat>, primitive);
}

/** Cuts out the primitive that a text starts with, without checking its value. */
export function slicePrimitive(table: CodeTable, text: string): string {
  const code = readCode(table, text);
  const entry = getCode(table, code);
  const chars = code.length + softLength(entry);
  const size = entry.size ?? chars + decodeBase64Int(text.slice(code.length, chars)) * 4;
  if (text.length < size) {
    throw new Error(`Expected ${size} characters for code ${code}, got ${text.length}`);
  }
  return text.slice(0, size);
}

/** Decodes a text that is exactly one primitive */
export function decodePrimitive<T extends CodeTable>(table: T, text: string): TablePrimitive<T>;
export function decodePrimitive(table: CodeTable, text: string): Primitive | IndexedSignature {
  const code = readCode(table, text);
  const { size } = getCode(table, code);
  if (size !== undefined && text.length !== size) {
    throw new Error(`Expected ${size} characters for code ${code}, got ${text.length}`);
  }

  const primitive = isIndexed(table)
    ? decodeIndexed(table, code, text)
    : decodePlain(table as CodeTable<PlainFormat>, code, text);

  // Pad and lead bits that are not zero would be lost, and give one value several encodings.
  if (encodePrimitive(table, primitive as TablePrimitive<CodeTable>) !== text) {
    throw new Error(`Malformed value for code ${code}`);
  }

  return primitive;
}
