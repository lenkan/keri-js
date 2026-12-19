import { prepad } from "./array-utils.ts";
import { decodeBase64Int, decodeBase64Url, encodeBase64Int, encodeBase64Url } from "./base64.ts";
import type { IndexedSignature, Primitive } from "./items.ts";
import { type ResolvedCode, readCode, resolveCode, sumChars } from "./tables/resolve.ts";
import type { Code, CodeTable, PrimitiveType, SoftPart } from "./tables/table.ts";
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

/** Picks the code for the length of the value, among those that only differ in lead and size. */
function fitCode(table: CodeTable, code: string, length: number): string {
  const { soft, lead } = resolveCode(table, code);
  const size = soft.find((part) => part.name === "size");
  if (!size) {
    return code;
  }

  const needed = (3 - (length % 3)) % 3;
  const quadlets = (length + needed) / 3;
  if (lead === needed && quadlets < 64 ** size.chars) {
    return code;
  }

  const type = code.slice(-1);
  return quadlets <= MAX_SMALL_SIZE ? `${4 + needed}${type}` : `${7 + needed}AA${type}`;
}

function rawLength(size: number, { hard, soft, lead }: ResolvedCode): number {
  const chars = hard + sumChars(soft);
  const pad = chars % 4;
  return ((size - chars + pad) / 4) * 3 - pad - lead;
}

function encodeRaw(type: PrimitiveType, entry: Code, value: Primitive["value"], length: number): Uint8Array {
  if (type.format === "bytes" && value instanceof Uint8Array) {
    return value;
  }
  if (type.format === "integer" && typeof value === "bigint") {
    return encodeInteger(value, length);
  }
  if (type.format === "datetime" && typeof value === "string") {
    return encodeDatetime(value);
  }
  if (type.format === "text" && typeof value === "string") {
    return entry.text === "utf8" ? encodeUtf8(value) : encodeBase64Text(value);
  }
  throw new Error(`Expected a value of format ${type.format}`);
}

function resolveOndex(code: string, entry: Code, { index, ondex }: IndexedSignature): number {
  switch (entry.ondex) {
    case "own":
      if (ondex === undefined) {
        throw new Error(`Expected an ondex for code ${code}`);
      }
      return ondex;
    case "same":
      if (ondex !== undefined && ondex !== index) {
        throw new Error(`Expected ondex ${index} for code ${code}, got ${ondex}`);
      }
      return 0;
    default:
      if (ondex !== undefined) {
        throw new Error(`Expected no ondex for code ${code}, got ${ondex}`);
      }
      return 0;
  }
}

function encodeInt(value: number, chars: number): string {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Expected a positive integer, got ${value}`);
  }
  return encodeBase64Int(value, chars);
}

export function encodePrimitive(table: CodeTable, type: PrimitiveType, primitive: Primitive): string {
  const isSoftText = table.codes[primitive.code]?.soft?.some((part) => part.name === "text") ?? false;
  const { value } = primitive;

  if (isSoftText && (typeof value !== "string" || !BASE64.test(value))) {
    throw new Error(`Expected base64 characters for code ${primitive.code}`);
  }

  const entry = table.codes[primitive.code];
  const given = resolveCode(table, primitive.code);
  const raw = isSoftText
    ? new Uint8Array(0)
    : encodeRaw(type, entry, value, entry.size === undefined ? 0 : rawLength(entry.size, given));

  const code = fitCode(table, primitive.code, raw.length);
  if (!type.codes.includes(code)) {
    throw new Error(`Unexpected code ${code}`);
  }

  const resolved = resolveCode(table, code);
  if (entry.size !== undefined && raw.length !== rawLength(entry.size, resolved)) {
    throw new Error(`Expected ${rawLength(entry.size, resolved)} bytes for code ${code}, got ${raw.length}`);
  }

  const encodePart = ({ name, chars }: SoftPart): string => {
    switch (name) {
      case "size":
        return encodeInt((raw.length + resolved.lead) / 3, chars);
      case "index":
        return encodeInt((primitive as IndexedSignature).index, chars);
      case "ondex":
        return encodeInt(resolveOndex(code, entry, primitive as IndexedSignature), chars);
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
  };

  if (entry.ondex) {
    resolveOndex(code, entry, primitive as IndexedSignature);
  }

  const prefix = code + resolved.soft.map(encodePart).join("");
  const pad = prefix.length % 4;
  return prefix + encodeBase64Url(prepad(raw, pad + resolved.lead)).slice(pad);
}

export function decodePrimitive(table: CodeTable, type: PrimitiveType, text: string): Primitive | IndexedSignature {
  const code = readCode(table, text);
  const { hard, soft, lead } = resolveCode(table, code);
  const entry = table.codes[code];

  const parts: Partial<Record<SoftPart["name"], string>> = {};
  let offset = hard;
  for (const { name, chars } of soft) {
    parts[name] = text.slice(offset, offset + chars);
    offset += chars;
  }

  const pad = offset % 4;
  const raw = decodeBase64Url("A".repeat(pad) + text.slice(offset)).slice(pad + lead);

  const decodeValue = (): Primitive["value"] => {
    switch (type.format) {
      case "bytes":
        return raw;
      case "integer":
        return decodeInteger(raw);
      case "datetime":
        return decodeDatetime(raw);
      case "text":
        return parts.text ?? (entry.text === "utf8" ? decodeUtf8(raw) : decodeBase64Text(raw));
    }
  };

  let primitive: Primitive | IndexedSignature = { code, value: decodeValue() };
  if (parts.index !== undefined) {
    const index = decodeBase64Int(parts.index);
    const ondex = entry.ondex === "own" ? decodeBase64Int(parts.ondex ?? "") : index;
    primitive = { code, value: raw, index, ...(entry.ondex === "none" ? {} : { ondex }) };
  }

  // Pad and lead bits that are not zero would be lost, and give one value several encodings.
  if (encodePrimitive(table, type, primitive) !== text) {
    throw new Error(`Malformed value for code ${code}`);
  }

  return primitive;
}
