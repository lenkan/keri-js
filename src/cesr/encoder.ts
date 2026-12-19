import { decodeBase64Url, encodeBase64Int, encodeBase64Url } from "./base64.ts";
import type {
  AnyContent,
  AnyGroup,
  AnyGroupItem,
  AnyValue,
  Body,
  Domain,
  GenusVersion,
  Item,
  Primitive,
  PrimitiveOf,
  TypeName,
} from "./items.ts";
import { encodePrimitive } from "./primitive.ts";
import { countsOnlyQuadlets } from "./tables/resolve.ts";
import type { Field, Table } from "./tables/table.ts";
import { v1 } from "./tables/tables.ts";
import { encodeUtf8 } from "./utf8.ts";

const SMALL_COUNT = 64 ** 2;

function writeGenus(table: Table, { genus, major, minor }: Omit<GenusVersion, "type">): string {
  if (genus !== table.genus || major !== table.major) {
    throw new Error(`Expected genus ${table.genus} version ${table.major}, got ${genus} version ${major}`);
  }
  return `${table.genusPrefix[0]}${genus}${encodeBase64Int(major, 1)}${encodeBase64Int(minor, 2)}`;
}

function writePrimitive(table: Table, name: string, primitive: Primitive): string {
  const type = table.types[name];
  try {
    return encodePrimitive(table.tables[type.table], type, primitive);
  } catch (error) {
    throw new Error(`Invalid ${name}: ${error instanceof Error ? error.message : error}`, { cause: error });
  }
}

function writeCount(table: Table, letter: string, count: number, isSized: boolean): string {
  if (count < SMALL_COUNT) {
    return `-${letter}${encodeBase64Int(count, 2)}`;
  }
  if (!isSized) {
    throw new Error(`Group -${letter} holds at most ${SMALL_COUNT - 1} items, got ${count}`);
  }
  return `-${table.big[0]}${letter}${encodeBase64Int(count, 5)}`;
}

function writeRaw(table: Table, letter: string, raw: Uint8Array): string {
  if (raw.length % 3 !== 0) {
    throw new Error(`Expected a multiple of 3 bytes in group -${letter}, got ${raw.length}`);
  }
  return writeCount(table, letter, raw.length / 3, true) + encodeBase64Url(raw);
}

function writeField(table: Table, field: Field, value: AnyValue | undefined, isFirst: boolean): string {
  if (value === undefined) {
    throw new Error(`Missing field ${field.name}`);
  }
  if ("type" in field) {
    return writePrimitive(table, field.type, value as Primitive);
  }
  if (field.group === "*") {
    return (value as AnyContent[])
      .map((content, index) => {
        if (content.type === "genus" && !(isFirst && index === 0)) {
          throw new Error("Unexpected genus code inside a group");
        }
        return writeContent(table, content);
      })
      .join("");
  }
  const group = value as AnyGroup;
  if (group.name !== field.group) {
    throw new Error(`Expected ${field.group}, got ${group.name}`);
  }
  return writeContent(table, group);
}

function writeContent(table: Table, content: AnyContent): string {
  if (content.type === "genus") {
    return writeGenus(table, content);
  }
  if (content.type === "unknown") {
    const isKnown = Object.values(table.groups).some((group) => group.code === content.code);
    if (isKnown || !/^[A-Za-z]$/.test(content.code) || !countsOnlyQuadlets(table)) {
      throw new Error(`Cannot write group -${content.code} as unknown`);
    }
    return writeRaw(table, content.code, content.raw);
  }

  const group = Object.hasOwn(table.groups, content.name) ? table.groups[content.name] : undefined;
  if (!group) {
    throw new Error(`Unknown group ${content.name}`);
  }

  if (!group.item) {
    if (!content.raw) {
      throw new Error(`Expected raw content in ${content.name}`);
    }
    return writeRaw(table, group.code, content.raw);
  }

  if (!content.items) {
    throw new Error(`Expected items in ${content.name}`);
  }

  const { item: fields } = group;

  function writeItem(item: AnyGroupItem): string {
    return fields.map((field, index) => writeField(table, field, item[field.name], index === 0)).join("");
  }

  const text = content.items.map(writeItem).join("");
  const isSized = group.count === "quadlets";
  return writeCount(table, group.code, isSized ? text.length / 4 : content.items.length, isSized) + text;
}

function writeBody(table: Table, { version, raw }: Body): Uint8Array {
  const major = version.legacy ? table.major : (version.genus?.major ?? 2);
  if (major !== table.major) {
    throw new Error(`Version string ${version.text} selects version ${major} of the tables, not ${table.major}`);
  }
  return raw;
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(chunks.reduce((total, chunk) => total + chunk.length, 0));
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

export interface EncoderOptions<T extends Table, K> {
  /** Defaults to v1. */
  table?: T;
  /** Encode single values of this type, instead of a stream. */
  type?: K;
  domain?: Domain;
  /** Start the stream with a genus code, unless it already does. Defaults to true except for v1. */
  genus?: boolean;
}

type Encodable<T extends Table, K> = K extends string ? PrimitiveOf<T, K> : Item<T>;

/**
 * @example
 *
 * ```ts
 * const encoder = new Encoder({ type: "key" });
 * const bytes = encoder.encode([{ code: "D", value: publicKey }]);
 * ```
 */
export class Encoder<const T extends Table = typeof v1, K extends TypeName<T> | undefined = undefined> {
  readonly #table: Table;
  readonly #type: string | undefined;
  readonly #domain: Domain;
  #needsGenus: boolean;

  constructor(options: EncoderOptions<T, K> = {}) {
    this.#table = options.table ?? v1;
    this.#type = options.type;
    this.#domain = options.domain ?? "text";
    this.#needsGenus = options.genus ?? this.#table.major !== 1;
  }

  encode(values: readonly Encodable<T, K>[]): Uint8Array {
    if (this.#type) {
      const type = this.#type;
      const primitives = values as readonly Primitive[];
      return this.#toBytes(primitives.map((value) => writePrimitive(this.#table, type, value)).join(""));
    }

    const items = values as readonly (Body | AnyContent)[];
    const chunks = items.map((item) =>
      item.type === "body" ? writeBody(this.#table, item) : this.#toBytes(writeContent(this.#table, item)),
    );

    if (this.#needsGenus && items.length > 0) {
      if (items[0].type !== "genus") {
        const { genus, major } = this.#table;
        chunks.unshift(this.#toBytes(writeGenus(this.#table, { genus, major, minor: 0 })));
      }
      this.#needsGenus = false;
    }

    return concat(chunks);
  }

  #toBytes(text: string): Uint8Array {
    return this.#domain === "text" ? encodeUtf8(text) : decodeBase64Url(text);
  }
}
