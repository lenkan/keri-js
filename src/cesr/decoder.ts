import { decodeBase64Int, decodeBase64Url, encodeBase64Url } from "./base64.ts";
import type {
  AnyContent,
  AnyGroupItem,
  AnyValue,
  Body,
  Domain,
  GenusVersion,
  IndexedSignature,
  Item,
  Primitive,
  PrimitiveOf,
  TypeName,
} from "./items.ts";
import { decodePrimitive } from "./primitive.ts";
import { Source } from "./source.ts";
import { countsOnlyQuadlets, readCode, resolveCode, sumChars } from "./tables/resolve.ts";
import type { Field, Table } from "./tables/table.ts";
import { v1, v2 } from "./tables/tables.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;
const MAX_DEPTH = 32;

const BODY_START = '{"v":"';
const MIN_VERSION_LENGTH = 16;
const MAX_VERSION_LENGTH = 19;

type Reader<T> = Generator<undefined, T>;

interface Context {
  source: Source;
  domain: Domain;
  table: Table;
  tables: readonly Table[];
  depth: number;
}

interface CountCode {
  type: "count";
  letter: string;
  count: number;
}

const byteLength = (domain: Domain, chars: number) => (domain === "text" ? chars : (chars / 4) * 3);
const toText = (domain: Domain, bytes: Uint8Array) => (domain === "text" ? decodeUtf8(bytes) : encodeBase64Url(bytes));

function* peekText({ source, domain }: Context, chars: number): Reader<string> {
  return toText(domain, yield* source.peek(byteLength(domain, chars)));
}

function* takeText({ source, domain }: Context, chars: number): Reader<string> {
  return toText(domain, yield* source.take(byteLength(domain, chars)));
}

function findTable(tables: readonly Table[], genus: string, major: number): Table {
  const table = tables.find((table) => table.genus === genus && table.major === major);
  if (!table) {
    throw new Error(`No table for genus ${genus} version ${major}`);
  }
  return table;
}

function* readPrimitive(context: Context, name: string): Reader<Primitive | IndexedSignature> {
  const type = context.table.types[name];
  const table = context.table.tables[type.table];
  const code = readCode(table, yield* peekText(context, 4));

  if (!type.codes.includes(code)) {
    throw new Error(`Expected ${name}, got code ${code}`);
  }

  let size = table.codes[code].size;
  if (size === undefined) {
    const { hard, soft } = resolveCode(table, code);
    const chars = hard + sumChars(soft);
    size = chars + decodeBase64Int((yield* peekText(context, chars)).slice(hard)) * 4;
  }

  return decodePrimitive(table, type, yield* takeText(context, size));
}

function* readCountCode(context: Context): Reader<CountCode | GenusVersion> {
  const { table } = context;
  const start = yield* peekText(context, 4);

  if (start[0] !== "-") {
    throw new Error(`Expected a count code, got ${start}`);
  }

  if (/[A-Za-z]/.test(start[1])) {
    const text = yield* takeText(context, 4);
    return { type: "count", letter: text[1], count: decodeBase64Int(text.slice(2)) };
  }

  const prefix = table.genusPrefix.find((prefix) => start.startsWith(prefix));
  const isBig = table.big.includes(start[1]);
  if (!prefix && !isBig) {
    throw new Error(`Unsupported count code ${start}`);
  }

  const text = yield* takeText(context, 8);
  const [genus, major, minor] = [text.slice(2, 5), decodeBase64Int(text[5]), decodeBase64Int(text.slice(6))];
  if (prefix && (!isBig || genus === table.genus)) {
    // KERIpy 1.x announces its own v2 table, which is not the one in the spec, with the old prefix.
    if (prefix !== table.genusPrefix[0] && major !== table.major) {
      throw new Error(`Unsupported genus code ${text}`);
    }
    return { type: "genus", genus, major, minor };
  }

  return { type: "count", letter: text[2], count: decodeBase64Int(text.slice(3)) };
}

function* readField(context: Context, field: Field, isFirst: boolean): Reader<AnyValue> {
  if ("type" in field) {
    return yield* readPrimitive(context, field.type);
  }

  if (field.group === "*") {
    return yield* readContent(context, isFirst);
  }

  const counter = yield* readCountCode(context);
  const group = counter.type === "count" ? yield* readGroup(context, counter) : counter;
  if (group.type !== "group" || group.name !== field.group) {
    throw new Error(`Expected ${field.group}, got ${group.type === "group" ? group.name : group.type}`);
  }
  return group;
}

function* readGroupItem(context: Context, fields: readonly Field[]): Reader<AnyGroupItem> {
  const item: Record<string, AnyValue> = {};
  for (const [index, field] of fields.entries()) {
    item[field.name] = yield* readField(context, field, index === 0);
  }
  return item;
}

/** A genus code switches tables only if it is the very first thing in a group. */
function* readContent(context: Context, isFirst: boolean): Reader<AnyContent[]> {
  if (context.depth >= MAX_DEPTH) {
    throw new Error(`Groups are nested more than ${MAX_DEPTH} deep`);
  }

  const content: AnyContent[] = [];
  let { table } = context;

  while (context.source.length > 0) {
    const nested = { ...context, table, depth: context.depth + 1 };
    const counter = yield* readCountCode(nested);

    if (counter.type === "count") {
      content.push(yield* readGroup(nested, counter));
    } else if (isFirst && content.length === 0) {
      table = findTable(context.tables, counter.genus, counter.major);
      content.push(counter);
    } else {
      throw new Error("Unexpected genus code inside a group");
    }
  }

  return content;
}

function* readGroup(context: Context, { letter, count }: CountCode): Reader<AnyContent> {
  const { table, domain } = context;
  const [name, group] = Object.entries(table.groups).find(([, group]) => group.code === letter) ?? [];

  if (name && group?.count === "items") {
    const items: AnyGroupItem[] = [];
    for (let i = 0; i < count; i++) {
      items.push(yield* readGroupItem(context, group.item));
    }
    return { type: "group", name, items };
  }

  if (!group && !countsOnlyQuadlets(table)) {
    throw new Error(`Unknown group -${letter}`);
  }

  if (name && group?.item) {
    const source = new Source();
    source.push(yield* context.source.take(byteLength(domain, count * 4)));
    source.close();

    const items: AnyGroupItem[] = [];
    while (source.length > 0) {
      items.push(yield* readGroupItem({ ...context, source }, group.item));
    }
    return { type: "group", name, items };
  }

  const text = yield* takeText(context, count * 4);
  const raw = decodeBase64Url(text);
  if (encodeBase64Url(raw) !== text) {
    throw new Error(`Malformed content in group -${letter}`);
  }
  return name ? { type: "group", name, raw } : { type: "unknown", code: letter, raw };
}

function* readBody(source: Source): Reader<Body> {
  let length = BODY_START.length + MIN_VERSION_LENGTH + 1;
  let text = decodeUtf8(yield* source.peek(length));

  while (!text.endsWith('"') && length <= BODY_START.length + MAX_VERSION_LENGTH) {
    length += 1;
    text = decodeUtf8(yield* source.peek(length));
  }

  if (!text.startsWith(BODY_START) || !text.endsWith('"')) {
    throw new Error(`Expected a version string, got ${text}`);
  }

  const version = VersionString.parse(text.slice(BODY_START.length, -1));
  if (!(version.size > length)) {
    throw new Error(`Invalid size in version string ${version.text}`);
  }

  return { type: "body", version, raw: yield* source.take(version.size) };
}

export interface DecoderOptions<T extends readonly Table[], K> {
  /** The first is used until the stream selects another. */
  tables?: T;
  /** Decode single values of this type, instead of a stream. */
  type?: K;
  /** Only with `type`, since a stream tells its own domain. */
  domain?: Domain;
  /** Largest number of bytes to hold for an unfinished item. Defaults to 16 MiB. */
  maxBuffer?: number;
}

export interface DecodeOptions {
  /** More input follows, so keep an unfinished item for the next call instead of throwing. */
  stream?: boolean;
}

type Decoded<T extends readonly [Table, ...Table[]], K> = K extends string ? PrimitiveOf<T[0], K> : Item<T[number]>;

/**
 * @example
 *
 * ```ts
 * const decoder = new Decoder();
 *
 * for await (const chunk of stream) {
 *   for (const item of decoder.decode(chunk, { stream: true })) {
 *     console.log(item);
 *   }
 * }
 *
 * decoder.decode(); // throws if the stream was cut off
 * ```
 */
export class Decoder<
  const T extends readonly [Table, ...Table[]] = readonly [typeof v1, typeof v2],
  K extends TypeName<T[0]> | undefined = undefined,
> {
  readonly #tables: readonly [Table, ...Table[]];
  readonly #type: string | undefined;
  readonly #domain: Domain;
  readonly #maxBuffer: number;

  #source = new Source();
  #active: Reader<unknown> | null = null;
  #error: unknown = null;
  #streamTable: Table;
  #table: Table;

  constructor(options: DecoderOptions<T, K> = {}) {
    if (options.domain && !options.type) {
      throw new Error("The domain can only be set together with a type");
    }

    this.#tables = options.tables ?? [v1, v2];
    this.#type = options.type;
    this.#domain = options.domain ?? "text";
    this.#maxBuffer = options.maxBuffer ?? DEFAULT_MAX_BUFFER;
    this.#streamTable = this.#tables[0];
    this.#table = this.#tables[0];
  }

  /**
   * Returns the items completed by the input. If a malformed item follows complete ones in a stream,
   * those are returned and the next call throws.
   */
  decode(input?: Uint8Array | string, options: DecodeOptions = {}): Decoded<T, K>[] {
    if (typeof input === "string" && this.#domain === "binary") {
      throw new Error("Expected bytes for the binary domain");
    }

    try {
      if (this.#error) {
        throw this.#error;
      }
      if (input !== undefined) {
        this.#source.push(typeof input === "string" ? encodeUtf8(input) : input);
      }
      if (!options.stream) {
        this.#source.close();
      }
      return this.#read(options.stream ?? false) as Decoded<T, K>[];
    } finally {
      if (!options.stream) {
        this.#reset();
      }
    }
  }

  #reset(): void {
    this.#source = new Source();
    this.#active = null;
    this.#error = null;
    this.#streamTable = this.#tables[0];
    this.#table = this.#tables[0];
  }

  #read(stream: boolean): unknown[] {
    const items: unknown[] = [];

    try {
      while (this.#active || this.#source.length > 0) {
        this.#active ??= this.#type ? readPrimitive(this.#context(this.#domain), this.#type) : this.#readItem();

        const result = this.#active.next();
        if (!result.done) {
          break;
        }

        items.push(result.value);
        this.#active = null;
        this.#source.mark();
      }

      if (this.#source.consumed + this.#source.length > this.#maxBuffer) {
        throw new Error(`Unfinished item exceeds ${this.#maxBuffer} bytes`);
      }
    } catch (error) {
      this.#error = error;
      if (!stream || items.length === 0) {
        throw error;
      }
    }

    return items;
  }

  #context(domain: Domain): Context {
    return { source: this.#source, domain, table: this.#table, tables: this.#tables, depth: 0 };
  }

  *#readItem(): Reader<Body | AnyContent> {
    const [byte] = yield* this.#source.peek(1);

    switch (byte >> 5) {
      case 0b001:
        return yield* this.#readGroup("text");
      case 0b011: {
        const body = yield* readBody(this.#source);
        this.#table = this.#selectTable(body.version);
        return body;
      }
      case 0b111:
        return yield* this.#readGroup("binary");
      case 0b000:
        throw new Error("Annotated streams are not supported");
      case 0b010:
        throw new Error("Op codes are not supported");
      default:
        throw new Error("CBOR and MGPK are not supported");
    }
  }

  *#readGroup(domain: Domain): Reader<AnyContent> {
    const context = this.#context(domain);
    const counter = yield* readCountCode(context);

    if (counter.type === "genus") {
      this.#streamTable = findTable(this.#tables, counter.genus, counter.major);
      this.#table = this.#streamTable;
      return counter;
    }

    return yield* readGroup(context, counter);
  }

  #selectTable(version: VersionString): Table {
    if (version.legacy) {
      return this.#streamTable;
    }
    return findTable(this.#tables, this.#streamTable.genus, version.genus?.major ?? 2);
  }
}
