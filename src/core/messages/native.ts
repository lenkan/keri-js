/**
 * Key events in native CESR, where a body is the values of its fields without their labels. Nothing uses
 * this yet: `parse`, `encodeEvent` and `VersionString` only know JSON.
 */
import { slicePrimitive } from "../../cesr/internal.ts";
import {
  type CodeTable,
  Decoder,
  decodeBase64Int,
  decodeBase64Url,
  decodePrimitive,
  decodeUtf8,
  digests,
  Encoder,
  encodeBase64Int,
  encodeBase64Url,
  encodePrimitive,
  identifiers,
  numbers,
  paths,
  tags,
  v2,
} from "../../cesr/main.ts";
import type { EncodedThreshold } from "../keys/main.ts";
import type { KeyEventBody } from "./body.ts";
import type { FieldMap, MessageDefinition } from "./versions/field.ts";
import { keriV2 } from "./versions/keri-v2.ts";
import { checkFields } from "./versions/resolve.ts";

const VERSION = /^(KERIC[\w-]{2}C[\w-]{2})CESR[\w-]{4}\.$/;
const HEX = /^(0|[1-9a-f][0-9a-f]*)$/;
const WEIGHT = /^\d+(\/\d+)?$/;

/** With the number of bytes they hold. KERIpy never writes the others, `0H` and `0A`. */
const NUMBER_CODES = [
  ["M", 2],
  ["R", 5],
  ["N", 8],
  ["S", 11],
  ["T", 14],
  ["U", 17],
] as const;

type KeyEvents = Pick<
  (typeof keriV2)["messages"],
  "inception" | "rotation" | "interaction" | "delegatedInception" | "delegatedRotation"
>;
type Label = { [E in keyof KeyEvents]: keyof KeyEvents[E]["fields"] }[keyof KeyEvents];

interface FieldEncoding {
  readonly write: (value: never) => string;
  readonly read: (text: TextReader) => unknown;
}

class TextReader {
  #text: string;

  constructor(text: string) {
    this.#text = text;
  }

  get isEmpty(): boolean {
    return this.#text === "";
  }

  peek(length: number): string {
    return this.#text.slice(0, length);
  }

  takePrimitive(table: CodeTable): string {
    return this.#take(slicePrimitive(table, this.#text).length);
  }

  /** The content of a list, without its count code */
  takeList(): string {
    const isBig = this.peek(3) === "--J";
    if (!isBig && this.peek(2) !== "-J") {
      throw new Error(`Expected a list, got ${this.peek(4)}`);
    }
    const count = isBig ? this.#take(8).slice(3) : this.#take(4).slice(2);
    return this.#take(decodeBase64Int(count) * 4);
  }

  #take(length: number): string {
    if (this.#text.length < length) {
      throw new Error(`Expected ${length} characters, got ${this.#text.length}`);
    }
    const taken = this.#text.slice(0, length);
    this.#text = this.#text.slice(length);
    return taken;
  }
}

function writeGroup(name: "FixBodyGroup" | "GenericListGroup", content: string): string {
  const encoder = new Encoder({ table: v2, genus: false });
  return decodeUtf8(encoder.encode([{ type: "group", name, raw: decodeBase64Url(content) }]));
}

function writeList(items: readonly string[]): string {
  return writeGroup("GenericListGroup", items.join(""));
}

function readList(text: TextReader, table: CodeTable): string[] {
  const content = new TextReader(text.takeList());
  const items: string[] = [];
  while (!content.isEmpty) {
    items.push(content.takePrimitive(table));
  }
  return items;
}

function parseNumber(hex: unknown) {
  if (typeof hex !== "string" || !HEX.test(hex)) {
    throw new Error(`Expected a number in hex without leading zeros, got ${hex}`);
  }
  const value = BigInt(`0x${hex}`);
  const [code] = NUMBER_CODES.find(([, bytes]) => value < 256n ** BigInt(bytes)) ?? [];
  if (code === undefined) {
    throw new Error(`Number ${hex} is too large`);
  }
  return { code, value };
}

function writeNumber(hex: string): string {
  return encodePrimitive(numbers, parseNumber(hex));
}

function readNumber(text: TextReader): string {
  return decodePrimitive(numbers, text.takePrimitive(numbers)).value.toString(16);
}

function writeTag(value: string): string {
  const [code] = Object.entries(tags.codes).find(([, { soft }]) => soft?.text === value.length) ?? [];
  if (code === undefined) {
    throw new Error(`Expected a tag of 1 to 11 characters, got ${JSON.stringify(value)}`);
  }
  return encodePrimitive(tags, { code: code as keyof typeof tags.codes, value });
}

function readTag(text: string): string {
  return decodePrimitive(tags, text).value;
}

function checkWeights(weights: readonly string[]): void {
  if (weights.length === 0 || !weights.every((weight) => WEIGHT.test(weight))) {
    throw new Error(`Expected a list of weights, got ${JSON.stringify(weights)}`);
  }
}

function writeThreshold(threshold: EncodedThreshold): string {
  if (typeof threshold === "string") {
    return writeNumber(threshold);
  }
  checkWeights(threshold);
  return encodePrimitive(paths, { code: "4A", value: threshold.join("c").replaceAll("/", "s") });
}

function readThreshold(text: TextReader): EncodedThreshold {
  const isWeighted = /[4-9]/.test(text.peek(1));
  if (!isWeighted) {
    return readNumber(text);
  }
  const weights = decodePrimitive(paths, text.takePrimitive(paths)).value.replaceAll("s", "/").split("c");
  checkWeights(weights);
  return weights;
}

/** Any other seal throws, since it would be lost. KERIpy leaves those without a group of their own out. */
function parseSeal(seal: FieldMap) {
  const { i, s, d } = seal;
  if (Object.keys(seal).join() !== "i,s,d" || typeof i !== "string" || typeof d !== "string") {
    throw new Error(`Only seals of an event, with i, s and d, are supported, got ${JSON.stringify(seal)}`);
  }
  return { id: decodePrimitive(identifiers, i), snu: parseNumber(s), digest: decodePrimitive(digests, d) };
}

function writeSeals(seals: readonly FieldMap[]): string {
  if (seals.length === 0) {
    return writeList([]);
  }
  const encoder = new Encoder({ table: v2, genus: false });
  const group = encoder.encode([{ type: "group", name: "SealSourceTriples", items: seals.map(parseSeal) }]);
  return writeList([decodeUtf8(group)]);
}

function readSeals(text: TextReader): FieldMap[] {
  return new Decoder({ table: v2 }).decode(text.takeList()).flatMap((frame) => {
    if (frame.type !== "group" || frame.name !== "SealSourceTriples") {
      throw new Error(`Only seals of an event are supported, got ${frame.type === "group" ? frame.name : frame.type}`);
    }
    return frame.items.map(({ id, snu, digest }) => ({
      i: encodePrimitive(identifiers, id),
      s: snu.value.toString(16),
      d: encodePrimitive(digests, digest),
    }));
  });
}

const primitive: FieldEncoding = {
  write: (value: string) => value,
  read: (text) => text.takePrimitive(identifiers),
};
const primitives: FieldEncoding = { write: writeList, read: (text) => readList(text, identifiers) };
const number: FieldEncoding = { write: writeNumber, read: readNumber };
const threshold: FieldEncoding = { write: writeThreshold, read: readThreshold };

/** `checkFields` narrows what `identifiers` allows to what each field can hold. */
const FIELDS: Readonly<Record<Exclude<Label, "v" | "t">, FieldEncoding>> = {
  d: primitive,
  i: primitive,
  s: number,
  p: primitive,
  kt: threshold,
  k: primitives,
  nt: threshold,
  n: primitives,
  bt: number,
  b: primitives,
  br: primitives,
  ba: primitives,
  c: {
    write: (traits: readonly string[]) => writeList(traits.map(writeTag)),
    read: (text) => readList(text, tags).map(readTag),
  },
  a: { write: writeSeals, read: readSeals },
  di: primitive,
};

function findKeyEvent(type: string): MessageDefinition {
  const definition = Object.values(keriV2.messages).find(({ fields }) => fields.t.value === type);
  if (definition?.kind !== "key-event") {
    throw new Error(`Expected a key event, got a message of type ${type}`);
  }
  return definition;
}

function listEncodings({ fields }: MessageDefinition): [string, FieldEncoding][] {
  const labels = Object.keys(fields).filter((label) => label !== "v" && label !== "t");
  return labels.map((label) => [label, FIELDS[label as keyof typeof FIELDS]]);
}

interface Typed {
  readonly v: string;
  readonly t: string;
  readonly [label: string]: unknown;
}

function writeContent(body: Typed): string {
  const [, version] = VERSION.exec(body.v) ?? [];
  if (version === undefined) {
    throw new Error(`Expected a version string of KERI version 2 in CESR, got ${body.v}`);
  }

  const definition = findKeyEvent(body.t);
  checkFields(body, definition);
  const values = listEncodings(definition).map(([label, { write }]) => write(body[label] as never));
  return [writeTag(version), writeTag(body.t), ...values].join("");
}

/**
 * Encodes a key event as the content of a `FixBodyGroup`. The SAID is not computed. The size in the version
 * string does not have to be correct, since it is not part of the content.
 */
export function encodeNative(body: Typed): Uint8Array {
  return decodeBase64Url(writeContent(body));
}

/** Decodes the content of a `FixBodyGroup`. The SAID is not verified. */
export function decodeNative(raw: Uint8Array): KeyEventBody {
  const content = encodeBase64Url(raw);
  const text = new TextReader(content);
  const version = readTag(text.takePrimitive(tags));
  const type = readTag(text.takePrimitive(tags));
  const definition = findKeyEvent(type);

  const size = encodeBase64Int(writeGroup("FixBodyGroup", content).length, 4);
  const body = {
    v: `${version}CESR${size}.`,
    t: type,
    ...Object.fromEntries(listEncodings(definition).map(([label, { read }]) => [label, read(text)])),
  };

  if (!text.isEmpty) {
    throw new Error("Unexpected content after the last field");
  }
  // A number in a larger code than it needs, for one. The SAID would not be over what this body encodes to.
  if (writeContent(body) !== content) {
    throw new Error("The values are not in the encoding that they should have");
  }
  return body as unknown as KeyEventBody;
}
