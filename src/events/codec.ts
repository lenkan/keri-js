import {
  type CodeTable,
  Decoder,
  decodeUtf8,
  digests,
  Encoder,
  indexedSignatures,
  keys,
  type numbers,
  type Primitive,
  type PrimitiveOf,
  type paths,
  prefixes,
  signatures,
} from "../cesr/main.ts";

function codec<T extends CodeTable>(type: T) {
  const encoder = new Encoder({ type });
  const decoder = new Decoder({ type });

  return {
    encode(value: PrimitiveOf<T>): string {
      return decodeUtf8(encoder.encode([value as never]));
    },
    decode(text: string): PrimitiveOf<T> {
      const values = decoder.decode(text);
      if (values.length !== 1) {
        throw new Error(`Expected one ${type.name}, got ${values.length}`);
      }
      return values[0] as PrimitiveOf<T>;
    },
  };
}

export const aid = codec(prefixes);
export const key = codec(keys);
export const digest = codec(digests);
export const signature = codec(signatures);
export const indexedSignature = codec(indexedSignatures);

const HEX = /^[0-9a-f]+$/;

/** Sequence numbers are hex in bodies, and numbers in groups. */
export function toHex(number: Primitive<bigint>): string {
  return number.value.toString(16);
}

export function fromHex(text: string): PrimitiveOf<typeof numbers> {
  if (!HEX.test(text)) {
    throw new Error(`Expected a hex number, got ${text}`);
  }
  return { code: "0A", value: BigInt(`0x${text}`) };
}

const BASE64 = /^[A-Za-z0-9\-_]+$/;

export function path(text: string): PrimitiveOf<typeof paths> {
  return { code: BASE64.test(text) && !text.startsWith("A") ? "4A" : "4B", value: text };
}
