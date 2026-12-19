import {
  Decoder,
  decodeUtf8,
  Encoder,
  type Primitive,
  type PrimitiveOf,
  type TypeName,
  type v1,
} from "../cesr/main.ts";

type V1 = typeof v1;

function codec<K extends TypeName<V1>>(type: K) {
  const encoder = new Encoder({ type });
  const decoder = new Decoder({ type });

  return {
    encode(value: PrimitiveOf<V1, K>): string {
      return decodeUtf8(encoder.encode([value as never]));
    },
    decode(text: string): PrimitiveOf<V1, K> {
      const values = decoder.decode(text);
      if (values.length !== 1) {
        throw new Error(`Expected one ${type}, got ${values.length}`);
      }
      return values[0] as PrimitiveOf<V1, K>;
    },
  };
}

export const aid = codec("aid");
export const key = codec("key");
export const digest = codec("digest");
export const signature = codec("signature");
export const indexedSignature = codec("indexedSignature");

const HEX = /^[0-9a-f]+$/;

/** Sequence numbers are hex in bodies, and numbers in groups. */
export function toHex(number: Primitive<bigint>): string {
  return number.value.toString(16);
}

export function fromHex(text: string): Primitive<bigint> {
  if (!HEX.test(text)) {
    throw new Error(`Expected a hex number, got ${text}`);
  }
  return { code: "0A", value: BigInt(`0x${text}`) };
}

const BASE64 = /^[A-Za-z0-9\-_]+$/;

export function path(text: string): Primitive<string> {
  return { code: BASE64.test(text) && !text.startsWith("A") ? "4A" : "4B", value: text };
}
