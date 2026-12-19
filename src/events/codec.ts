import type { numbers, Primitive, PrimitiveOf, paths } from "../cesr/main.ts";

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
