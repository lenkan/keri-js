import type { numbers, Primitive, paths, TablePrimitive } from "../cesr/main.ts";

const HEX = /^[0-9a-f]+$/;

/** Sequence numbers are hex in bodies, and numbers in groups. */
export function toHex(number: Primitive<bigint>): string {
  return number.value.toString(16);
}

/** The codes that KERIpy picks from, with the bytes they hold. */
const NUMBER_CODES = [
  ["M", 2],
  ["R", 5],
  ["N", 8],
  ["S", 11],
  ["T", 14],
  ["U", 17],
] as const;

/** Version 1 always has the 16 byte form. Version 2 has the shortest one. */
export function fromHex(text: string, major: 1 | 2): TablePrimitive<typeof numbers> {
  if (!HEX.test(text)) {
    throw new Error(`Expected a hex number, got ${text}`);
  }

  const value = BigInt(`0x${text}`);
  if (major === 1) {
    return { code: "0A", value };
  }

  const shortest = NUMBER_CODES.find(([, bytes]) => value < 1n << BigInt(8 * bytes));
  if (!shortest) {
    throw new Error(`Number ${text} is too large`);
  }
  return { code: shortest[0], value };
}

const BASE64 = /^[A-Za-z0-9\-_]+$/;

export function path(text: string): TablePrimitive<typeof paths> {
  return { code: BASE64.test(text) && !text.startsWith("A") ? "4A" : "4B", value: text };
}
