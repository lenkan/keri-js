import { blake2b, blake2s } from "@noble/hashes/blake2.js";
import { blake3 } from "@noble/hashes/blake3.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_512 } from "@noble/hashes/sha3.js";
import { decodePrimitive, digests, encodePrimitive, encodeUtf8 } from "../cesr/main.ts";

export type DigestCode = keyof typeof digests.codes;

const HASHES: Record<DigestCode, (bytes: Uint8Array) => Uint8Array> = {
  E: (bytes) => blake3(bytes, { dkLen: 32 }),
  F: (bytes) => blake2b(bytes, { dkLen: 32 }),
  G: (bytes) => blake2s(bytes, { dkLen: 32 }),
  H: sha3_256,
  I: sha256,
  "0D": (bytes) => blake3(bytes, { dkLen: 64 }),
  "0E": (bytes) => blake2b(bytes, { dkLen: 64 }),
  "0F": sha3_512,
  "0G": sha512,
};

/** Blake3-256 of the bytes, or of the UTF-8 of a string */
export function digest(input: Uint8Array | string): string {
  return digestWith("E", input);
}

export function digestWith(code: DigestCode, input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? encodeUtf8(input) : input;
  return encodePrimitive(digests, { code, value: HASHES[code](bytes) });
}

/** The algorithm of a digest, to check it with. Blake3-256 for a value that is not one, which then never matches. */
export function digestCode(value: unknown): DigestCode {
  try {
    return decodePrimitive(digests, String(value)).code as DigestCode;
  } catch {
    return "E";
  }
}

/** Where the key is committed to among next key digests, each with its own algorithm, or -1. */
export function indexOfCommitment(digests: readonly string[], publicKey: string): number {
  // biome-ignore lint/complexity/useIndexOf: what is searched for differs per entry
  return digests.findIndex((committed) => committed === digestWith(digestCode(committed), publicKey));
}

/**
 * The digest committing to a next public key, for the `n` field of an
 * establishment event. Takes the CESR-encoded public key, not raw bytes.
 */
export function nextKeyDigest(publicKey: string): string {
  return digest(publicKey);
}
