import { blake3 } from "@noble/hashes/blake3.js";
import { digests, encodePrimitive, encodeUtf8 } from "../cesr/main.ts";

/** Blake3-256 of the bytes, or of the UTF-8 of a string */
export function digest(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? encodeUtf8(input) : input;
  return encodePrimitive(digests, { code: "E", value: blake3(bytes, { dkLen: 32 }) });
}

/**
 * The digest committing to a next public key, for the `n` field of an
 * establishment event. Takes the CESR-encoded public key, not raw bytes.
 */
export function nextKeyDigest(publicKey: string): string {
  return digest(publicKey);
}
