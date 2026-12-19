import { blake3 } from "@noble/hashes/blake3.js";
import { encodePrimitive } from "../cesr/internal.ts";
import { digests, encodeUtf8 } from "../cesr/main.ts";

/**
 * The digest committing to a next public key, for the `n` field of an
 * establishment event. Takes the CESR-encoded public key, not raw bytes.
 */
export function nextKeyDigest(publicKey: string): string {
  return encodePrimitive(digests, { code: "E", value: blake3(encodeUtf8(publicKey), { dkLen: 32 }) });
}
