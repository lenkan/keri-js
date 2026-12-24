import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, indexedSignatures, keys as keyCodes, type Primitive, signatures } from "../cesr/main.ts";

export type VerifyResult =
  | {
      ok: true;
      error?: null;
    }
  | {
      ok: false;
      error: string;
    };

function verifyRaw(payload: Uint8Array, key: Primitive<Uint8Array>, sig: Uint8Array): boolean {
  switch (key.code) {
    case "B":
    case "D":
      return ed25519.verify(sig, payload, key.value);
    default:
      throw new Error(`Unsupported key code: ${key.code}`);
  }
}

/**
 * Check one unindexed signature against one public key, both CESR-encoded.
 *
 * Returns a result rather than throwing so an unsupported key code in a stream
 * is reported for that message instead of aborting the whole pass.
 */
export function verifySignature(payload: Uint8Array, publicKey: string, signature: string): VerifyResult {
  try {
    const key = decodePrimitive(keyCodes, publicKey);
    const sig = decodePrimitive(signatures, signature);
    return verifyRaw(payload, key, sig.value) ? { ok: true } : { ok: false, error: "Invalid signature" };
  } catch (error) {
    // Covers both a malformed primitive and verifyRaw's unsupported-code throw.
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

/** The same for a signature whose index says which of `publicKeys` it is of */
export function verifyIndexedSignature(
  payload: Uint8Array,
  publicKeys: readonly string[],
  signature: string,
): VerifyResult {
  try {
    const { index, value } = decodePrimitive(indexedSignatures, signature);
    if (index >= publicKeys.length) {
      return { ok: false, error: `The index is ${index}, and the number of keys is ${publicKeys.length}` };
    }
    const key = decodePrimitive(keyCodes, publicKeys[index]);
    return verifyRaw(payload, key, value) ? { ok: true } : { ok: false, error: "Invalid signature" };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}
