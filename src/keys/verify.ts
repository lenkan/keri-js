import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, indexedSignatures, keys as keyCodes, type Primitive, signatures } from "../cesr/main.ts";

export interface VerifyOptions {
  keys: readonly string[];
  /** Indexed signatures, whose index says which key they are of */
  sigs: readonly string[];
}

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

/**
 * Validates that every signature present is cryptographically valid for its key,
 * but does NOT check that the threshold is met.
 */
export function verifySignatures(payload: Uint8Array, options: VerifyOptions): VerifyResult {
  const keys = options.keys.map((key) => decodePrimitive(keyCodes, key));
  const sigs = options.sigs.map((sig) => decodePrimitive(indexedSignatures, sig));

  for (let idx = 0; idx < keys.length; idx++) {
    const sig = sigs.find((s) => s.index === idx);
    if (!sig) continue;
    if (!verifyRaw(payload, keys[idx], sig.value)) {
      return { ok: false, error: `Invalid signature for key at index ${idx}` };
    }
  }

  return { ok: true };
}
