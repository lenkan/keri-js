import { ed25519 } from "@noble/curves/ed25519.js";
import { encodePrimitive } from "../src/cesr/internal.ts";
import { indexedSignatures, signatures } from "../src/cesr/main.ts";
import type { KeyPair } from "../src/keys/main.ts";

/** Signs without checking that the key is one of the event, so that a test can also build a wrong signature */
export function signRaw(payload: Uint8Array, key: Uint8Array, index?: number): string {
  const value = ed25519.sign(payload, key);

  return index === undefined
    ? encodePrimitive(signatures, { code: "0B", value })
    : encodePrimitive(indexedSignatures, { code: "A", value, index });
}

/** One indexed signature per key, indexed by position — the order the signing keys are listed in. */
export function signWith(event: { readonly raw: Uint8Array }, keys: KeyPair[]): string[] {
  return keys.map((key, index) => signRaw(event.raw, key.privateKey, index));
}
