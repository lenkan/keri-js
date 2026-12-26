import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, indexedSignatures, keys as keyCodes, signatures } from "../../cesr/main.ts";

function verifyRaw(payload: Uint8Array, publicKey: string, signature: Uint8Array): void {
  const { code, value } = decodePrimitive(keyCodes, publicKey);
  if (code !== "B" && code !== "D") {
    throw new Error(`Unsupported key code: ${code}`);
  }
  if (!ed25519.verify(signature, payload, value)) {
    throw new Error(`Invalid signature by ${publicKey}`);
  }
}

/** Throws unless the signature is one of `payload` by the key. Both are CESR text. */
export function verifySignature(payload: Uint8Array, publicKey: string, signature: string): void {
  verifyRaw(payload, publicKey, decodePrimitive(signatures, signature).value);
}

/** The same for a signature whose index says which of `publicKeys` it is by */
export function verifyIndexedSignature(payload: Uint8Array, publicKeys: readonly string[], signature: string): void {
  const { index, value } = decodePrimitive(indexedSignatures, signature);
  if (index >= publicKeys.length) {
    throw new Error(`The index of the signature is ${index}, and the number of keys is ${publicKeys.length}`);
  }
  verifyRaw(payload, publicKeys[index], value);
}
