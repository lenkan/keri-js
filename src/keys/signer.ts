import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, encodePrimitive, indexedSignatures, keys, signatures } from "../cesr/main.ts";
import { indexOfCommitment } from "./digest.ts";

/**
 * Produces signatures for one key.
 *
 * Synchronous, because the keys this holds are in memory. A key that must be
 * awaited — an HSM, a hardware wallet, a non-extractable WebCrypto `CryptoKey`
 * — is not a `Signer`: sign with it yourself and pass the {@link Signature} on.
 */
export interface Signer {
  /** CESR-encoded public key. */
  readonly publicKey: string;

  sign(payload: Uint8Array): Signature;
}

/** The signature in CESR, made with the signer when it is one */
export function signatureOf(payload: Uint8Array, by: Signer | Signature): Signature & { signature: string } {
  const { publicKey, signature } = "sign" in by ? by.sign(payload) : by;
  if (publicKey === undefined || signature === undefined) {
    throw new Error("Not a signature. A signer that is async has to be awaited first.");
  }
  return { publicKey, signature: encodeSignature(publicKey, signature) };
}

/** An unindexed signature paired with the key that produced it. */
export interface Signature {
  publicKey: string;
  /** CESR text, or the plain bytes that WebCrypto or a KMS gives. The key says which algorithm it is. */
  signature: string | Uint8Array | ArrayBuffer;
}

/** Holds an Ed25519 key, and gives its signatures in CESR */
export interface Ed25519Signer extends Signer {
  sign(payload: Uint8Array): Signature & { signature: string };
}

export interface PublicKeyOptions {
  /** Ed25519 when left out, which is the only one so far */
  algorithm?: "Ed25519";
  /** Emit the public key under `Ed25519N`, committing the AID to never rotate. */
  nonTransferable?: boolean;
}

export function ed25519Signer(privateKey: Uint8Array, options?: { nonTransferable?: boolean }): Ed25519Signer {
  const publicKey = encodePublicKey(ed25519.getPublicKey(privateKey), { nonTransferable: options?.nonTransferable });

  return {
    publicKey,
    sign(payload) {
      return { publicKey, signature: encodeSignature(publicKey, ed25519.sign(payload, privateKey)) };
    },
  };
}

/** A public key in CESR, from the plain bytes that WebCrypto or a KMS gives */
export function encodePublicKey(bytes: Uint8Array | ArrayBuffer, options?: PublicKeyOptions): string {
  const algorithm = options?.algorithm ?? "Ed25519";
  if (algorithm !== "Ed25519") {
    throw new Error(`Unsupported key algorithm: ${algorithm}`);
  }
  return encodePrimitive(keys, { code: options?.nonTransferable ? "B" : "D", value: new Uint8Array(bytes) });
}

/** The signature codes of each key code */
const SIGNATURE_CODES: Readonly<Record<string, "0B">> = { B: "0B", D: "0B" };

/** A signature in CESR, also when it is the plain bytes that WebCrypto or a KMS gives. */
export function encodeSignature(publicKey: string, signature: Signature["signature"]): string {
  if (typeof signature === "string") {
    return signature;
  }

  const code = SIGNATURE_CODES[decodePrimitive(keys, publicKey).code];
  if (!code) {
    throw new Error(`Unsupported key: ${publicKey}`);
  }
  return encodePrimitive(signatures, { code, value: new Uint8Array(signature) });
}

/** The indexed codes of each signature code: for a small index and a large one, with an ondex or without */
const INDEXED_CODES = {
  "0B": { both: ["A", "2A"], current: ["B", "2B"] },
  "0C": { both: ["C", "2C"], current: ["D", "2D"] },
  "0I": { both: ["E", "2E"], current: ["F", "2F"] },
  "1AAE": { both: ["0A", "3A"], current: ["0B", "3B"] },
} as const;

const MAX_SMALL_INDEX = 63;

function indexSignature(signature: string, index: number, ondex: number | null): string {
  const { code, value } = decodePrimitive(signatures, signature);
  const [small, large] = INDEXED_CODES[code][ondex === null ? "current" : "both"];
  const indexed = index <= MAX_SMALL_INDEX && (ondex === null || ondex === index) ? small : large;

  return encodePrimitive(indexedSignatures, { code: indexed, value, index, ondex: ondex ?? undefined });
}

/**
 * Index each signature by where its key sits in `keys` — the position
 * `verifySignatures` resolves it back from. Argument order carries no meaning,
 * so a subset of the keys, in any order, indexes correctly.
 *
 * A rotation also gives `priorNext`, the next key digests of the prior establishment event, and each
 * signature then names where its key sits there: the ondex. A key that is not there signs for `keys` only.
 */
export function indexSignatures(
  signatures: { publicKey: string; signature: string }[],
  keys: readonly string[],
  priorNext?: readonly string[],
): string[] {
  return signatures.map(({ publicKey, signature }) => {
    const idx = keys.indexOf(publicKey);
    if (idx === -1) {
      throw new Error(`Key ${publicKey} is not one of the signing keys: ${keys.join(", ")}`);
    }

    const ondex = priorNext ? indexOfCommitment(priorNext, publicKey) : idx;
    return indexSignature(signature, idx, ondex === -1 ? null : ondex);
  });
}
