import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, encodePrimitive, indexedSignatures, keys, signatures } from "../../cesr/main.ts";
import { indexOfCommitment } from "./digest.ts";
import { verifySignature } from "./verify-signature.ts";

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

  /** The plain bytes of the signature */
  sign(payload: Uint8Array): Uint8Array;
}

/** The signature in CESR, made with the signer when it is one. Throws when it is not valid. */
export function signWith(by: Signer | Signature, payload: Uint8Array): { publicKey: string; signature: string } {
  // Typed as `unknown` since JavaScript can give an async signer, or its promise of a signature
  const signature: unknown = "sign" in by ? by.sign(payload) : by.signature;
  const { publicKey } = by;
  if (publicKey === undefined || signature === undefined || signature instanceof Promise) {
    throw new Error("Not a signature, and a signer that is async has to be awaited first");
  }

  const encoded = encodeSignature(publicKey, signature as Signature["signature"]);
  verifySignature(payload, publicKey, encoded);
  return { publicKey, signature: encoded };
}

/** An unindexed signature paired with the key that produced it. */
export interface Signature {
  publicKey: string;
  /** The plain bytes, as WebCrypto or a KMS gives them. The key says which algorithm it is. */
  signature: Uint8Array | ArrayBuffer;
}

export interface PublicKeyOptions {
  /** Ed25519 when left out, which is the only one so far */
  algorithm?: "Ed25519";
  /** Emit the public key under `Ed25519N`, committing the identifier to never rotate. */
  nonTransferable?: boolean;
}

export interface Ed25519SignerOptions {
  nonTransferable?: boolean;
}

export function ed25519Signer(privateKey: Uint8Array, options: Ed25519SignerOptions = {}): Signer {
  const publicKey = encodePublicKey(ed25519.getPublicKey(privateKey), { nonTransferable: options.nonTransferable });

  return {
    publicKey,
    sign(payload) {
      return ed25519.sign(payload, privateKey);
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

function encodeSignature(publicKey: string, signature: Signature["signature"]): string {
  const code = SIGNATURE_CODES[decodePrimitive(keys, publicKey).code];
  if (!code) {
    throw new Error(`Unsupported key: ${publicKey}`);
  }
  return encodePrimitive(signatures, { code, value: new Uint8Array(signature) });
}

const MAX_SMALL_INDEX = 63;

/**
 * Index a signature by where its key sits in `keys`.
 *
 * A rotation also gives `priorNext`, the next key digests of the prior establishment event, and the
 * signature then names where its key sits there: the ondex. A key that is not there signs for `keys` only.
 */
export function indexSignature(
  { publicKey, signature }: { publicKey: string; signature: string },
  keys: readonly string[],
  priorNext?: readonly string[],
): string {
  const index = keys.indexOf(publicKey);
  if (index === -1) {
    throw new Error(`Key ${publicKey} is not one of the signing keys: ${keys.join(", ")}`);
  }

  const { code, value } = decodePrimitive(signatures, signature);
  if (code !== "0B") {
    throw new Error(`Unsupported signature code: ${code}`);
  }

  const ondex = priorNext ? indexOfCommitment(priorNext, publicKey) : index;
  if (ondex === -1) {
    return encodePrimitive(indexedSignatures, { code: index <= MAX_SMALL_INDEX ? "B" : "2B", value, index });
  }

  const small = index <= MAX_SMALL_INDEX && ondex === index;
  return encodePrimitive(indexedSignatures, { code: small ? "A" : "2A", value, index, ondex });
}
