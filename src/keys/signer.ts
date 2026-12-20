import { ed25519 } from "@noble/curves/ed25519.js";
import { decodePrimitive, encodePrimitive, indexedSignatures, keys, signatures } from "../cesr/main.ts";

/**
 * Produces signatures for one key.
 *
 * Synchronous, because the keys this holds are in memory. A key that must be
 * awaited — an HSM, a hardware wallet, a non-extractable WebCrypto `CryptoKey`
 * — is not a `Signer`: sign with it yourself and pass the result as
 * {@link Signature `signatures`}.
 */
export interface Signer {
  /** CESR-encoded public key. */
  readonly publicKey: string;

  /** Unindexed, together with the key, so that it can be added as it is. */
  sign(payload: Uint8Array): Signature & { signature: string };
}

/** An unindexed signature paired with the key that produced it. */
export interface Signature {
  publicKey: string;
  /** CESR text, or the plain bytes that WebCrypto or a KMS gives. The key says which algorithm it is. */
  signature: string | Uint8Array;
}

export interface Ed25519SignerOptions {
  /** Emit the public key under `Ed25519N`, committing the AID to never rotate. */
  nonTransferable?: boolean;
}

export function ed25519Signer(privateKey: Uint8Array, options?: Ed25519SignerOptions): Signer {
  const publicKey = encodePublicKey(ed25519.getPublicKey(privateKey), options);

  return {
    publicKey,
    sign(payload) {
      return { publicKey, signature: encodeSignature(publicKey, ed25519.sign(payload, privateKey)) };
    },
  };
}

/** An Ed25519 public key in CESR, from the plain bytes that WebCrypto or a KMS gives */
export function encodePublicKey(bytes: Uint8Array, options?: Ed25519SignerOptions): string {
  return encodePrimitive(keys, { code: options?.nonTransferable ? "B" : "D", value: bytes });
}

/** The signature codes of each key code */
const SIGNATURE_CODES: Readonly<Record<string, "0B">> = { B: "0B", D: "0B" };

/** A signature in CESR, also when it is the plain bytes that WebCrypto or a KMS gives. */
export function encodeSignature(publicKey: string, signature: string | Uint8Array): string {
  if (typeof signature === "string") {
    return signature;
  }

  const code = SIGNATURE_CODES[decodePrimitive(keys, publicKey).code];
  if (!code) {
    throw new Error(`Unsupported key: ${publicKey}`);
  }
  return encodePrimitive(signatures, { code, value: signature });
}

/** The indexed codes of each signature code, for an index of one character and for a larger one */
const INDEXED_CODES = {
  "0B": ["A", "2A"],
  "0C": ["C", "2C"],
  "0I": ["E", "2E"],
  "1AAE": ["0B", "3B"],
} as const;

const MAX_SMALL_INDEX = 63;

function indexSignature(signature: string, index: number): string {
  const { code, value } = decodePrimitive(signatures, signature);
  const [small, large] = INDEXED_CODES[code];
  const indexed = index > MAX_SMALL_INDEX ? large : small;
  const { currentOnly } = indexedSignatures.codes[indexed];

  return encodePrimitive(indexedSignatures, { code: indexed, value, index, ondex: currentOnly ? undefined : index });
}

/**
 * Index each signature by where its key sits in `keys` — the position
 * `verifySignatures` resolves it back from. Argument order carries no meaning,
 * so a subset of the keys, in any order, indexes correctly.
 */
export function indexSignatures(signatures: { publicKey: string; signature: string }[], keys: string[]): string[] {
  return signatures.map(({ publicKey, signature }) => {
    const idx = keys.indexOf(publicKey);
    if (idx === -1) {
      throw new Error(`Key ${publicKey} is not one of the signing keys: ${keys.join(", ")}`);
    }

    return indexSignature(signature, idx);
  });
}
