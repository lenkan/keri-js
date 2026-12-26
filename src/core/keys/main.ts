/**
 * Keys, the signatures made with them, and how many of them are enough.
 *
 * Everything here is below any particular message type: a `Signer` does not know
 * what it is signing, and `verifySignature` does not know which log the key came
 * from. Attaching a signature to a message is each protocol's own job.
 */
export { type DigestCode, digest, digestCode, digestWith, indexOfCommitment } from "./digest.ts";
export { type GenerateKeyPairOptions, generateKeyPair, isTransferable, type KeyPair } from "./key-pair.ts";
export {
  type Ed25519Signer,
  type Ed25519SignerOptions,
  ed25519Signer,
  encodePublicKey,
  indexSignature,
  type PublicKeyOptions,
  type Signature,
  type Signer,
  signWith,
} from "./signer.ts";
export {
  decodeThreshold,
  type EncodedThreshold,
  encodeThreshold,
  parseThreshold,
  type Threshold,
  type WeightedThreshold,
} from "./threshold.ts";
export { verifyIndexedSignature, verifySignature } from "./verify-signature.ts";
