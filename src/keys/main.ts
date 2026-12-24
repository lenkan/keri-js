/**
 * Keys, the signatures made with them, and how many of them are enough.
 *
 * Everything here is below any particular message type: a `Signer` does not know
 * what it is signing, and `verifySignatures` does not know which log the keys came
 * from. Attaching a signature to a message is each protocol's own job.
 */
export { type DigestCode, digest, digestCode, digestWith, indexOfCommitment, nextKeyDigest } from "./digest.ts";
export { type GenerateKeyPairOptions, generateKeyPair, isTransferable, type KeyPair } from "./keys.ts";
export {
  type Ed25519Signer,
  ed25519Signer,
  encodePublicKey,
  indexSignatures,
  type PublicKeyOptions,
  type Signature,
  type Signer,
  signatureOf,
} from "./signer.ts";
export { parseThreshold, type Threshold, type WeightedThreshold } from "./threshold.ts";
export {
  type VerifyOptions,
  type VerifyResult,
  verifySignature,
  verifySignatures,
} from "./verify.ts";
