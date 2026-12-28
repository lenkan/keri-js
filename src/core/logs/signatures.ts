import { decodePrimitive, indexedSignatures } from "../../cesr/main.ts";
import { encodeThreshold, parseThreshold, type Threshold } from "../keys/main.ts";

/** The members that have not signed, or none when the threshold is met */
export function unsigned(members: readonly string[], threshold: Threshold, indices: readonly number[]): string[] {
  const signed = new Set(indices);
  const { weights, required } = parseThreshold(encodeThreshold(threshold), members.length);
  const sum = members.reduce((total, _, index) => total + (signed.has(index) ? weights[index] : 0), 0);

  return sum >= required ? [] : members.filter((_, index) => !signed.has(index));
}

/** One signature for each index. A replayed stream would otherwise double them. */
export function addIndexed(signatures: readonly string[], signature: string): string[] {
  const index = signatureIndex(signature);
  return signatures.some((existing) => signatureIndex(existing) === index)
    ? [...signatures]
    : [...signatures, signature];
}

export function signatureIndex(signature: string): number {
  return decodePrimitive(indexedSignatures, signature).index;
}
