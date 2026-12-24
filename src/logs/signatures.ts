import { decodePrimitive, indexedSignatures } from "../cesr/main.ts";
import { encodeThreshold, parseThreshold, type Threshold, verifyIndexedSignature } from "../keys/main.ts";

/** The members that have not signed, or none when the threshold is met */
export function unsigned(members: readonly string[], threshold: Threshold, indices: readonly number[]): string[] {
  const signed = new Set(indices);
  const { weights, required } = parseThreshold(encodeThreshold(threshold), members.length);
  const sum = members.reduce((total, _, index) => total + (signed.has(index) ? weights[index] : 0), 0);

  return sum >= required ? [] : members.filter((_, index) => !signed.has(index));
}

export function verifyIndexed(raw: Uint8Array, members: readonly string[], signature: string, role: string): void {
  const result = verifyIndexedSignature(raw, members, signature);
  if (!result.ok) {
    throw new Error(`Invalid signature by ${role} ${members[indexOf(signature)] ?? "unknown"}: ${result.error}`);
  }
}

/** One signature for each index. A replayed stream would otherwise double them. */
export function addIndexed(signatures: readonly string[], signature: string): string[] {
  const index = indexOf(signature);
  return signatures.some((existing) => indexOf(existing) === index) ? [...signatures] : [...signatures, signature];
}

export function indexOf(signature: string): number {
  return decodePrimitive(indexedSignatures, signature).index;
}
