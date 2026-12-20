import { blake3 } from "@noble/hashes/blake3.js";
import { digests, encodePrimitive, encodeUtf8 } from "../cesr/main.ts";

/** Placeholder occupying a SAID field while the digest over the event is computed. */
export const DUMMY_SAID = "#".repeat(44);

function calculateSaid(event: Record<string, unknown>): string {
  return encodePrimitive(digests, { code: "E", value: blake3(encodeUtf8(JSON.stringify(event)), { dkLen: 32 }) });
}

/** Fills the fields `labels` with the digest over `event`, computed with the placeholder in them, whatever they hold. */
export function saidify<T extends Record<string, unknown>>(event: T, labels: string[]): T {
  const placeholders = Object.fromEntries(labels.map((label) => [label, DUMMY_SAID]));
  const digest = calculateSaid({ ...event, ...placeholders });
  const filled = Object.fromEntries(labels.map((label) => [label, digest]));

  return { ...event, ...filled };
}
