import { digests } from "../cesr/main.ts";
import { type DigestCode, digestWith } from "../keys/main.ts";

/** Placeholder occupying a SAID field while the digest over the event is computed. */
export const DUMMY_SAID = "#".repeat(44);

export function placeholder(code: DigestCode): string {
  return "#".repeat(digests.codes[code].size ?? DUMMY_SAID.length);
}

/**
 * Fills the fields `labels` with the digest over `event`, computed with the placeholder in them, whatever they hold.
 * Each gets a Blake3-256 digest, unless `codes` says otherwise.
 */
export function saidify<T extends Record<string, unknown>>(
  event: T,
  labels: string[],
  codes: Record<string, DigestCode> = {},
): T {
  const placeholders = Object.fromEntries(labels.map((label) => [label, placeholder(codes[label] ?? "E")]));
  const serialized = JSON.stringify({ ...event, ...placeholders });
  const filled = Object.fromEntries(labels.map((label) => [label, digestWith(codes[label] ?? "E", serialized)]));

  return { ...event, ...filled };
}
