import { decodeUtf8, encodePrimitive, salts, VersionString } from "../cesr/main.ts";
import { type DigestCode, digestCode, type VerifyResult } from "../keys/main.ts";
import { serialize } from "./message.ts";
import { DUMMY_SAID, placeholder, saidify } from "./said.ts";
import type { MessageDefinition } from "./versions/field.ts";
import { checkFields, definitionOf, saidLabels } from "./versions/resolve.ts";

export { DUMMY_SAID };

export type KeriVersion = 1 | 2;

/** For the `v` of a new body. {@link encodeEvent} writes the size. */
export const KERI_VERSION_STRINGS: Readonly<Record<KeriVersion, string>> = {
  1: VersionString.KERI_LEGACY,
  2: VersionString.KERI,
};

export const ACDC_VERSION_STRING: string = VersionString.ACDC_LEGACY;

export function formatDate(date: Date): string {
  return date.toISOString().replace("Z", "000+00:00");
}

/**
 * A `Date` holds milliseconds, KERI writes microseconds, and the SAID is computed over the text.
 * So a timestamp that came off the wire travels as the string it arrived as: round-tripping it
 * through `Date` would round `…019676` to `…019000` and change the event's digest.
 */
export function timestamp(dt: Date | string | undefined): string {
  return typeof dt === "string" ? dt : formatDate(dt ?? new Date());
}

export function randomNonce(): string {
  return encodePrimitive(salts, { code: "0A", value: crypto.getRandomValues(new Uint8Array(16)) });
}

interface Versioned {
  /** Its size does not have to be correct. */
  readonly v: string;
  readonly [label: string]: unknown;
}

function computeSaids(
  body: Versioned,
  definition: MessageDefinition,
  codes: Record<string, DigestCode> = {},
): Record<string, unknown> {
  const labels = saidLabels(body, definition);
  const placeholders = Object.fromEntries(
    labels.filter((label) => body[label] !== undefined).map((label) => [label, placeholder(codes[label] ?? "E")]),
  );
  const sized = JSON.parse(decodeUtf8(serialize({ ...body, ...placeholders })));
  return saidify(sized, labels, codes);
}

/**
 * Computes the SAIDs and the size of a body, whose version string says which fields it has. An
 * identifier that is left empty becomes the SAID. Throws unless the result is well formed.
 */
export function encodeEvent<B extends Versioned>(body: B): B {
  const definition = definitionOf(body);
  const encoded = computeSaids(body, definition);
  checkFields(encoded, definition);
  return encoded as B;
}

/**
 * Recomputes the SAIDs of a body and compares them with those it has.
 *
 * Uses its version string as it is, since the digest is over that too.
 */
export function verifyEventSaid(body: Versioned): VerifyResult {
  let definition: MessageDefinition;
  try {
    definition = definitionOf(body);
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }

  const labels = saidLabels(body, definition);
  const codes = Object.fromEntries(labels.map((label) => [label, digestCode(body[label])]));
  const recomputed = computeSaids(body, definition, codes);
  const subject = typeof body.t === "string" ? ` for ${body.t}` : "";
  const label = labels.find((label) => recomputed[label] !== body[label]);

  return label === undefined
    ? { ok: true }
    : {
        ok: false,
        error: `SAID mismatch on '${label}'${subject}: expected ${String(recomputed[label])}, got ${String(body[label])}`,
      };
}
