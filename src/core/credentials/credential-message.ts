import { digestCode } from "../keys/main.ts";
import {
  ACDC_VERSION_STRING,
  type CredentialBody,
  type CredentialEdges,
  type CredentialMessage,
  type CredentialRules,
  type CredentialSubject,
  credentialMessage,
  encodeEvent,
  saidify,
  timestamp,
  verifyEventSaid,
  verifyKeyOrder,
} from "../messages/main.ts";

export interface CredentialMessageArgs {
  issuer: string;
  /** The identifier of the registry */
  registry: string;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  timestamp?: Date;
}

const SECTION_LABELS = ["a", "e", "r"];

// `d` is the section SAID, `i` the issuee, `dt` the issuance date and `u` the
// blinding nonce — none of them claims the issuer is asserting.
const ATTRIBUTE_METADATA = ["d", "i", "dt", "u"];

function attributes(body: CredentialBody): Record<string, unknown> | null {
  const section = body.a as unknown;
  // Compact and partially disclosed credentials carry a bare SAID string here.
  return typeof section === "object" && section !== null ? (section as Record<string, unknown>) : null;
}

/** The claims an ACDC asserts, with the attribute section's metadata removed. */
export function disclosedAttributes(body: CredentialBody): [string, unknown][] {
  return Object.entries(attributes(body) ?? {}).filter(([key]) => !ATTRIBUTE_METADATA.includes(key));
}

/** The identifier the credential was issued to, when the attribute section names one. */
export function credentialIssuee(body: CredentialBody): string | null {
  const value = attributes(body)?.i;
  return typeof value === "string" ? value : null;
}

/** When the attribute section says it was made */
export function credentialTimestamp(body: CredentialBody): string | null {
  const value = attributes(body)?.dt;
  return typeof value === "string" ? value : null;
}

/** Throws unless its SAID and those of its sections are what they should be. The sections first, to name the wrong one. */
export function verifyCredentialSaid(body: CredentialBody): void {
  for (const label of SECTION_LABELS) {
    const section = (body as Record<string, unknown>)[label];

    // A compact or partially disclosed section is a bare SAID string with nothing to recompute.
    if (section === undefined || typeof section === "string") {
      continue;
    }

    if (typeof section !== "object" || section === null || Array.isArray(section)) {
      throw new Error(`Section '${label}' is not an object`);
    }

    const block = section as Record<string, unknown>;
    if (typeof block.d !== "string") {
      throw new Error(`Section '${label}' has no SAID`);
    }

    // Spread first so `d` keeps its original key position; JSON.stringify is order sensitive.
    const recomputed = saidify(block, ["d"], { d: digestCode(block.d) });
    if (recomputed.d !== block.d) {
      throw new Error(`SAID mismatch on section '${label}': expected ${String(recomputed.d)}, got ${block.d}`);
    }
  }

  verifyEventSaid(body);
}

export function createCredential(args: CredentialMessageArgs): CredentialMessage {
  const metadata = Object.keys(args.claims).find((name) => ATTRIBUTE_METADATA.includes(name));
  if (metadata) {
    throw new Error(`"${metadata}" is not a claim, it is a field of the attribute section`);
  }

  // An object here would be written as `{}` without complaint
  if (args.issuee && typeof args.issuee !== "string") {
    throw new Error("The issuee is not a string, such as the `id` of an identifier");
  }

  verifyKeyOrder(args.claims, "claims");
  verifyKeyOrder(args.edges, "edges");
  verifyKeyOrder(args.rules, "rules");

  const claims = Object.entries(args.claims).map(([name, value]) => [
    name,
    value instanceof Date ? timestamp(value) : value,
  ]);

  const body = encodeEvent<CredentialBody>({
    v: ACDC_VERSION_STRING,
    d: "",
    i: args.issuer,
    ri: args.registry,
    s: args.schema,
    a: section<CredentialSubject>({
      ...(args.issuee && { i: args.issuee }),
      dt: timestamp(args.timestamp),
      ...Object.fromEntries(claims),
    }),
    ...(args.edges && { e: section<CredentialEdges>(args.edges) }),
    r: section<CredentialRules>(args.rules ?? {}),
  });

  return credentialMessage(body);
}

/** A SAID given in `fields` is replaced, since it is computed over the placeholder */
function section<T extends { d: string }>(fields: Record<string, unknown>): T {
  const { d: _, ...rest } = fields;
  return saidify({ d: "", ...rest }, ["d"]) as T;
}
