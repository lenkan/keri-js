import { digestCode } from "../keys/main.ts";
import {
  type CredentialBody,
  type CredentialEdges,
  type CredentialRules,
  type CredentialSubject,
  isFieldMap,
} from "./body.ts";
import { ACDC_VERSION_STRING, encodeEvent, timestamp, verifyEventSaid } from "./encode-event.ts";
import { verifyKeyOrder } from "./key-order.ts";
import { type CredentialMessage, credentialMessage, signedBody } from "./message.ts";
import { saidify } from "./said.ts";

export interface IssueArgs {
  /** The identifier of the registry */
  registry: string;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  /** Of the credential and of its issuance */
  timestamp?: Date;
}

/** What an ACDC says, without its log */
export interface Container {
  readonly said: string;
  readonly schema: string;
  readonly registry: string;
  readonly issuer: string;
  readonly issuee: string | null;
  readonly timestamp: Date | null;
  readonly claims: Record<string, unknown>;
  readonly edges: Readonly<Record<string, string>>;
  readonly rules: Readonly<Record<string, unknown>>;
}

/** Throws when its SAID is wrong, or when it is in no registry. */
export function readCredential(message: CredentialMessage): Container {
  const body = signedBody(message);
  verifyCredentialSaid(body);
  if (body.ri === undefined) {
    throw new Error(`${body.d} has no registry`);
  }

  const timestamp = credentialTimestamp(body);
  return {
    said: body.d,
    schema: body.s,
    registry: body.ri,
    issuer: body.i,
    issuee: credentialIssuee(body),
    timestamp: timestamp === null ? null : new Date(timestamp),
    claims: Object.fromEntries(disclosedAttributes(body)),
    edges: readEdges(body),
    rules: readSection(body.r),
  };
}

export function readEdges(body: CredentialBody): Record<string, string> {
  const edges: Record<string, string> = {};
  for (const [label, edge] of Object.entries(readSection(body.e))) {
    if (isFieldMap(edge) && typeof edge.n === "string") {
      edges[label] = edge.n;
    }
  }
  return edges;
}

/** Without its SAID. Empty when it is left out, or not disclosed. */
function readSection(section: CredentialBody["e" | "r"]): Record<string, unknown> {
  if (!isFieldMap(section)) {
    return {};
  }
  const { d: _, ...fields } = section;
  return fields;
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
function disclosedAttributes(body: CredentialBody): [string, unknown][] {
  return Object.entries(attributes(body) ?? {}).filter(([key]) => !ATTRIBUTE_METADATA.includes(key));
}

/** The identifier the credential was issued to, when the attribute section names one. */
function credentialIssuee(body: CredentialBody): string | null {
  const value = attributes(body)?.i;
  return typeof value === "string" ? value : null;
}

/** When the attribute section says it was made */
function credentialTimestamp(body: CredentialBody): string | null {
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

export function createCredential(args: IssueArgs & { issuer: string }): CredentialMessage {
  const metadata = Object.keys(args.claims).find((name) => ATTRIBUTE_METADATA.includes(name));
  if (metadata) {
    throw new Error(`"${metadata}" is not a claim, it is a field of the attribute section`);
  }

  if (typeof args.issuer !== "string") {
    throw new Error("The issuer is not a string, such as the `id` of an identifier");
  }
  if (typeof args.registry !== "string") {
    throw new Error("The registry is not a string, such as the `id` of a registry");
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
