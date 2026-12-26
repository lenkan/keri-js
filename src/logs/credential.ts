import * as Credentials from "../credentials/main.ts";
import {
  type CredentialBody,
  type CredentialMessage,
  isFieldMap,
  type KeriMessage,
  signedBody,
} from "../events/main.ts";
import type { Registry } from "./registry.ts";

/** A document, and nothing about its status */
export interface Credential {
  readonly said: string;
  readonly schema: string;
  readonly registry: string;
  readonly issuer: string;
  readonly issuee: string | null;
  /** When the issuer says it was made */
  readonly timestamp: Date | null;
  readonly claims: Record<string, unknown>;
  /** The SAIDs of the credentials it points at, by the label of the edge */
  readonly edges: Readonly<Record<string, string>>;
  readonly rules: Readonly<Record<string, unknown>>;
  readonly messages: readonly KeriMessage[];
}

export interface CredentialArgs {
  registry: Registry;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  timestamp?: Date;
}

export function createCredential(args: CredentialArgs): Credential {
  const { id: registry, issuer } = args.registry;
  return readCredential(Credentials.createCredential({ ...args, issuer, registry }));
}

/** Throws when its SAID is wrong, or when it is in no registry. */
export function readCredential(message: CredentialMessage): Credential {
  const body = signedBody(message);
  Credentials.verifyCredentialSaid(body);
  if (body.ri === undefined) {
    throw new Error(`${body.d} has no registry`);
  }

  const timestamp = Credentials.credentialTimestamp(body);
  return {
    said: body.d,
    schema: body.s,
    registry: body.ri,
    issuer: body.i,
    issuee: Credentials.credentialIssuee(body),
    timestamp: timestamp === null ? null : new Date(timestamp),
    claims: Object.fromEntries(Credentials.disclosedAttributes(body)),
    edges: readEdges(body),
    rules: readSection(body.r),
    messages: [message],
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
