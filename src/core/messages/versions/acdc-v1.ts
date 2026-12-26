import {
  type FieldMap,
  issuer,
  nonce,
  optional,
  type ProtocolVersion,
  registry,
  said,
  schema,
  section,
  versionString,
} from "./field.ts";

export interface CredentialSubject {
  /** Subject SAID */
  d: string;
  /** Identifier of the issuee */
  i?: string;
  /** Issuance timestamp */
  dt?: string;
  /** The claims, which can be any JSON */
  [key: string]: unknown;
}

export interface CredentialRules {
  /** Rules SAID */
  d: string;
  [key: string]: string | FieldMap | undefined;
}

export interface CredentialEdges {
  /** Edges SAID */
  d: string;
  [key: string]: string | FieldMap | undefined;
}

export const acdcV1 = {
  protocol: "ACDC",
  major: 1,
  messages: {
    credential: {
      kind: "credential",
      fields: {
        v: versionString,
        d: said,
        u: optional(nonce),
        i: issuer,
        ri: optional(registry),
        s: schema,
        a: section<CredentialSubject>("attributes"),
        e: optional(section<CredentialEdges>("edges")),
        r: optional(section<CredentialRules>("rules")),
      },
    },
  },
} as const satisfies ProtocolVersion;
