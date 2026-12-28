import { type MessageBody, serialize } from "../../cesr/internal.ts";
import { decodeUtf8 } from "../../cesr/main.ts";
import { type DigestCode, digestCode } from "../keys/main.ts";
import { placeholder, saidify } from "./said.ts";
import type { acdcV1 } from "./versions/acdc-v1.ts";
import type { DefinedBody, FieldMap, MessageDefinition } from "./versions/field.ts";
import type { keriV1 } from "./versions/keri-v1.ts";
import type { keriV2 } from "./versions/keri-v2.ts";
import { checkFields, findDefinition, saidLabels } from "./versions/resolve.ts";

export type { CredentialEdges, CredentialRules, CredentialSubject } from "./versions/acdc-v1.ts";
export { isFieldMap } from "./versions/field.ts";

type V1 = (typeof keriV1)["messages"];
type V2 = (typeof keriV2)["messages"];

export type InceptionEventBody = DefinedBody<V1["inception"]> | DefinedBody<V2["inception"]>;
export type DelegatedInceptionEventBody = DefinedBody<V1["delegatedInception"]> | DefinedBody<V2["delegatedInception"]>;
export type InteractionEventBody = DefinedBody<V1["interaction"]> | DefinedBody<V2["interaction"]>;
export type RotationEventBody = DefinedBody<V1["rotation"]> | DefinedBody<V2["rotation"]>;
export type DelegatedRotationEventBody = DefinedBody<V1["delegatedRotation"]> | DefinedBody<V2["delegatedRotation"]>;
export type KeyEventBody =
  | InceptionEventBody
  | DelegatedInceptionEventBody
  | InteractionEventBody
  | RotationEventBody
  | DelegatedRotationEventBody;

export type ReceiptEventBody = DefinedBody<V1["receipt"]> | DefinedBody<V2["receipt"]>;

export type QueryEventBody = DefinedBody<V1["query"]> | DefinedBody<V2["query"]>;
export type ReplyEventBody = DefinedBody<V1["reply"]> | DefinedBody<V2["reply"]>;
export type ExchangeEventBody = DefinedBody<V1["exchange"]> | DefinedBody<V2["exchange"]>;
/** Starts an exchange. Only in version 2. */
export type ExchangeInceptionEventBody = DefinedBody<V2["exchangeInception"]>;
export type RoutedEventBody = ExchangeEventBody | ExchangeInceptionEventBody | QueryEventBody | ReplyEventBody;

export type RegistryInceptionEventBody = DefinedBody<V1["registryInception"]>;
export type IssuanceEventBody = DefinedBody<V1["issuance"]>;
export type RevocationEventBody = DefinedBody<V1["revocation"]>;
export type RegistryEventBody = RegistryInceptionEventBody | IssuanceEventBody | RevocationEventBody;

export type CredentialBody = DefinedBody<(typeof acdcV1)["messages"]["credential"]>;

export type CheckedBody =
  | { readonly kind: "key-event"; readonly body: KeyEventBody }
  | { readonly kind: "receipt"; readonly body: ReceiptEventBody }
  | { readonly kind: "query"; readonly body: QueryEventBody }
  | { readonly kind: "reply"; readonly body: ReplyEventBody }
  | { readonly kind: "exchange"; readonly body: ExchangeEventBody | ExchangeInceptionEventBody }
  | { readonly kind: "registry"; readonly body: RegistryEventBody }
  | { readonly kind: "credential"; readonly body: CredentialBody };

export function isInception(body: KeyEventBody): body is InceptionEventBody | DelegatedInceptionEventBody {
  return body.t === "icp" || body.t === "dip";
}

export function isRotation(body: KeyEventBody): body is RotationEventBody | DelegatedRotationEventBody {
  return body.t === "rot" || body.t === "drt";
}

export function isDelegated(body: KeyEventBody): body is DelegatedInceptionEventBody | DelegatedRotationEventBody {
  return body.t === "dip" || body.t === "drt";
}

/** Throws unless it is a well formed body of a version and type that is declared. */
export function checkBody(body: FieldMap): CheckedBody {
  const definition = findDefinition(body);
  checkFields(body, definition);
  return { kind: definition.kind, body } as unknown as CheckedBody;
}

/**
 * Computes the SAIDs and the size of a body, whose version string says which fields it has. An
 * identifier that is left empty becomes the SAID. Throws unless the result is well formed.
 */
export function saidifyBody<B extends MessageBody>(body: B): B {
  const definition = findDefinition(body);
  const result = computeSaids(body, definition);
  checkFields(result, definition);
  return result as B;
}

/**
 * Throws unless the SAIDs of a body are those that it should have. The digest is over its version string
 * too, so that is used as it is.
 */
export function verifyBodySaid(body: MessageBody): void {
  const definition = findDefinition(body);
  const labels = saidLabels(body, definition);
  const codes = Object.fromEntries(labels.map((label) => [label, digestCode(body[label])]));
  const recomputed = computeSaids(body, definition, codes);
  const wrong = labels.find((label) => recomputed[label] !== body[label]);

  if (wrong !== undefined) {
    const subject = typeof body.t === "string" ? ` for ${body.t}` : "";
    throw new Error(
      `SAID mismatch on '${wrong}'${subject}: expected ${String(recomputed[wrong])}, got ${String(body[wrong])}`,
    );
  }
}

function computeSaids(
  body: MessageBody,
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
