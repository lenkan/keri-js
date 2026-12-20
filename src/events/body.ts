import type { acdcV1 } from "./versions/acdc-v1.ts";
import type { BodyOf, FieldMap } from "./versions/field.ts";
import type { keriV1 } from "./versions/keri-v1.ts";
import type { keriV2 } from "./versions/keri-v2.ts";
import { checkFields, definitionOf } from "./versions/resolve.ts";

export type { CredentialEdges, CredentialRules, CredentialSubject } from "./versions/acdc-v1.ts";
export { isFieldMap } from "./versions/field.ts";

type V1 = (typeof keriV1)["messages"];
type V2 = (typeof keriV2)["messages"];

export type InceptEventBody = BodyOf<V1["inception"]> | BodyOf<V2["inception"]>;
export type DipEventBody = BodyOf<V1["delegatedInception"]> | BodyOf<V2["delegatedInception"]>;
export type InteractEventBody = BodyOf<V1["interaction"]> | BodyOf<V2["interaction"]>;
export type RotateEventBody = BodyOf<V1["rotation"]> | BodyOf<V2["rotation"]>;
export type DrtEventBody = BodyOf<V1["delegatedRotation"]> | BodyOf<V2["delegatedRotation"]>;
export type KeyEventBody = InceptEventBody | DipEventBody | InteractEventBody | RotateEventBody | DrtEventBody;

export type ReceiptEventBody = BodyOf<V1["receipt"]> | BodyOf<V2["receipt"]>;

export type QueryEventBody = BodyOf<V1["query"]> | BodyOf<V2["query"]>;
export type ReplyEventBody = BodyOf<V1["reply"]> | BodyOf<V2["reply"]>;
export type ExchangeEventBody = BodyOf<V1["exchange"]> | BodyOf<V2["exchange"]>;
/** Starts an exchange. Only in version 2. */
export type ExchangeInceptEventBody = BodyOf<V2["exchangeInception"]>;
export type RoutedEventBody = ExchangeEventBody | ExchangeInceptEventBody | QueryEventBody | ReplyEventBody;

export type RegistryInceptEventBody = BodyOf<V1["registryInception"]>;
export type IssueEventBody = BodyOf<V1["issuance"]>;
export type RevokeEventBody = BodyOf<V1["revocation"]>;
export type RegistryEventBody = RegistryInceptEventBody | IssueEventBody | RevokeEventBody;

export type CredentialBody = BodyOf<(typeof acdcV1)["messages"]["credential"]>;

export type CheckedBody =
  | { readonly kind: "key-event"; readonly body: KeyEventBody }
  | { readonly kind: "receipt"; readonly body: ReceiptEventBody }
  | { readonly kind: "query"; readonly body: QueryEventBody }
  | { readonly kind: "reply"; readonly body: ReplyEventBody }
  | { readonly kind: "exchange"; readonly body: ExchangeEventBody | ExchangeInceptEventBody }
  | { readonly kind: "registry"; readonly body: RegistryEventBody }
  | { readonly kind: "credential"; readonly body: CredentialBody };

/** Throws unless it is a well formed body of a version and type that is declared. */
export function checkBody(body: FieldMap): CheckedBody {
  const definition = definitionOf(body);
  checkFields(body, definition);
  return { kind: definition.kind, body } as unknown as CheckedBody;
}
