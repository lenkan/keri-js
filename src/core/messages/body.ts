import type { acdcV1 } from "./versions/acdc-v1.ts";
import type { DefinedBody, FieldMap } from "./versions/field.ts";
import type { keriV1 } from "./versions/keri-v1.ts";
import type { keriV2 } from "./versions/keri-v2.ts";
import { checkFields, findDefinition } from "./versions/resolve.ts";

export type { CredentialEdges, CredentialRules, CredentialSubject } from "./versions/acdc-v1.ts";
export { isFieldMap } from "./versions/field.ts";

type V1 = (typeof keriV1)["messages"];
type V2 = (typeof keriV2)["messages"];

export type InceptEventBody = DefinedBody<V1["inception"]> | DefinedBody<V2["inception"]>;
export type DipEventBody = DefinedBody<V1["delegatedInception"]> | DefinedBody<V2["delegatedInception"]>;
export type InteractEventBody = DefinedBody<V1["interaction"]> | DefinedBody<V2["interaction"]>;
export type RotateEventBody = DefinedBody<V1["rotation"]> | DefinedBody<V2["rotation"]>;
export type DrtEventBody = DefinedBody<V1["delegatedRotation"]> | DefinedBody<V2["delegatedRotation"]>;
export type KeyEventBody = InceptEventBody | DipEventBody | InteractEventBody | RotateEventBody | DrtEventBody;

export type ReceiptEventBody = DefinedBody<V1["receipt"]> | DefinedBody<V2["receipt"]>;

export type QueryEventBody = DefinedBody<V1["query"]> | DefinedBody<V2["query"]>;
export type ReplyEventBody = DefinedBody<V1["reply"]> | DefinedBody<V2["reply"]>;
export type ExchangeEventBody = DefinedBody<V1["exchange"]> | DefinedBody<V2["exchange"]>;
/** Starts an exchange. Only in version 2. */
export type ExchangeInceptEventBody = DefinedBody<V2["exchangeInception"]>;
export type RoutedEventBody = ExchangeEventBody | ExchangeInceptEventBody | QueryEventBody | ReplyEventBody;

export type RegistryInceptEventBody = DefinedBody<V1["registryInception"]>;
export type IssueEventBody = DefinedBody<V1["issuance"]>;
export type RevokeEventBody = DefinedBody<V1["revocation"]>;
export type RegistryEventBody = RegistryInceptEventBody | IssueEventBody | RevokeEventBody;

export type CredentialBody = DefinedBody<(typeof acdcV1)["messages"]["credential"]>;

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
  const definition = findDefinition(body);
  checkFields(body, definition);
  return { kind: definition.kind, body } as unknown as CheckedBody;
}
