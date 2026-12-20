import type { acdcV1 } from "./versions/acdc-v1.ts";
import type { BodyOf, FieldMap } from "./versions/field.ts";
import type { keriV1 } from "./versions/keri-v1.ts";
import type { keriV2 } from "./versions/keri-v2.ts";
import { checkFields, definitionOf } from "./versions/resolve.ts";

export type { CredentialEdges, CredentialRules, CredentialSubject } from "./versions/acdc-v1.ts";
export { isFieldMap } from "./versions/field.ts";

type V1 = (typeof keriV1)["messages"];
type V2 = (typeof keriV2)["messages"];

export type InceptEventBody = BodyOf<V1["icp"]> | BodyOf<V2["icp"]>;
export type DipEventBody = BodyOf<V1["dip"]> | BodyOf<V2["dip"]>;
export type InteractEventBody = BodyOf<V1["ixn"]> | BodyOf<V2["ixn"]>;
export type RotateEventBody = BodyOf<V1["rot"]> | BodyOf<V2["rot"]>;
export type DrtEventBody = BodyOf<V1["drt"]> | BodyOf<V2["drt"]>;
export type KeyEventBody = InceptEventBody | DipEventBody | InteractEventBody | RotateEventBody | DrtEventBody;

export type ReceiptEventBody = BodyOf<V1["rct"]> | BodyOf<V2["rct"]>;

export type QueryEventBody = BodyOf<V1["qry"]> | BodyOf<V2["qry"]>;
export type ReplyEventBody = BodyOf<V1["rpy"]> | BodyOf<V2["rpy"]>;
export type ExchangeEventBody = BodyOf<V1["exn"]> | BodyOf<V2["exn"]>;
/** Starts an exchange. Only in version 2. */
export type ExchangeInceptEventBody = BodyOf<V2["xip"]>;
export type RoutedEventBody = ExchangeEventBody | ExchangeInceptEventBody | QueryEventBody | ReplyEventBody;

export type RegistryInceptEventBody = BodyOf<V1["vcp"]>;
export type IssueEventBody = BodyOf<V1["iss"]>;
export type RevokeEventBody = BodyOf<V1["rev"]>;
export type RegistryEventBody = RegistryInceptEventBody | IssueEventBody | RevokeEventBody;

export type CredentialBody = BodyOf<(typeof acdcV1)["messages"][""]>;

export type CheckedBody =
  | { readonly kind: "key-event"; readonly body: KeyEventBody }
  | { readonly kind: "receipt"; readonly body: ReceiptEventBody }
  | { readonly kind: "routed"; readonly body: RoutedEventBody }
  | { readonly kind: "registry"; readonly body: RegistryEventBody }
  | { readonly kind: "credential"; readonly body: CredentialBody };

/** Throws unless it is a well formed body of a version and type that is declared. */
export function checkBody(body: FieldMap): CheckedBody {
  const definition = definitionOf(body);
  checkFields(body, definition);
  return { kind: definition.kind, body } as unknown as CheckedBody;
}
