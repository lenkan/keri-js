/**
 * Credentials, and the registries they are issued and revoked in. An issuer anchors both in its log
 * instead of signing them.
 */
export { type Credential, readEdges } from "./credential.ts";
export type { IssueArgs, PendingIssuance, PendingRevocation, RevokeOptions } from "./issuance.ts";
export { copyIssuance, Issuance, loadIssuance, loadRevocation } from "./issuance.ts";
export type { PendingRegistry, RegistryOptions } from "./registry.ts";
export { loadRegistry, Registry } from "./registry.ts";
