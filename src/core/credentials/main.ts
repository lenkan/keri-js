/**
 * Credentials, and the registries they are issued and revoked in. An issuer anchors both in its log
 * instead of signing them.
 */
export type { PendingCredential, PendingRevocation, RevokeOptions } from "./credential.ts";
export { Credential, copyCredential, loadCredential, loadRevocation } from "./credential.ts";
export { type IssueArgs, readEdges } from "./credential-message.ts";
export type { PendingRegistry, RegistryOptions } from "./registry.ts";
export { loadRegistry, Registry } from "./registry.ts";
