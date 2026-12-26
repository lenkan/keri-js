/**
 * Verified logs, the events that are pending until they have the evidence they need, and `verify`,
 * which is how received messages become either.
 */
export { type Credential, type CredentialArgs, createCredential } from "./credential.ts";
export type { LogEvent, PendingEvent } from "./identifier.ts";
export { createReceipt, Identifier, incept, propose } from "./identifier.ts";
export type { IssueOptions, PendingIssuance, RevokeOptions } from "./issuance.ts";
export { Issuance, issue } from "./issuance.ts";
export type { KeyState } from "./key-state.ts";
export type { PendingRegistry, RegistryOptions } from "./registry.ts";
export { createRegistry, Registry } from "./registry.ts";
export type { PendingMessage } from "./signed-message.ts";
export { SignedMessage } from "./signed-message.ts";
export { type Problem, type Verification, type VerifyInput, verify } from "./verify.ts";
export { verifyMessage } from "./verify-message.ts";
