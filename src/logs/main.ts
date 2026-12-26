/**
 * Verified logs, the events that are pending until they have the evidence they need, and `verify`,
 * which is how received messages become either.
 */
export type { LogEvent, PendingEvent } from "./key-event-log.ts";
export { createReceipt, Identifier, incept, propose } from "./key-event-log.ts";
export type { KeyState } from "./key-state.ts";
export type { PendingMessage } from "./routed-message.ts";
export { SignedMessage } from "./routed-message.ts";
export type {
  Credential,
  CredentialArgs,
  IssueOptions,
  PendingIssuance,
  PendingRegistry,
  RegistryOptions,
  RevokeOptions,
} from "./transaction-log.ts";
export { createCredential, createRegistry, Issuance, issue, Registry } from "./transaction-log.ts";
export { type Problem, type Verification, type VerifyInput, verify } from "./verify.ts";
export { verifyMessage } from "./verify-message.ts";
