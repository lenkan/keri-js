/**
 * The logs of identifiers, registries and credentials: their events, the evidence those need, and the messages an
 * identifier signs. `verify` makes them from what is received.
 */
export type { PendingCredential, PendingRevocation, RevokeOptions } from "./credential.ts";
export { Credential } from "./credential.ts";
export type { LogEvent, PendingEvent } from "./identifier.ts";
export { createReceipt, Identifier, propose } from "./identifier.ts";
export type { KeyState } from "./key-state.ts";
export type { PendingRegistry, RegistryOptions } from "./registry.ts";
export { Registry } from "./registry.ts";
export { type PendingMessage, SignedMessage } from "./signed-message.ts";
export { type Problem, type Verification, type VerifyInput, type VerifyKnown, verify } from "./verify.ts";
export { verifyMessage } from "./verify-message.ts";
