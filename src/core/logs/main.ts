/**
 * The logs of identifiers, registries and credentials: their events, the evidence those need, and the messages an
 * identifier signs. `verify` makes them from what is received.
 */
export type { Credential, Issuance, Revocation, RevokeOptions } from "./credential.ts";
export { Identifier } from "./identifier.ts";
export { createReceipt, type KeyEvent, propose } from "./key-event.ts";
export type { KeyState } from "./key-state.ts";
export type { Registration, Registry, RegistryOptions } from "./registry.ts";
export { type RoutedEvent, verifyMessage } from "./routed-event.ts";
export { type Problem, type Verification, type VerifyInput, type VerifyKnown, verify } from "./verify.ts";
