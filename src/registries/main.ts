/** The events of a registry: its inception, and the issuance and revocation of a credential. `logs` makes them. */
export { issue, revoke } from "./credential-event.ts";
export { incept, isTelEventType, verifyRegistryEventSaid } from "./registry-event.ts";
