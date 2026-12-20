/**
 * The messages of a key event log, and the receipt of one. `logs` makes them, and decides what they
 * mean.
 */
export {
  attachSourceSeal,
  createDelegatedInception,
  createDelegatedRotation,
  createInception,
  createInteraction,
  createRotation,
  isKelEventType,
  type Prior,
  verifyInception,
} from "./key-event.ts";
export { receipt } from "./receipt-event.ts";
