/**
 * The messages of a key event log, and the receipt of one. `logs` makes them, and decides what they
 * mean.
 */
export {
  attachSourceSeal,
  createInception,
  createInteraction,
  createRotation,
  type InceptArgs,
  isDelegated,
  isInception,
  isKelEventType,
  isRotation,
  type Prior,
  type RotateArgs,
} from "./key-event.ts";
export { receipt } from "./receipt-event.ts";
export { type DigestSeal, decodeSeal, type EventSeal, type Seal, type UnknownSeal } from "./seal.ts";
