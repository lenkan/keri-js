/**
 * Verified logs, and the events that are pending until they have the evidence they need.
 *
 * Not on the package surface yet: it replaces the `KeyEvent` namespace and `KeyEventLog` there, and
 * takes their names when they are removed.
 */
export type {
  AddedSignature,
  EventSeal,
  InceptArgs,
  KeyEventLog,
  KeyState,
  PendingEvent,
  RotateArgs,
  Seal,
  Threshold,
} from "./key-event-log.ts";
export { createReceipt, incept, propose } from "./key-event-log.ts";
