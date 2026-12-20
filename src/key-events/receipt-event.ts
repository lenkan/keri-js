import {
  bodyOf,
  type Couple,
  encodeEvent,
  type KeyEventMessage,
  type ReceiptEventBody,
  type ReceiptMessage,
  receiptMessage,
} from "../events/main.ts";

/** A receipt of `event`, in its version, with the couples given. They are signatures over the event. */
export function receipt(event: KeyEventMessage, couples: readonly Couple[] = []): ReceiptMessage {
  const { v, d, i, s } = bodyOf(event);
  return { ...receiptMessage(encodeEvent<ReceiptEventBody>({ v, t: "rct", d, i, s })), couples: [...couples] };
}
