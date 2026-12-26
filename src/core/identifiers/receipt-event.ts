import {
  encodeEvent,
  type KeyEventMessage,
  type NonTransferableSignature,
  type ReceiptEventBody,
  type ReceiptMessage,
  receiptMessage,
  signedBody,
} from "../messages/main.ts";

/** A receipt of `event`, in its version. The signatures are over the event. */
export function receipt(
  event: KeyEventMessage,
  nonTransferableSignatures: readonly NonTransferableSignature[] = [],
): ReceiptMessage {
  const { v, d, i, s } = signedBody(event);
  return { ...receiptMessage(encodeEvent<ReceiptEventBody>({ v, t: "rct", d, i, s })), nonTransferableSignatures };
}
