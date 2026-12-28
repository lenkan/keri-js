import type { ReceiptEventBody } from "./body.ts";
import { encodeEvent } from "./encode-event.ts";
import {
  type KeyEventMessage,
  type NonTransferableSignature,
  type ReceiptMessage,
  receiptMessage,
  signedBody,
} from "./message.ts";

/** A receipt of `event`, in its version. The signatures are over the event. */
export function receipt(
  event: KeyEventMessage,
  nonTransferableSignatures: readonly NonTransferableSignature[] = [],
): ReceiptMessage {
  const { v, d, i, s } = signedBody(event);
  return { ...receiptMessage(encodeEvent<ReceiptEventBody>({ v, t: "rct", d, i, s })), nonTransferableSignatures };
}
