/** What a controller says to its witnesses, over the `fetch` that you supply. */
export { type MailboxReply, readMailbox } from "./mailbox.ts";
export {
  type CollectedReceipts,
  createReceiptor,
  type ReceiptFailure,
  type Receiptor,
  type ReceiptorOptions,
} from "./receiptor.ts";
export { createRequest } from "./request.ts";
