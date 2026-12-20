// Internal to keri/controller: collects receipts with KAWA. It uses only the public API of `keri`, so it can
// be exposed later if someone else needs it.

import type { PendingEvent, ReceiptMessage } from "keri";

export interface ReceiptorOptions {
  /** The URL of a witness, or null when it is not known */
  findWitness: (identifier: string) => Promise<string | null> | string | null;
  /** The global `fetch` when left out */
  fetch?: (request: Request) => Promise<Response>;
}

/**
 * Sends the event to its witnesses, and gives every witness the receipts of the others. A witness that the
 * event adds gets the earlier events first. Does not throw when a witness fails: the receipts that did
 * arrive are valid, and the rest can be collected by calling it again.
 */
export function collectReceipts(event: PendingEvent, options: ReceiptorOptions): Promise<ReceiptMessage[]>;
