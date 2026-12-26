/**
 * A KERI witness: receipts key events, holds mailboxes, and serves OOBIs.
 *
 * You supply the `Store`, and pass each request to its `fetch`. It does no I/O of its own, so it runs on Workers,
 * Deno, Node and Lambda.
 */

export type { Logger } from "./logger.ts";
export { Witness, type WitnessOptions } from "./witness.ts";
export { WitnessError } from "./witness-error.ts";
