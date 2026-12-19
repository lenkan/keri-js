import { decodePrimitive } from "../cesr/internal.ts";
import { indexedSignatures } from "../cesr/main.ts";
import {
  bodyOf,
  DUMMY_VERSION,
  encodeEvent,
  type KeyEventMessage,
  type ReceiptEventBody,
  type ReceiptMessage,
  receiptMessage,
} from "../events/main.ts";
import {
  collectSignatures,
  indexSignatures,
  isTransferable,
  type Signature,
  type Signer,
  unique,
} from "../keys/main.ts";

export type { ReceiptEventBody };

export interface ReceiptArgs {
  signers?: Signer[];
  /** Signatures produced elsewhere. They must be over the receipted event, not over the receipt. */
  signatures?: Signature[];
  /**
   * The set a witness indexes its signature against — see {@link backersFor}. A signer listed in
   * it receipts as a witness, with a signature indexed by its position there; anyone else receipts
   * with a bare couple naming its own key.
   *
   * Passing it is the choice to receipt *as a witness*, so a backer that omits it receipts in the
   * generic form instead. Both are valid: a validator promotes the couple back to an indexed
   * signature once it knows the backer set.
   */
  backers?: string[];
}

/**
 * Build the `rct` receipting `event`, signed by whoever `args` names.
 *
 * Takes the event rather than its `d`/`i`/`s` because those three fields are exactly what a receipt
 * copies from it — and because the signatures are over the event's bytes, not the receipt's. Omit
 * `args` for an unsigned receipt.
 *
 * Note `rct` is not itself a KEL event type — a receipt is *about* a key event.
 */
export function receipt(event: KeyEventMessage, args?: ReceiptArgs): ReceiptMessage {
  const { d, i, s } = bodyOf(event);
  const message = receiptMessage(
    encodeEvent<ReceiptEventBody>({ v: DUMMY_VERSION, t: "rct", d, i, s }, { labels: [] }),
  );

  if (args === undefined) {
    return message;
  }

  const backers = args.backers ?? [];
  const signatures = collectSignatures(event, args);
  const transferable = signatures.find(({ publicKey }) => isTransferable(publicKey));
  if (transferable) {
    throw new Error(`${transferable.publicKey} is transferable, so it cannot receipt on its own — use sign() instead`);
  }

  return {
    ...message,
    witnessSignatures: signaturesOf(backers, signatures),
    couples: signatures.filter(({ publicKey }) => !backers.includes(publicKey)),
  };
}

/** The signatures made by one of `backers`, indexed by its position */
function signaturesOf(backers: string[], signatures: readonly Signature[]): string[] {
  return indexSignatures(
    signatures.filter(({ publicKey }) => backers.includes(publicKey)),
    backers,
  );
}

/**
 * Fold `receipt`'s signatures onto the event it receipts, as `witnessSignatures`.
 *
 * A couple names its signer by prefix and an indexed signature names it by position, so both
 * resolve against the same backer set. A couple from outside that set is dropped: a key event has
 * nowhere to carry a receipt from someone who is not one of its backers.
 *
 * Nothing is verified here — that is {@link KeyEventLog.append}'s job, the same split
 * {@link sign} keeps.
 *
 * Returns a new event, with the signatures added to any already there.
 */
export function applyReceipt<M extends KeyEventMessage>(event: M, receipt: ReceiptMessage, backers: string[]): M {
  const { d } = bodyOf(event);

  if (bodyOf(receipt).d !== d) {
    throw new Error(`Receipt is for ${bodyOf(receipt).d}, not ${d}`);
  }

  for (const sig of receipt.witnessSignatures) {
    const { index } = decodePrimitive(indexedSignatures, sig);
    if (index >= backers.length) {
      throw new Error(`Receipt signature is indexed ${index}, past the ${backers.length} backers of ${d}`);
    }
  }

  const couples = signaturesOf(backers, receipt.couples);
  return {
    ...event,
    witnessSignatures: unique([...event.witnessSignatures, ...receipt.witnessSignatures, ...couples]),
  };
}
