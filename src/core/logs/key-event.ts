import { type Signature, type Signer, signWith } from "../keys/main.ts";
import {
  createSeal,
  decodeSeal,
  type EventSeal,
  isInception,
  isRotation,
  type KeriMessage,
  type KeyEventMessage,
  type ReceiptMessage,
  receipt,
  type Seal,
} from "../messages/main.ts";
import type { Identifier } from "./identifier.ts";
import {
  attachMessage,
  type Entries,
  type Entry,
  findMissing,
  getLog,
  isComplete,
  lastEntry,
  type Missing,
  needsAnchor,
  propose as proposeTo,
  signLast,
  tryAnchor,
} from "./key-event-log.ts";
import type { KeyState } from "./key-state.ts";
import { signatureIndex } from "./signatures.ts";

// Set by `KeyEvent`, since only this package may see them
let readEntries: (event: KeyEvent) => Entries;

/**
 * An event of a key event log, together with the events before it. `sign`, `attach` and `anchor` add the evidence it
 * needs, and change it. The log it came from does not change until the event is committed.
 */
export class KeyEvent {
  #entries: Entries;
  /** Of this event. The entries after it are not part of this, and are only here so that they need no copying. */
  readonly #position: number;

  constructor(entries: Entries, position: number = entries.length - 1) {
    this.#entries = entries;
    this.#position = position;
  }

  static {
    readEntries = (event) => event.#log;
  }

  get #log(): Entries {
    return this.#position === this.#entries.length - 1 ? this.#entries : this.#entries.slice(0, this.#position + 1);
  }

  get #entry(): Entry {
    return this.#entries[this.#position];
  }

  /** Of the identifier */
  get id(): string {
    return this.state.id;
  }

  /** Of this event */
  get said(): string {
    return this.#entry.body.d;
  }

  get type(): "inception" | "rotation" | "interaction" {
    const { body } = this.#entry;
    return isInception(body) ? "inception" : isRotation(body) ? "rotation" : "interaction";
  }

  get sequence(): number {
    return this.state.sequence;
  }

  /** The key state after this event */
  get state(): KeyState {
    return this.#entry.state;
  }

  /** To anchor this event in another log, such as that of its delegator */
  get seal(): EventSeal {
    return createSeal(this.message);
  }

  /** What this event anchors. `anchor` is the other direction: the delegator anchors this event. */
  get anchors(): readonly Seal[] {
    return this.#entry.body.a.map(decodeSeal);
  }

  /** The keys that have signed it */
  get signatures(): readonly string[] {
    return findSigned(this.state.keys, this.message.signatures);
  }

  /** The witnesses that have receipted it */
  get receipts(): readonly string[] {
    return findSigned(this.state.witnesses, this.message.witnessSignatures);
  }

  /** What this event lacks, whatever the ones before it lack */
  get missing(): Missing {
    return findMissing(this.#entry);
  }

  /** Whether this event and the ones before it have all they need */
  get complete(): boolean {
    return this.#log.every(isComplete);
  }

  /** What is signed */
  get raw(): Uint8Array<ArrayBuffer> {
    return this.message.raw;
  }

  /** This event alone */
  get message(): KeyEventMessage {
    return this.#entry.message;
  }

  /** The log, up to and including this event */
  get messages(): readonly KeyEventMessage[] {
    return this.#log.map((entry) => entry.message);
  }

  /** The same, with a copy of this event last */
  get events(): readonly KeyEvent[] {
    return createEvents(this.#log);
  }

  // Each of these throws, and changes nothing, when what is added is not valid or does not belong here.

  /** With a signer, or with a signature of `raw` made somewhere else */
  sign(by: Signer | Signature): this {
    this.#entries = signLast(this.#log, by);
    return this;
  }

  /**
   * Receipts, and copies of the events with signatures and receipts that someone else has collected. Each names
   * its event by its SAID.
   */
  attach(...messages: readonly KeriMessage[]): this {
    this.#entries = messages.reduce(attachMessage, this.#log);
    return this;
  }

  /** The delegator, in whose log the anchor is looked up */
  anchor(delegator: Identifier): this {
    const entries = this.#log;
    const anchoring = getLog(delegator);

    if (!entries.some(needsAnchor)) {
      throw new Error("Nothing here needs an anchor");
    }

    const anchored = tryAnchor(entries, anchoring);
    if (anchored.filter(needsAnchor).length === entries.filter(needsAnchor).length) {
      throw new Error(`${delegator.id} has not anchored ${this.said}`);
    }

    this.#entries = anchored;
    return this;
  }
}

/** The log up to and including the event */
export function getEntries(event: KeyEvent): Entries {
  if (!(event instanceof KeyEvent)) {
    throw new Error("Not a key event made by keri");
  }
  return readEntries(event);
}

export function createEvents(entries: Entries): KeyEvent[] {
  return entries.map((_, position) => new KeyEvent(entries, position));
}

/**
 * An event made by someone else, as the next one of `log`, or as an inception without it. Does not change `log`.
 * Signatures in the message are verified and kept. An event that the log already has is accepted again.
 */
export function propose(message: KeriMessage, log?: Identifier | KeyEvent | null): KeyEvent {
  return new KeyEvent(proposeTo(log ? findEntries(log) : [], message));
}

export function findEntries(log: Identifier | KeyEvent): Entries {
  return log instanceof KeyEvent ? readEntries(log) : getLog(log);
}

/** A receipt of an event, for a witness to send back */
export function createReceipt(event: KeyEvent, by: Signer | Signature): ReceiptMessage {
  const { message } = lastEntry(getEntries(event));
  // Not a signature indexed by the witnesses, since KERIpy sends it with the key and expects that back.
  return receipt(message, [signWith(by, message.raw)]);
}

function findSigned(members: readonly string[], signatures: readonly string[]): string[] {
  const indices = signatures.map(signatureIndex);
  return members.filter((_, index) => indices.includes(index));
}
