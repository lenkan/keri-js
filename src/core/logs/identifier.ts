import { type Signature, type Signer, signWith } from "../keys/main.ts";
import {
  createExchange,
  createInception,
  createInteraction,
  createQuery,
  createReply,
  createRotation,
  decodeSeal,
  type EventSeal,
  type ExchangeArgs,
  type InceptArgs,
  isInception,
  isRotation,
  type KeriMessage,
  type KeyEventMessage,
  type QueryArgs,
  type ReceiptMessage,
  type ReplyArgs,
  type RotateArgs,
  receipt,
  requireMessage,
  type Seal,
  signedBody,
} from "../messages/main.ts";
import {
  attachMessage,
  combine,
  type Entries,
  type Entry,
  findAnchoringEntry,
  findDelegator,
  findMissing,
  findSpeaker,
  follow,
  isComplete,
  lastEntry,
  type Missing,
  mergeInto,
  needsAnchor,
  type Speaker,
  tryAnchor,
  verifyComplete,
  withSignature,
} from "./key-event-log.ts";
import type { KeyState } from "./key-state.ts";
import { signatureIndex } from "./signatures.ts";
import { type PendingMessage, pendingMessage } from "./signed-message.ts";

/** One event of a log, for showing its history */
export interface LogEvent {
  readonly type: "inception" | "rotation" | "interaction";
  readonly sequence: number;
  readonly digest: string;
  /** The key state after it */
  readonly state: KeyState;
  readonly anchors: readonly Seal[];
  /** The keys that have signed it */
  readonly signatures: readonly string[];
  /** The witnesses that have receipted it */
  readonly receipts: readonly string[];
  /** What this event lacks, whatever the ones before it lack */
  readonly missing: Missing;
}

/** A verified key event log. Every event in it has the signatures, receipts and delegator's anchor that it needs. */
export class Identifier {
  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingEvent) {
    const entries = getPendingEntries(event);
    verifyComplete(entries);
    chains.set(this, entries);
  }

  /** A new identifier, pending until it has its signatures and receipts: `from` makes the `Identifier` */
  static incept(args: InceptArgs): PendingEvent {
    return new Pending(follow([], createInception(args)));
  }

  /** Throws when the event, or one before it, lacks something. */
  static from(event: PendingEvent): Identifier {
    return new Identifier(event);
  }

  get id(): string {
    return this.state.id;
  }

  get state(): KeyState {
    return lastEntry(getEntries(this)).state;
  }

  get messages(): readonly KeyEventMessage[] {
    return getEntries(this).map((entry) => entry.message);
  }

  get events(): readonly LogEvent[] {
    return getEntries(this).map(logEvent);
  }

  rotate(args: RotateArgs): PendingEvent {
    return new Pending(follow(getEntries(this), createRotation(this.state, args)));
  }

  /** Anchors seals, or what has one, such as a pending `iss` */
  interact(anchors: readonly (Seal | { readonly seal: Seal })[]): PendingEvent {
    const seals = anchors.map((anchor) => ("seal" in anchor ? anchor.seal : anchor));
    return new Pending(follow(getEntries(this), createInteraction(this.state, seals)));
  }

  exchange(args: ExchangeArgs): PendingMessage {
    return pendingMessage(getSpeaker(this), createExchange(this.state, args));
  }

  reply(args: ReplyArgs): PendingMessage {
    return pendingMessage(getSpeaker(this), createReply(this.state, args));
  }

  query(args: QueryArgs): PendingMessage {
    return pendingMessage(getSpeaker(this), createQuery(this.state, args));
  }

  /**
   * The next event, or one that is in the log already with more signatures or receipts. Throws, and changes
   * nothing, when it disagrees with the log or lacks something.
   */
  commit(event: PendingEvent): void {
    const entries = combine(getEntries(this), getPendingEntries(event));
    verifyComplete(entries);
    chains.set(this, entries);
  }
}

/** The next event of a log, until it has everything it needs. The events before it can be pending too. */
export interface PendingEvent {
  readonly id: string;
  readonly raw: Uint8Array<ArrayBuffer>;
  readonly seal: EventSeal;
  /** This event */
  readonly message: KeyEventMessage;
  /** The log, up to and including this event. Nothing here changes: each method gives a new one. */
  readonly messages: readonly KeyEventMessage[];
  /** The same, with this event last */
  readonly events: readonly LogEvent[];
  /** The key state after this event */
  readonly state: KeyState;
  /** What this event anchors. `anchor` is the other direction: the delegator anchors this event. */
  readonly anchors: readonly Seal[];

  /** This event and the ones before it */
  readonly complete: boolean;
  /** What the first incomplete event lacks, or this event when they are all complete */
  readonly missing: Missing & {
    /** The SAID of that event */
    readonly event: string;
  };

  // Each of them throws when what is added is not valid, or does not belong here.
  /** With a signer, or with a signature of `raw` made somewhere else */
  sign(by: Signer | Signature): PendingEvent;
  /**
   * Receipts, and copies of the events with signatures and receipts that someone else has collected. Each names
   * its event by its SAID.
   */
  attach(...messages: readonly KeriMessage[]): PendingEvent;
  /** The delegator, in whose log the anchor is looked up */
  anchor(delegator: Identifier): PendingEvent;
}

// Identifiers and pending events are only made here, so one that is not in this map was not verified.
const chains = new WeakMap<object, Entries>();

function getEntries(identifier: Identifier | PendingEvent): Entries {
  const entries = chains.get(identifier);
  if (!entries) {
    throw new Error("Not an identifier or pending event made by keri");
  }
  return entries;
}

function getCommittedEntries(identifier: Identifier): Entries {
  if (!(identifier instanceof Identifier)) {
    throw new Error("Not an identifier made by keri");
  }
  return getEntries(identifier);
}

export function getSpeaker(identifier: Identifier | PendingEvent, at?: Speaker["establishment"]): Speaker {
  return findSpeaker(getEntries(identifier), at);
}

/**
 * An event made by someone else, as the next one of `identifier`, or as an inception without it. Signatures in
 * the message are verified and kept. An event that the log already has is accepted again.
 */
export function propose(message: KeriMessage, identifier?: Identifier | PendingEvent | null): PendingEvent {
  requireMessage(message);
  if (message.kind !== "key-event") {
    throw new Error(`A ${message.kind} message is not a key event`);
  }

  const entries = identifier ? getEntries(identifier) : [];
  const { d } = signedBody(message);
  const position = entries.findIndex((entry) => entry.body.d === d);

  if (position !== -1) {
    return new Pending(mergeInto(entries.slice(0, position + 1), message));
  }

  const followed = follow(entries, message);
  const delegator = findDelegator(entries);
  return new Pending(delegator ? tryAnchor(followed, delegator) : followed);
}

export function isPending(value: object): value is PendingEvent {
  return value instanceof Pending;
}

/** The same identifier, apart from what is committed to the other one later */
export function copyIdentifier(identifier: Identifier): Identifier {
  return Identifier.from(reopen(identifier));
}

/** The identifier as its last event, which evidence and later events can be added to */
export function reopen(identifier: Identifier): PendingEvent {
  return new Pending(getEntries(identifier));
}

/** The identifier, with what `pending` adds to it. Throws when they disagree. */
export function join(identifier: Identifier, pending: PendingEvent): PendingEvent {
  return new Pending(combine(getEntries(identifier), getEntries(pending)));
}

/** The log before the event at `sequence`, or null when that is its inception */
export function before(identifier: Identifier | PendingEvent, sequence: number): PendingEvent | null {
  const entries = getEntries(identifier).slice(0, sequence);
  return entries.length > 0 ? new Pending(entries) : null;
}

/** How far the event at `sequence` has come: 2 when it is complete, 1 when it is signed, 0 when it is not */
export function getStanding(identifier: Identifier | PendingEvent, sequence: number): number {
  const entry = getEntries(identifier)[sequence];
  if (isComplete(entry)) {
    return 2;
  }
  return findMissing(entry).signatures.length === 0 ? 1 : 0;
}

/** The part of `event` that is complete, as an identifier, and what is still pending after it */
export function settle(event: PendingEvent): { identifier: Identifier | null; pending: PendingEvent | null } {
  const entries = getEntries(event);
  const incomplete = entries.findIndex((entry) => !isComplete(entry));

  if (incomplete === -1) {
    return { identifier: Identifier.from(event), pending: null };
  }
  const complete = before(event, incomplete);
  return { identifier: complete && Identifier.from(complete), pending: event };
}

/** A receipt of an event, for a witness to send back */
export function createReceipt(event: PendingEvent, by: Signer | Signature): ReceiptMessage {
  const { message } = lastEntry(getEntries(event));
  // Not a signature indexed by the witnesses, since KERIpy sends it with the key and expects that back.
  return receipt(message, [signWith(by, message.raw)]);
}

/** The event in the log of `anchorer` that anchors the event `target`, or null */
export function findAnchoring(
  anchorer: Identifier,
  target: { i: string; s: string; d: string },
): KeyEventMessage | null {
  return findAnchoringEntry(getCommittedEntries(anchorer), target)?.message ?? null;
}

/** The logs, by their identifier, of which it has anchored an event with this sequence number */
export function findAnchoredLogs(anchorer: Identifier, sequence: number): Set<unknown> {
  const seals = getCommittedEntries(anchorer).flatMap(({ body }) => body.a);
  return new Set(seals.filter((seal) => seal.s === sequence.toString(16)).map((seal) => seal.i));
}

class Pending implements PendingEvent {
  constructor(entries: Entries) {
    chains.set(this, entries);
  }

  get #entry(): Entry {
    return lastEntry(getEntries(this));
  }

  get id(): string {
    return this.state.id;
  }

  get raw(): Uint8Array<ArrayBuffer> {
    return this.#entry.message.raw;
  }

  get seal(): EventSeal {
    const { state, body } = this.#entry;
    return { kind: "event", id: state.id, sequence: state.sequence, digest: body.d };
  }

  get message(): KeyEventMessage {
    return this.#entry.message;
  }

  get messages(): readonly KeyEventMessage[] {
    return getEntries(this).map((entry) => entry.message);
  }

  get events(): readonly LogEvent[] {
    return getEntries(this).map(logEvent);
  }

  get state(): KeyState {
    return this.#entry.state;
  }

  get anchors(): readonly Seal[] {
    return this.#entry.body.a.map(decodeSeal);
  }

  get complete(): boolean {
    return getEntries(this).every(isComplete);
  }

  get missing(): PendingEvent["missing"] {
    const entries = getEntries(this);
    const entry = entries.find((candidate) => !isComplete(candidate)) ?? lastEntry(entries);
    return { event: entry.body.d, ...findMissing(entry) };
  }

  sign(by: Signer | Signature): PendingEvent {
    return new Pending(withSignature(getEntries(this), by));
  }

  attach(...messages: readonly KeriMessage[]): PendingEvent {
    return new Pending(messages.reduce(attachMessage, getEntries(this)));
  }

  anchor(delegator: Identifier): PendingEvent {
    const entries = getEntries(this);
    const anchoring = getCommittedEntries(delegator);

    if (!entries.some(needsAnchor)) {
      throw new Error("Nothing here needs an anchor");
    }

    const anchored = tryAnchor(entries, anchoring);
    if (anchored.filter(needsAnchor).length === entries.filter(needsAnchor).length) {
      throw new Error(`${delegator.id} has not anchored ${this.seal.digest}`);
    }

    return new Pending(anchored);
  }
}

function getPendingEntries(event: PendingEvent): Entries {
  if (!(event instanceof Pending)) {
    throw new Error("Not a pending event made by keri");
  }
  return getEntries(event);
}

function logEvent(entry: Entry): LogEvent {
  const { body, message, state } = entry;

  return {
    type: isInception(body) ? "inception" : isRotation(body) ? "rotation" : "interaction",
    sequence: state.sequence,
    digest: state.digest,
    state,
    anchors: body.a.map(decodeSeal),
    signatures: findSigned(state.keys, message.signatures),
    receipts: findSigned(state.witnesses, message.witnessSignatures),
    missing: findMissing(entry),
  };
}

function findSigned(members: readonly string[], signatures: readonly string[]): string[] {
  const indices = signatures.map(signatureIndex);
  return members.filter((_, index) => indices.includes(index));
}
