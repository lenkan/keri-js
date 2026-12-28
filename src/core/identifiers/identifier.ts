import { decodePrimitive, indexedSignatures } from "../../cesr/main.ts";
import {
  indexOfCommitment,
  indexSignature,
  type Signature,
  type Signer,
  signWith,
  type Threshold,
  verifyIndexedSignature,
  verifySignature,
} from "../keys/main.ts";
import {
  type KeriMessage,
  type KeyEventBody,
  type KeyEventMessage,
  type ReceiptMessage,
  requireMessage,
  type SourceSeal,
  signedBody,
} from "../messages/main.ts";
import {
  createInception,
  createInteraction,
  createRotation,
  type InceptArgs,
  isDelegated,
  isInception,
  isRotation,
  type RotateArgs,
} from "./key-event.ts";
import { applyEvent, type KeyState } from "./key-state.ts";
import { receipt } from "./receipt-event.ts";
import {
  createExchange,
  createQuery,
  createReply,
  type ExchangeArgs,
  type QueryArgs,
  type ReplyArgs,
} from "./routed-event.ts";
import { decodeSeal, type EventSeal, type Seal } from "./seal.ts";
import { addIndexed, signatureIndex, unsigned } from "./signatures.ts";
import { type PendingMessage, pendingMessage, type Speaker } from "./signed-message.ts";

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
  readonly missing: Omit<PendingEvent["missing"], "event">;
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
    return pendingMessage(findSpeaker(this), createExchange(this.state, args));
  }

  reply(args: ReplyArgs): PendingMessage {
    return pendingMessage(findSpeaker(this), createReply(this.state, args));
  }

  query(args: QueryArgs): PendingMessage {
    return pendingMessage(findSpeaker(this), createQuery(this.state, args));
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
  readonly missing: {
    /** The SAID of that event */
    readonly event: string;
    /** Keys that can still sign. Empty when the threshold is met. */
    readonly signatures: readonly string[];
    /** Witnesses that can still sign. Empty when the threshold is met. */
    readonly receipts: readonly string[];
    /** The delegator, until it has anchored this */
    readonly anchor: string | null;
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

interface Entry {
  readonly body: KeyEventBody;
  /** With the evidence collected so far */
  readonly message: KeyEventMessage;
  /** After this event */
  readonly state: KeyState;
  /** Who anchors this event, once the anchor is found */
  readonly delegator: Identifier | null;
  /** For a rotation, the next keys it reveals, which its signatures must meet too */
  readonly priorNext: { digests: readonly string[]; threshold: Threshold } | null;
}

type Entries = readonly Entry[];

// Identifiers and pending events are only made here, so one that is not in this map was not verified.
const chains = new WeakMap<object, Entries>();

/**
 * With the keys of the latest establishment event, or of the one that `at` names. Throws when that event, or
 * one before it, is not signed. Receipts and an anchor may be missing.
 */
export function findSpeaker(identifier: Identifier | PendingEvent, at?: Speaker["establishment"]): Speaker {
  const entries = getEntries(identifier);
  const { state } = lastEntry(entries);
  const establishments = entries.filter(({ body }) => isInception(body) || isRotation(body));
  const latest = lastEntry(establishments);
  const entry = at
    ? establishments.find((e) => e.state.sequence === at.sequence && e.state.digest === at.digest)
    : latest;

  if (!entry) {
    throw new Error(`Event ${at?.digest} is not an establishment event of ${state.id}`);
  }

  const unsignedEvent = entries.slice(0, entries.indexOf(entry) + 1).find((e) => findMissing(e).signatures.length > 0);
  if (unsignedEvent) {
    throw new Error(`Event ${unsignedEvent.body.d} of ${state.id} is not signed`);
  }

  return {
    id: state.id,
    keys: entry.state.keys,
    threshold: entry.state.threshold,
    establishment: { sequence: entry.state.sequence, digest: entry.state.digest },
    current: entry === latest,
  };
}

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
    getCommittedEntries(delegator);

    if (!entries.some(needsAnchor)) {
      throw new Error("Nothing here needs an anchor");
    }

    const anchored = tryAnchor(entries, delegator);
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

/** Both of them, when they are the same log for as long as both go */
function combine(entries: Entries, others: Entries): Entries {
  const combined = entries.map((entry, index) => {
    const other = others[index];
    if (!other) {
      return entry;
    }
    if (other.body.d !== entry.body.d) {
      throw new Error(`Event ${other.body.d} disagrees with ${entry.body.d}, which the log has`);
    }

    // Both have verified what they hold, against the same state
    const anchored = entry.delegator === null ? other : entry;
    const message = {
      ...entry.message,
      signatures: other.message.signatures.reduce(addIndexed, entry.message.signatures),
      witnessSignatures: other.message.witnessSignatures.reduce(addIndexed, entry.message.witnessSignatures),
      sourceSeals: anchored.message.sourceSeals,
    };
    return { ...entry, delegator: anchored.delegator, message };
  });

  return [...combined, ...others.slice(entries.length)];
}

function verifyComplete(entries: Entries): void {
  for (const entry of entries) {
    const { signatures, receipts, anchor } = findMissing(entry);
    if (signatures.length > 0) {
      throw new Error(`Event ${entry.body.d} needs a signature from one of ${signatures.join(", ")}`);
    }
    if (receipts.length > 0) {
      throw new Error(`Event ${entry.body.d} needs a receipt from one of ${receipts.join(", ")}`);
    }
    if (anchor !== null) {
      throw new Error(`Event ${entry.body.d} needs an anchor from ${anchor}`);
    }
  }
}

function attachMessage(entries: Entries, message: KeriMessage): Entries {
  requireMessage(message);
  if (message.kind === "key-event") {
    return mergeInto(entries, message);
  }
  if (message.kind === "receipt") {
    return withReceipt(entries, message);
  }
  throw new Error(`A ${message.kind} message is not a receipt or a key event`);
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

function withSignature(entries: Entries, by: Signer | Signature): Entries {
  const entry = lastEntry(entries);
  const { keys } = entry.state;
  const signed = signWith(by, entry.message.raw);

  if (!keys.includes(signed.publicKey)) {
    throw new Error(`${signed.publicKey} is not a signing key of this event`);
  }

  const indexed = indexSignature(signed, keys, entry.priorNext?.digests);
  const message = { ...entry.message, signatures: addIndexed(entry.message.signatures, indexed) };
  return entries.with(-1, { ...entry, message });
}

/** Checks that `message` can follow `entries`, and adds it with the signatures it has. */
function follow(entries: Entries, message: KeyEventMessage): Entries {
  if (message.kind !== "key-event") {
    throw new Error(`A ${message.kind} message is not a key event`);
  }

  const body = signedBody(message);
  const prior = entries.at(-1)?.state ?? null;
  const entry: Entry = {
    body,
    message: { kind: "key-event", body, raw: message.raw, signatures: [], witnessSignatures: [], sourceSeals: [] },
    state: applyEvent(body, prior),
    delegator: null,
    priorNext: prior && isRotation(body) ? { digests: prior.next, threshold: prior.nextThreshold } : null,
  };

  return mergeInto([...entries, entry], message);
}

/** Adds the signatures in a copy of an event that is in `entries`, verifying each of them. */
function mergeInto(entries: Entries, message: KeyEventMessage): Entries {
  const { d } = signedBody(message);
  const position = entries.findIndex((entry) => entry.body.d === d);
  if (position === -1) {
    throw new Error(`Event ${d} is not in this log`);
  }

  const entry = entries[position];
  const { raw } = entry.message;
  let { signatures, witnessSignatures } = entry.message;

  for (const signature of message.signatures) {
    verifyIndexedSignature(raw, entry.state.keys, signature);
    if (entry.priorNext) {
      verifyOndex(entry.state.keys, entry.priorNext.digests, signature);
    }
    signatures = addIndexed(signatures, signature);
  }

  for (const signature of message.witnessSignatures) {
    verifyIndexedSignature(raw, entry.state.witnesses, signature);
    witnessSignatures = addIndexed(witnessSignatures, signature);
  }

  return entries.with(position, { ...entry, message: { ...entry.message, signatures, witnessSignatures } });
}

function withReceipt(entries: Entries, message: ReceiptMessage): Entries {
  const { d } = signedBody(message);
  const position = entries.findIndex((entry) => entry.body.d === d);
  if (position === -1) {
    throw new Error(`The receipt is for ${d}, which is not in this log`);
  }

  const entry = entries[position];
  const { raw } = entry.message;
  const { witnesses } = entry.state;
  let { witnessSignatures } = entry.message;

  for (const signature of message.witnessSignatures) {
    verifyIndexedSignature(raw, witnesses, signature);
    witnessSignatures = addIndexed(witnessSignatures, signature);
  }

  // A receipt can also have signatures of others than the witnesses, which KERIpy keeps apart. Only the
  // witnesses count here, and a receipt with nothing from them is a mistake.
  const signatures = message.nonTransferableSignatures.filter(({ publicKey }) => witnesses.includes(publicKey));
  if (signatures.length === 0 && message.witnessSignatures.length === 0) {
    const signers = message.nonTransferableSignatures.map(({ publicKey }) => publicKey).join(", ");
    throw new Error(`${signers} is not a witness of ${d}`);
  }

  for (const signature of signatures) {
    verifySignature(raw, signature.publicKey, signature.signature);
    witnessSignatures = addIndexed(witnessSignatures, indexSignature(signature, witnesses));
  }

  return entries.with(position, { ...entry, message: { ...entry.message, witnessSignatures } });
}

/** Anchors every event in `entries` that `delegator` has anchored, and leaves the rest. */
function tryAnchor(entries: Entries, delegator: Identifier): Entries {
  return entries.map((entry) => {
    if (!needsAnchor(entry) || entry.state.delegator !== delegator.id) {
      return entry;
    }

    if (delegator.state.doNotDelegate) {
      throw new Error(`${delegator.id} does not delegate`);
    }

    const anchoring = findAnchoring(delegator, entry.body);
    if (!anchoring) {
      return entry;
    }

    const seal: SourceSeal = { sequence: Number.parseInt(anchoring.body.s, 16), digest: anchoring.body.d };
    // A copy, so that what is committed to the delegator later is not seen from here
    return { ...entry, delegator: copyIdentifier(delegator), message: { ...entry.message, sourceSeals: [seal] } };
  });
}

/** The event in the log of `anchorer` that anchors the event `target`, or null */
export function findAnchoring(
  anchorer: Identifier,
  target: { i: string; s: string; d: string },
): KeyEventMessage | null {
  const anchoring = getCommittedEntries(anchorer).find(({ body }) =>
    body.a.some((seal) => seal.i === target.i && seal.s === target.s && seal.d === target.d),
  );
  return anchoring?.message ?? null;
}

/** The logs, by their identifier, of which it has anchored an event with this sequence number */
export function findAnchoredLogs(anchorer: Identifier, sequence: number): Set<unknown> {
  const seals = getCommittedEntries(anchorer).flatMap(({ body }) => body.a);
  return new Set(seals.filter((seal) => seal.s === sequence.toString(16)).map((seal) => seal.i));
}

function needsAnchor(entry: Entry): boolean {
  return entry.delegator === null && isDelegated(entry.body);
}

function isComplete(entry: Entry): boolean {
  const { signatures, receipts, anchor } = findMissing(entry);
  return signatures.length === 0 && receipts.length === 0 && anchor === null;
}

function findMissing(entry: Entry): Omit<PendingEvent["missing"], "event"> {
  const { state, message, priorNext } = entry;
  const witnessed = state.witnesses.length === 0;
  const signed = message.signatures.map((signature) => decodePrimitive(indexedSignatures, signature));
  const indices = signed.map(({ index }) => index);
  const ondices = signed.flatMap(({ ondex }) => ondex ?? []);
  const met =
    unsigned(state.keys, state.threshold, indices).length === 0 &&
    (!priorNext || unsigned(priorNext.digests, priorNext.threshold, ondices).length === 0);

  return {
    signatures: met ? [] : state.keys.filter((_, index) => !indices.includes(index)),
    receipts: witnessed
      ? []
      : unsigned(state.witnesses, state.witnessThreshold, message.witnessSignatures.map(signatureIndex)),
    anchor: needsAnchor(entry) ? state.delegator : null,
  };
}

/** The ondex of a rotation's signature names its key's digest among the prior next keys. */
function verifyOndex(keys: readonly string[], priorNext: readonly string[], signature: string): void {
  const { index, ondex } = decodePrimitive(indexedSignatures, signature);
  if (ondex !== undefined && indexOfCommitment(priorNext.slice(ondex, ondex + 1), keys[index]) === -1) {
    throw new Error(`The signature of ${keys[index]} names prior next key ${ondex}, which is not its digest`);
  }
}

function findDelegator(entries: Entries): Identifier | null {
  return entries.findLast((entry) => entry.delegator !== null)?.delegator ?? null;
}

function lastEntry(entries: Entries): Entry {
  const entry = entries.at(-1);
  if (!entry) {
    throw new Error("The log is empty");
  }
  return entry;
}
