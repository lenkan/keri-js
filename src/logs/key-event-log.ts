import { decodePrimitive, indexedSignatures, VersionString } from "../cesr/main.ts";
import {
  bodyOf,
  type KeyEventBody,
  type KeyEventMessage,
  type ReceiptMessage,
  type SourceSeal,
  verifyEventSaid,
} from "../events/main.ts";
import {
  createDelegatedInception,
  createDelegatedRotation,
  createInception,
  createInteraction,
  createRotation,
  type Prior,
  receipt,
  verifyInception,
} from "../key-events/main.ts";
import {
  indexOfCommitment,
  indexSignatures,
  parseThreshold,
  type Signature,
  type Signer,
  signatureOf,
  verifySignature,
  verifySignatures,
} from "../keys/main.ts";
import { verifyKeyOrder } from "./key-order.ts";
import {
  createExchange,
  createQuery,
  createReply,
  type ExchangeArgs,
  type PendingMessage,
  type QueryArgs,
  type ReplyArgs,
} from "./routed-message.ts";

/**
 * A count, or one weight per key, such as ["1/2", "1/2", "1/2"]. KERI also has weights in groups that must all
 * be met, such as [["1/2", "1/2"], ["1"]]. Those are not supported yet, and throw.
 */
export type Threshold = number | readonly string[] | readonly (readonly string[])[];

export interface EventSeal {
  kind: "event";
  identifier: string;
  sequence: number;
  digest: string;
}

/** The digest of anything */
export interface DigestSeal {
  kind: "digest";
  digest: string;
}

/** Anything else, as it is in the event */
export interface UnknownSeal {
  kind: "unknown";
  data: Record<string, unknown>;
}

/** What a key event anchors. More kinds may come, and those are `unknown` until then. */
export type Seal = EventSeal | DigestSeal | UnknownSeal;

export interface InceptArgs {
  /** 1 when left out */
  version?: 1 | 2;
  keys: readonly string[];
  /** Every key when left out, where KERIpy takes a majority. So does `nextThreshold`. */
  threshold?: Threshold;
  /** Digests of the next keys: `publicKeyDigest` of a key pair, or `digest(publicKey)` */
  next: readonly string[];
  nextThreshold?: Threshold;
  witnesses?: readonly string[];
  /** The fault-tolerant one when left out: all three of three, and three of four */
  witnessThreshold?: number;
  delegator?: string;
  /** No interaction events, only rotations */
  establishmentOnly?: boolean;
  /** It may not delegate */
  doNotDelegate?: boolean;
}

export interface RotateArgs {
  keys: readonly string[];
  threshold?: Threshold;
  next: readonly string[];
  nextThreshold?: Threshold;
  /** The whole new set. Unchanged when left out. */
  witnesses?: readonly string[];
  witnessThreshold?: number;
  anchors?: Seal[];
}

export interface KeyState {
  identifier: string;
  version: 1 | 2;
  /** Exact up to 2^53, as every sequence number here */
  sequence: number;
  /** The SAID of the last event */
  digest: string;
  keys: readonly string[];
  threshold: Threshold;
  next: readonly string[];
  nextThreshold: Threshold;
  witnesses: readonly string[];
  witnessThreshold: number;
  delegator: string | null;
  establishmentOnly: boolean;
  doNotDelegate: boolean;
}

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

/** Every event in it has the signatures, receipts and delegator's anchor that it needs. */
export interface KeyEventLog {
  readonly identifier: string;
  readonly state: KeyState;
  /** The log that its events are anchored in, when it is delegated */
  readonly delegator: KeyEventLog | null;
  readonly messages: readonly KeyEventMessage[];
  readonly events: readonly LogEvent[];

  rotate(args: RotateArgs): PendingEvent;
  interact(args: { anchors: Seal[] }): PendingEvent;

  exchange(args: ExchangeArgs): PendingMessage;
  reply(args: ReplyArgs): PendingMessage;
  query(args: QueryArgs): PendingMessage;

  /** Receipts that arrive after the commit. A receipt names its event. */
  receipt(receipt: ReceiptMessage): KeyEventLog;
  /** Signatures that arrive after the commit, on a copy of an event that is in the log */
  merge(event: KeyEventMessage): KeyEventLog;
}

/** The next event of a log, until it has everything it needs. The events before it can be pending too. */
export interface PendingEvent {
  readonly identifier: string;
  readonly raw: Uint8Array<ArrayBuffer>;
  readonly seal: EventSeal;
  /** This event */
  readonly message: KeyEventMessage;
  /** The log, up to and including this event */
  readonly messages: readonly KeyEventMessage[];
  /** The same, with this event last */
  readonly events: readonly LogEvent[];
  /** The key state as it will be when this is committed */
  readonly state: KeyState;
  /** What this event anchors. `anchor` is the other direction: the delegator anchors this event. */
  readonly anchors: readonly Seal[];

  /** This event and the ones before it */
  readonly complete: boolean;
  /** What the first incomplete event lacks, or this event when they are all complete */
  readonly missing: {
    /** The SAID of that event */
    event: string;
    /** Keys that can still sign. Empty when the threshold is met. */
    signatures: string[];
    /** Witnesses that can still sign. Empty when the threshold is met. */
    receipts: string[];
    /** The delegator, until it has anchored this */
    anchor: string | null;
  };

  // Each of them throws when what is added is not valid, or does not belong here.
  /** With a signer, or with a signature of `raw` made somewhere else */
  sign(by: Signer | Signature): PendingEvent;
  receipt(receipt: ReceiptMessage): PendingEvent;
  /** The log of the delegator, where the anchor is looked up */
  anchor(delegator: KeyEventLog): PendingEvent;
  /** A copy of this event, with signatures and receipts that someone else has collected */
  merge(event: KeyEventMessage): PendingEvent;

  /** Throws if something is missing. */
  commit(): KeyEventLog;
}

interface Entry {
  readonly body: KeyEventBody;
  /** With the evidence collected so far */
  readonly message: KeyEventMessage;
  /** After this event */
  readonly state: KeyState;
  /** The log that anchors this event, once it is found */
  readonly delegator: KeyEventLog | null;
  /** For a rotation, the next keys it reveals, which its signatures must meet too */
  readonly priorNext: { digests: readonly string[]; threshold: Threshold } | null;
}

type Entries = readonly Entry[];

// Logs and pending events are only made here, so one that is not in this map was not verified.
const chains = new WeakMap<object, Entries>();

/** Who speaks in a routed message, with the keys of one establishment event of a log */
export interface Speaker {
  readonly identifier: string;
  readonly version: 1 | 2;
  readonly keys: readonly string[];
  readonly threshold: Threshold;
  /** The establishment event whose keys these are, which an endorsement names */
  readonly establishment: { readonly s: string; readonly d: string };
  /** Whether it is the latest establishment event */
  readonly current: boolean;
}

/**
 * With the keys of the latest establishment event, or of the one that `at` names. Throws when that event, or
 * one before it, is not signed. Receipts and an anchor may be missing.
 */
export function speakerOf(log: KeyEventLog | PendingEvent, at?: { s: string; d: string }): Speaker {
  const entries = entriesOf(log);
  const { state } = lastOf(entries);
  const establishments = entries.filter(({ body }) => body.t !== "ixn");
  const latest = lastOf(establishments);
  const entry = at ? establishments.find(({ body }) => body.s === at.s && body.d === at.d) : latest;

  if (!entry) {
    throw new Error(`Event ${at?.d} is not an establishment event of ${state.identifier}`);
  }

  const unsignedEvent = entries.slice(0, entries.indexOf(entry) + 1).find((e) => missingOf(e).signatures.length > 0);
  if (unsignedEvent) {
    throw new Error(`Event ${unsignedEvent.body.d} of ${state.identifier} is not signed`);
  }

  return {
    identifier: state.identifier,
    version: state.version,
    keys: entry.state.keys,
    threshold: entry.state.threshold,
    establishment: { s: entry.body.s, d: entry.body.d },
    current: entry === latest,
  };
}

function entriesOf(log: KeyEventLog | PendingEvent): Entries {
  const entries = chains.get(log);
  if (!entries) {
    throw new Error("Not a log or pending event made by keri");
  }
  return entries;
}

function committedEntriesOf(log: KeyEventLog): Entries {
  if (!(log instanceof Log)) {
    throw new Error("Not a committed log made by keri");
  }
  return entriesOf(log);
}

export function incept(args: InceptArgs): PendingEvent {
  const version = args.version ?? 1;
  const legacy = {
    signingKeys: args.keys,
    signingThreshold: bodyThreshold(args.threshold),
    nextKeyDigests: args.next,
    nextThreshold: bodyThreshold(args.nextThreshold),
    backers: args.witnesses,
    backerThreshold: args.witnessThreshold,
    configTraits: [...(args.establishmentOnly ? ["EO"] : []), ...(args.doNotDelegate ? ["DND"] : [])],
  };

  const message = args.delegator
    ? createDelegatedInception(version, { ...legacy, delegator: args.delegator })
    : createInception(version, legacy);

  return new Pending(follow([], message));
}

/**
 * An event made by someone else, as the next one in `log`, or as an inception without it. Signatures in
 * the message are verified and kept. An event that the log already has is accepted again.
 */
export function propose(message: KeyEventMessage, log?: KeyEventLog | PendingEvent | null): PendingEvent {
  const entries = log ? entriesOf(log) : [];
  const { d } = bodyOf(message);
  const position = entries.findIndex((entry) => entry.body.d === d);

  if (position !== -1) {
    return new Pending(mergeInto(entries.slice(0, position + 1), message));
  }

  const followed = follow(entries, message);
  const delegator = delegatorOf(entries);
  return new Pending(delegator ? tryAnchor(followed, delegator) : followed);
}

export function isLog(value: object): value is KeyEventLog {
  return value instanceof Log;
}

export function isPending(value: object): value is PendingEvent {
  return value instanceof Pending;
}

/** The log before the event at `sequence`, or null when that is its inception */
export function before(log: KeyEventLog | PendingEvent, sequence: number): PendingEvent | null {
  const entries = entriesOf(log).slice(0, sequence);
  return entries.length > 0 ? new Pending(entries) : null;
}

/** How far the event at `sequence` has come: 2 when it is complete, 1 when it is signed, 0 when it is not */
export function standingOf(log: KeyEventLog | PendingEvent, sequence: number): number {
  const entry = entriesOf(log)[sequence];
  if (isComplete(entry)) {
    return 2;
  }
  return missingOf(entry).signatures.length === 0 ? 1 : 0;
}

/** The part of `event` that is complete as a log, and what is still pending after it */
export function settle(event: PendingEvent): { log: KeyEventLog | null; pending: PendingEvent | null } {
  const entries = entriesOf(event);
  const incomplete = entries.findIndex((entry) => !isComplete(entry));

  if (incomplete === -1) {
    return { log: new Log(entries), pending: null };
  }
  return { log: incomplete === 0 ? null : new Log(entries.slice(0, incomplete)), pending: event };
}

/** A receipt of an event, for a witness to send back */
export function createReceipt(event: PendingEvent, by: Signer | Signature): ReceiptMessage {
  const entry = lastOf(entriesOf(event));
  const signed = signatureOf(entry.message.raw, by);

  const result = verifySignature(entry.message.raw, signed.publicKey, signed.signature);
  if (!result.ok) {
    throw new Error(`Invalid signature by ${signed.publicKey}: ${result.error}`);
  }

  // A couple, not a signature indexed by the witnesses, since that is what KERIpy sends and expects back.
  return receipt(entry.message, [signed]);
}

class Log implements KeyEventLog {
  constructor(entries: Entries) {
    chains.set(this, entries);
  }

  get identifier(): string {
    return this.state.identifier;
  }

  get state(): KeyState {
    return lastOf(entriesOf(this)).state;
  }

  get delegator(): KeyEventLog | null {
    return delegatorOf(entriesOf(this));
  }

  get messages(): readonly KeyEventMessage[] {
    return entriesOf(this).map((entry) => entry.message);
  }

  get events(): readonly LogEvent[] {
    return entriesOf(this).map(logEvent);
  }

  rotate(args: RotateArgs): PendingEvent {
    const entries = entriesOf(this);
    const { state } = lastOf(entries);
    const removed = args.witnesses ? state.witnesses.filter((witness) => !args.witnesses?.includes(witness)) : [];
    const added = args.witnesses ? args.witnesses.filter((witness) => !state.witnesses.includes(witness)) : [];
    const legacy = {
      signingKeys: args.keys,
      signingThreshold: bodyThreshold(args.threshold),
      nextKeyDigests: args.next,
      nextThreshold: bodyThreshold(args.nextThreshold),
      removeBackers: removed,
      addBackers: added,
      // Left out, the threshold would be worked out again from the witnesses, and could change.
      backerThreshold: args.witnessThreshold ?? (args.witnesses ? undefined : state.witnessThreshold),
      data: (args.anchors ?? []).map(bodySeal),
    };

    const message = state.delegator
      ? createDelegatedRotation(state.version, priorOf(entries), legacy)
      : createRotation(state.version, priorOf(entries), legacy);

    return new Pending(follow(entries, message));
  }

  interact(args: { anchors: Seal[] }): PendingEvent {
    const entries = entriesOf(this);
    const { state } = lastOf(entries);
    const message = createInteraction(state.version, priorOf(entries), args.anchors.map(bodySeal));
    return new Pending(follow(entries, message));
  }

  exchange(args: ExchangeArgs): PendingMessage {
    return createExchange(speakerOf(this), args);
  }

  reply(args: ReplyArgs): PendingMessage {
    return createReply(speakerOf(this), args);
  }

  query(args: QueryArgs): PendingMessage {
    return createQuery(speakerOf(this), args);
  }

  receipt(receipt: ReceiptMessage): KeyEventLog {
    return new Log(withReceipt(entriesOf(this), receipt));
  }

  merge(event: KeyEventMessage): KeyEventLog {
    return new Log(mergeInto(entriesOf(this), event));
  }
}

class Pending implements PendingEvent {
  constructor(entries: Entries) {
    chains.set(this, entries);
  }

  get #entry(): Entry {
    return lastOf(entriesOf(this));
  }

  get identifier(): string {
    return this.state.identifier;
  }

  get raw(): Uint8Array<ArrayBuffer> {
    return this.#entry.message.raw;
  }

  get seal(): EventSeal {
    const { state, body } = this.#entry;
    return { kind: "event", identifier: state.identifier, sequence: state.sequence, digest: body.d };
  }

  get message(): KeyEventMessage {
    return this.#entry.message;
  }

  get messages(): readonly KeyEventMessage[] {
    return entriesOf(this).map((entry) => entry.message);
  }

  get events(): readonly LogEvent[] {
    return entriesOf(this).map(logEvent);
  }

  get state(): KeyState {
    return this.#entry.state;
  }

  get anchors(): readonly Seal[] {
    return this.#entry.body.a.map(sealOf);
  }

  get complete(): boolean {
    return entriesOf(this).every(isComplete);
  }

  get missing(): PendingEvent["missing"] {
    const entries = entriesOf(this);
    const entry = entries.find((candidate) => !isComplete(candidate)) ?? lastOf(entries);
    return { event: entry.body.d, ...missingOf(entry) };
  }

  sign(by: Signer | Signature): PendingEvent {
    return new Pending(withSignature(entriesOf(this), by));
  }

  receipt(receipt: ReceiptMessage): PendingEvent {
    return new Pending(withReceipt(entriesOf(this), receipt));
  }

  anchor(delegator: KeyEventLog): PendingEvent {
    const entries = entriesOf(this);
    committedEntriesOf(delegator);

    if (!entries.some(needsAnchor)) {
      throw new Error("Nothing here needs an anchor");
    }

    const anchored = tryAnchor(entries, delegator);
    if (anchored.filter(needsAnchor).length === entries.filter(needsAnchor).length) {
      throw new Error(`${delegator.identifier} has not anchored ${this.seal.digest}`);
    }

    return new Pending(anchored);
  }

  merge(event: KeyEventMessage): PendingEvent {
    return new Pending(mergeInto(entriesOf(this), event));
  }

  commit(): KeyEventLog {
    const entries = entriesOf(this);

    for (const entry of entries) {
      const { signatures, receipts, anchor } = missingOf(entry);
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

    return new Log(entries);
  }
}

function logEvent(entry: Entry): LogEvent {
  const { body, message, state } = entry;
  const type = body.t === "ixn" ? "interaction" : body.t === "rot" || body.t === "drt" ? "rotation" : "inception";

  return {
    type,
    sequence: state.sequence,
    digest: state.digest,
    state,
    anchors: body.a.map(sealOf),
    signatures: membersOf(state.keys, message.signatures),
    receipts: membersOf(state.witnesses, message.witnessSignatures),
    missing: missingOf(entry),
  };
}

function membersOf(members: readonly string[], signatures: readonly string[]): string[] {
  const indices = signatures.map(indexOf);
  return members.filter((_, index) => indices.includes(index));
}

function withSignature(entries: Entries, by: Signer | Signature): Entries {
  const entry = lastOf(entries);
  const { keys } = entry.state;
  const signed = signatureOf(entry.message.raw, by);

  if (!keys.includes(signed.publicKey)) {
    throw new Error(`${signed.publicKey} is not a signing key of this event`);
  }

  const result = verifySignature(entry.message.raw, signed.publicKey, signed.signature);
  if (!result.ok) {
    throw new Error(`Invalid signature by ${signed.publicKey}: ${result.error}`);
  }

  const [indexed] = indexSignatures([signed], keys, entry.priorNext?.digests);
  const message = { ...entry.message, signatures: addIndexed(entry.message.signatures, indexed) };
  return entries.with(-1, { ...entry, message });
}

/** Checks that `message` can follow `entries`, and adds it with the signatures it has. */
function follow(entries: Entries, message: KeyEventMessage): Entries {
  if (message.kind !== "key-event") {
    throw new Error(`A ${message.kind} message is not a key event`);
  }

  const body = bodyOf(message);
  const prior = entries.at(-1);
  let state: KeyState;

  if (body.t === "icp" || body.t === "dip") {
    if (prior) {
      throw new Error(`${prior.state.identifier} is incepted already`);
    }
    verifyEstablishment(body, []);
    verifyInception(body);
    state = inceptionState(body);
  } else {
    if (!prior) {
      throw new Error(`A ${body.t} needs the log that it follows`);
    }
    if (body.t !== "ixn") {
      verifyEstablishment(body, prior.state.witnesses);
    }
    verifyContinuation(body, prior);
    state = continuationState(body, prior.state);
  }

  const rotation = body.t === "rot" || body.t === "drt";
  const entry: Entry = {
    body,
    message: { kind: "key-event", body, raw: message.raw, signatures: [], witnessSignatures: [], sourceSeals: [] },
    state,
    delegator: null,
    priorNext: prior && rotation ? { digests: prior.state.next, threshold: prior.state.nextThreshold } : null,
  };

  return mergeInto([...entries, entry], message);
}

function verifyContinuation(body: KeyEventBody, prior: Entry): void {
  const said = verifyEventSaid(body);
  if (!said.ok) {
    throw new Error(said.error);
  }

  const { state } = prior;
  if (body.i !== state.identifier) {
    throw new Error(`Event belongs to ${body.i}, not ${state.identifier}`);
  }

  // A log moves to version 2 with a rotation, and never back.
  const version = versionOf(body);
  const upgrade = version === 2 && state.version === 1 && (body.t === "rot" || body.t === "drt");
  if (version !== state.version && !upgrade) {
    throw new Error(`The log is in version ${state.version}, and the event is not`);
  }

  if (body.t === "ixn" && state.establishmentOnly) {
    throw new Error(`${state.identifier} is establishment only, so it has no interaction events`);
  }

  if (state.next.length === 0) {
    throw new Error(`${state.identifier} has no next keys, so nothing can follow its last event`);
  }

  const expected = (state.sequence + 1).toString(16);
  if (body.s !== expected) {
    throw new Error(`Expected sequence number ${expected}, got ${body.s}`);
  }

  if (!("p" in body) || body.p !== prior.body.d) {
    throw new Error(`Expected prior event ${prior.body.d}`);
  }

  if (body.t === "rot" || body.t === "drt") {
    if ((body.t === "drt") !== (state.delegator !== null)) {
      throw new Error(`Cannot apply ${body.t} to ${state.delegator === null ? "an undelegated" : "a delegated"} log`);
    }

    // Reserve rotations, and rotations to keys that were not committed to, are not supported.
    const revealed = body.k.map((key) => indexOfCommitment(state.next, key));
    for (const [index, key] of body.k.entries()) {
      if (revealed[index] === -1) {
        throw new Error(`Rotation key ${key} was not committed to by the prior establishment event`);
      }
    }

    if (unsigned(state.next, state.nextThreshold, revealed).length > 0) {
      throw new Error(`The keys of ${body.d} cannot meet the prior next threshold`);
    }
  }
}

/** What KERIpy checks of the keys, thresholds and witnesses of an establishment event */
function verifyEstablishment(body: Exclude<KeyEventBody, { t: "ixn" }>, priorWitnesses: readonly string[]): void {
  verifyUnique(body.k, "Key");
  verifyUnique(body.n, "Next key digest");
  verifyThreshold(body.kt, body.k.length, "signing");
  if (body.n.length > 0 || (body.nt !== "0" && body.nt.length > 0)) {
    verifyThreshold(body.nt, body.n.length, "next");
  }

  let witnesses = priorWitnesses;
  if (body.t === "icp" || body.t === "dip") {
    verifyUnique(body.b, "Witness");
    witnesses = body.b;
  } else {
    verifyUnique(body.br, "Removed witness");
    verifyUnique(body.ba, "Added witness");
    for (const witness of body.br) {
      if (!priorWitnesses.includes(witness)) {
        throw new Error(`${witness} is removed, and it is not a witness`);
      }
    }
    for (const witness of body.ba) {
      if (priorWitnesses.includes(witness)) {
        throw new Error(`${witness} is added, and it is a witness already`);
      }
    }
  }

  const count = witnesses.filter((witness) => !("br" in body && body.br.includes(witness))).length;
  const total = count + ("ba" in body ? body.ba.length : 0);
  const bt = Number.parseInt(body.bt, 16);
  if (total === 0 ? bt !== 0 : bt < 1 || bt > total) {
    throw new Error(`Invalid witness threshold ${body.bt} for ${total} witnesses`);
  }
}

function verifyUnique(values: readonly string[], role: string): void {
  const twice = values.find((value, index) => values.indexOf(value) !== index);
  if (twice !== undefined) {
    throw new Error(`${role} ${twice} is listed twice`);
  }
}

function verifyThreshold(value: string | readonly string[], count: number, role: string): void {
  try {
    parseThreshold(value, count);
  } catch (error) {
    throw new Error(
      `Invalid ${role} threshold ${JSON.stringify(value)} for ${count} keys: ${(error as Error).message}`,
    );
  }
}

function inceptionState(body: KeyEventBody & { t: "icp" | "dip" }): KeyState {
  return Object.freeze({
    identifier: body.i,
    version: versionOf(body),
    sequence: 0,
    digest: body.d,
    keys: frozen(body.k),
    threshold: threshold(body.kt),
    next: frozen(body.n),
    nextThreshold: threshold(body.nt),
    witnesses: frozen(body.b),
    witnessThreshold: Number.parseInt(body.bt, 16),
    delegator: body.t === "dip" ? body.di : null,
    establishmentOnly: body.c.includes("EO"),
    doNotDelegate: body.c.includes("DND"),
  });
}

function continuationState(body: KeyEventBody, prior: KeyState): KeyState {
  const sequence = prior.sequence + 1;

  if (body.t !== "rot" && body.t !== "drt") {
    return Object.freeze({ ...prior, sequence, digest: body.d });
  }

  return Object.freeze({
    ...prior,
    version: versionOf(body),
    sequence,
    digest: body.d,
    keys: frozen(body.k),
    threshold: threshold(body.kt),
    next: frozen(body.n),
    nextThreshold: threshold(body.nt),
    witnesses: frozen(prior.witnesses.filter((witness) => !body.br.includes(witness)).concat(body.ba)),
    witnessThreshold: Number.parseInt(body.bt, 16),
  });
}

/** A copy, so that freezing it leaves the body of the event alone */
function frozen<T>(values: readonly T[]): readonly T[] {
  return Object.freeze([...values]);
}

/** Adds the signatures in a copy of an event that is in `entries`, verifying each of them. */
function mergeInto(entries: Entries, message: KeyEventMessage): Entries {
  const { d } = bodyOf(message);
  const position = entries.findIndex((entry) => entry.body.d === d);
  if (position === -1) {
    throw new Error(`Event ${d} is not in this log`);
  }

  const entry = entries[position];
  const { raw } = entry.message;
  let { signatures, witnessSignatures } = entry.message;

  for (const signature of message.signatures) {
    verifyIndexed(raw, entry.state.keys, signature, "signing key");
    if (entry.priorNext) {
      verifyOndex(entry.state.keys, entry.priorNext.digests, signature);
    }
    signatures = addIndexed(signatures, signature);
  }

  for (const signature of message.witnessSignatures) {
    verifyIndexed(raw, entry.state.witnesses, signature, "witness");
    witnessSignatures = addIndexed(witnessSignatures, signature);
  }

  return entries.with(position, { ...entry, message: { ...entry.message, signatures, witnessSignatures } });
}

function withReceipt(entries: Entries, message: ReceiptMessage): Entries {
  if (message.kind !== "receipt") {
    throw new Error(`A ${message.kind} message is not a receipt`);
  }

  const { d } = bodyOf(message);
  const position = entries.findIndex((entry) => entry.body.d === d);
  if (position === -1) {
    throw new Error(`The receipt is for ${d}, which is not in this log`);
  }

  const entry = entries[position];
  const { raw } = entry.message;
  const { witnesses } = entry.state;
  let { witnessSignatures } = entry.message;

  for (const signature of message.witnessSignatures) {
    verifyIndexed(raw, witnesses, signature, "witness");
    witnessSignatures = addIndexed(witnessSignatures, signature);
  }

  // A receipt can also carry couples of others than the witnesses, which KERIpy keeps apart. Only the
  // witnesses count here, and a receipt with nothing from them is a mistake.
  const couples = message.couples.filter((couple) => witnesses.includes(couple.publicKey));
  if (couples.length === 0 && message.witnessSignatures.length === 0) {
    throw new Error(`${message.couples.map((couple) => couple.publicKey).join(", ")} is not a witness of ${d}`);
  }

  for (const couple of couples) {
    const result = verifySignature(raw, couple.publicKey, couple.signature);
    if (!result.ok) {
      throw new Error(`Invalid receipt by ${couple.publicKey}: ${result.error}`);
    }

    const [indexed] = indexSignatures([couple], witnesses);
    witnessSignatures = addIndexed(witnessSignatures, indexed);
  }

  return entries.with(position, { ...entry, message: { ...entry.message, witnessSignatures } });
}

/** Anchors every event in `entries` that `delegator` has anchored, and leaves the rest. */
function tryAnchor(entries: Entries, delegator: KeyEventLog): Entries {
  return entries.map((entry) => {
    if (!needsAnchor(entry) || entry.state.delegator !== delegator.identifier) {
      return entry;
    }

    if (delegator.state.doNotDelegate) {
      throw new Error(`${delegator.identifier} does not delegate`);
    }

    const anchoring = findAnchoring(delegator, entry.body);
    if (!anchoring) {
      return entry;
    }

    const seal: SourceSeal = { s: anchoring.body.s, d: anchoring.body.d };
    return { ...entry, delegator, message: { ...entry.message, sourceSeals: [seal] } };
  });
}

/** The event of a committed log that anchors the event `target`, or null */
export function findAnchoring(log: KeyEventLog, target: { i: string; s: string; d: string }): KeyEventMessage | null {
  const anchoring = committedEntriesOf(log).find(({ body }) =>
    body.a.some((seal) => seal.i === target.i && seal.s === target.s && seal.d === target.d),
  );
  return anchoring?.message ?? null;
}

function needsAnchor(entry: Entry): boolean {
  return entry.delegator === null && (entry.body.t === "dip" || entry.body.t === "drt");
}

function isComplete(entry: Entry): boolean {
  const { signatures, receipts, anchor } = missingOf(entry);
  return signatures.length === 0 && receipts.length === 0 && anchor === null;
}

function missingOf(entry: Entry): Omit<PendingEvent["missing"], "event"> {
  const { state, message, priorNext } = entry;
  const witnessed = state.witnesses.length === 0;
  const signed = message.signatures.map((signature) => decodePrimitive(indexedSignatures, signature));
  const indices = signed.map(({ index }) => index);
  const met =
    unsigned(state.keys, state.threshold, indices).length === 0 &&
    (!priorNext || unsigned(priorNext.digests, priorNext.threshold, signed.flatMap(ondexOf)).length === 0);

  return {
    signatures: met ? [] : state.keys.filter((_, index) => !indices.includes(index)),
    receipts: witnessed
      ? []
      : unsigned(state.witnesses, state.witnessThreshold, message.witnessSignatures.map(indexOf)),
    anchor: needsAnchor(entry) ? state.delegator : null,
  };
}

function ondexOf({ ondex }: { ondex?: number }): number[] {
  return ondex === undefined ? [] : [ondex];
}

/** The ondex of a rotation's signature names its key's digest among the prior next keys. */
function verifyOndex(keys: readonly string[], priorNext: readonly string[], signature: string): void {
  const { index, ondex } = decodePrimitive(indexedSignatures, signature);
  if (ondex !== undefined && indexOfCommitment(priorNext.slice(ondex, ondex + 1), keys[index]) === -1) {
    throw new Error(`The signature of ${keys[index]} names prior next key ${ondex}, which is not its digest`);
  }
}

/** The members that have not signed, or none when the threshold is met */
export function unsigned(members: readonly string[], threshold: Threshold, indices: readonly number[]): string[] {
  const signed = new Set(indices);
  const { weights, required } = parseThreshold(toBody(threshold), members.length);
  const sum = members.reduce((total, _, index) => total + (signed.has(index) ? weights[index] : 0), 0);

  return sum >= required ? [] : members.filter((_, index) => !signed.has(index));
}

export function verifyIndexed(raw: Uint8Array, members: readonly string[], signature: string, role: string): void {
  const index = indexOf(signature);
  if (index >= members.length) {
    throw new Error(`A signature is indexed ${index}, and there are ${members.length} of ${role}s`);
  }

  if (!verifySignatures(raw, { keys: members, sigs: [signature] }).ok) {
    throw new Error(`Invalid signature by ${role} ${members[index]}`);
  }
}

/** One signature for each index. A replayed stream would otherwise double them. */
export function addIndexed(signatures: readonly string[], signature: string): string[] {
  const index = indexOf(signature);
  return signatures.some((existing) => indexOf(existing) === index) ? [...signatures] : [...signatures, signature];
}

export function indexOf(signature: string): number {
  return decodePrimitive(indexedSignatures, signature).index;
}

function delegatorOf(entries: Entries): KeyEventLog | null {
  return entries.findLast((entry) => entry.delegator !== null)?.delegator ?? null;
}

function lastOf(entries: Entries): Entry {
  const entry = entries.at(-1);
  if (!entry) {
    throw new Error("The log is empty");
  }
  return entry;
}

function versionOf(body: { v: string }): 1 | 2 {
  const version = VersionString.parse(body.v);
  return version.legacy ? 1 : 2;
}

/** KERI writes a count in hex: ten is "a" */
function threshold(value: string | readonly string[]): Threshold {
  return typeof value === "string" ? Number.parseInt(value, 16) : frozen(value);
}

function toBody(value: Threshold): string | string[] {
  if (typeof value === "number") {
    return value.toString(16);
  }
  return value.map((weight) => {
    if (typeof weight !== "string") {
      throw new Error(`A threshold with groups of weights is not supported: ${JSON.stringify(value)}`);
    }
    return weight;
  });
}

function bodyThreshold(value: Threshold | undefined): string | string[] | undefined {
  return value === undefined ? undefined : toBody(value);
}

function bodySeal(seal: Seal): Record<string, unknown> {
  switch (seal.kind) {
    case "event":
      return { i: seal.identifier, s: seal.sequence.toString(16), d: seal.digest };
    case "digest":
      return { d: seal.digest };
    case "unknown":
      verifyKeyOrder(seal.data, "data");
      return seal.data;
    default:
      throw new TypeError(`Not a seal: ${JSON.stringify(seal)}`);
  }
}

function sealOf(seal: Record<string, unknown>): Seal {
  const { i, s, d } = seal;
  const labels = Object.keys(seal).sort().join();

  if (labels === "d,i,s" && typeof i === "string" && typeof s === "string" && typeof d === "string") {
    const sequence = Number.parseInt(s, 16);
    if (sequence.toString(16) === s) {
      return { kind: "event", identifier: i, sequence, digest: d };
    }
  }
  if (labels === "d" && typeof d === "string") {
    return { kind: "digest", digest: d };
  }
  // A copy, since anchors are looked up in the body of the log.
  return { kind: "unknown", data: structuredClone(seal) };
}

function priorOf(entries: Entries): Prior {
  const { state, body } = lastOf(entries);
  return { identifier: state.identifier, sequence: state.sequence, digest: body.d, backers: state.witnesses };
}
