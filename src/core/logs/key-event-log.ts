/** The rules of a key event log: what can follow what, and which evidence each event has and needs. */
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
  isDelegated,
  isInception,
  isRotation,
  type KeriMessage,
  type KeyEventBody,
  type KeyEventMessage,
  type ReceiptMessage,
  requireMessage,
  type SourceSeal,
  signedBody,
} from "../messages/main.ts";
import { applyEvent, type KeyState } from "./key-state.ts";
import { addIndexed, signatureIndex, unsigned } from "./signatures.ts";

export interface Entry {
  readonly body: KeyEventBody;
  /** With the evidence collected so far */
  readonly message: KeyEventMessage;
  /** After this event */
  readonly state: KeyState;
  /** The log that anchors this event, once the anchor is found */
  readonly delegator: Entries | null;
  /** For a rotation, the next keys it reveals, which its signatures must meet too */
  readonly priorNext: { digests: readonly string[]; threshold: Threshold } | null;
}

/** Never changes. Each function gives a new one. */
export type Entries = readonly Entry[];

export interface Missing {
  /** Keys that can still sign. Empty when the threshold is met. */
  readonly signatures: readonly string[];
  /** Witnesses that can still sign. Empty when the threshold is met. */
  readonly receipts: readonly string[];
  /** The delegator, until it has anchored this */
  readonly anchor: string | null;
}

/** Who speaks in a routed message, with the keys of one establishment event of a log */
export interface Speaker {
  readonly id: string;
  readonly keys: readonly string[];
  readonly threshold: Threshold;
  /** The establishment event whose keys these are, which an endorsement names */
  readonly establishment: { readonly sequence: number; readonly digest: string };
  /** Whether it is the latest establishment event */
  readonly current: boolean;
}

// By `Identifier`, whose constructor and `commit` are all that write here. Not in its class, since a key event
// looks up its anchor in the log of the delegator, and an identifier is made from key events.
const logs = new WeakMap<object, Entries>();

/** The log of an `Identifier`. Every event in it is complete. */
export function getLog(identifier: object): Entries {
  const entries = logs.get(identifier);
  if (!entries) {
    throw new Error("Not an identifier made by keri");
  }
  return entries;
}

export function setLog(identifier: object, entries: Entries): void {
  verifyComplete(entries);
  logs.set(identifier, entries);
}

export function lastEntry(entries: Entries): Entry {
  const entry = entries.at(-1);
  if (!entry) {
    throw new Error("The log is empty");
  }
  return entry;
}

/** Checks that `message` can follow `entries`, and adds it with the signatures it has. */
export function follow(entries: Entries, message: KeyEventMessage): Entries {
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

/** The log up to and including `message`, which is the next event, or one that is there already */
export function propose(entries: Entries, message: KeriMessage): Entries {
  requireMessage(message);
  if (message.kind !== "key-event") {
    throw new Error(`A ${message.kind} message is not a key event`);
  }

  const { d } = signedBody(message);
  const position = entries.findIndex((entry) => entry.body.d === d);
  if (position !== -1) {
    return mergeInto(entries.slice(0, position + 1), message);
  }

  const followed = follow(entries, message);
  const delegator = findDelegator(entries);
  return delegator ? tryAnchor(followed, delegator) : followed;
}

/** Both of them, when they are the same log for as long as both go */
export function combine(entries: Entries, others: Entries): Entries {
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

/** Signs the last event. */
export function signLast(entries: Entries, by: Signer | Signature): Entries {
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

/** Adds the evidence in a receipt, or in a copy of an event. */
export function attachMessage(entries: Entries, message: KeriMessage): Entries {
  requireMessage(message);
  if (message.kind === "key-event") {
    return mergeInto(entries, message);
  }
  if (message.kind === "receipt") {
    return withReceipt(entries, message);
  }
  throw new Error(`A ${message.kind} message is not a receipt or a key event`);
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

/** The ondex of a rotation's signature names its key's digest among the prior next keys. */
function verifyOndex(keys: readonly string[], priorNext: readonly string[], signature: string): void {
  const { index, ondex } = decodePrimitive(indexedSignatures, signature);
  if (ondex !== undefined && indexOfCommitment(priorNext.slice(ondex, ondex + 1), keys[index]) === -1) {
    throw new Error(`The signature of ${keys[index]} names prior next key ${ondex}, which is not its digest`);
  }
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
export function tryAnchor(entries: Entries, delegator: Entries): Entries {
  const { state } = lastEntry(delegator);

  return entries.map((entry) => {
    if (!needsAnchor(entry) || entry.state.delegator !== state.id) {
      return entry;
    }

    if (state.doNotDelegate) {
      throw new Error(`${state.id} does not delegate`);
    }

    const anchoring = findAnchoringEntry(delegator, entry.body);
    if (!anchoring) {
      return entry;
    }

    const seal: SourceSeal = { sequence: anchoring.state.sequence, digest: anchoring.body.d };
    return { ...entry, delegator, message: { ...entry.message, sourceSeals: [seal] } };
  });
}

/** The event that anchors the event `target`, or null */
export function findAnchoringEntry(entries: Entries, target: { i: string; s: string; d: string }): Entry | null {
  return (
    entries.find(({ body }) =>
      body.a.some((seal) => seal.i === target.i && seal.s === target.s && seal.d === target.d),
    ) ?? null
  );
}

/** The logs, by their identifier, of which an event with this sequence number is anchored */
export function findAnchoredLogs(entries: Entries, sequence: number): Set<unknown> {
  const seals = entries.flatMap(({ body }) => body.a);
  return new Set(seals.filter((seal) => seal.s === sequence.toString(16)).map((seal) => seal.i));
}

function findDelegator(entries: Entries): Entries | null {
  return entries.findLast((entry) => entry.delegator !== null)?.delegator ?? null;
}

export function needsAnchor(entry: Entry): boolean {
  return entry.delegator === null && isDelegated(entry.body);
}

// An entry never changes, and to find what holds up a log asks for the same ones many times.
const found = new WeakMap<Entry, Missing>();

export function findMissing(entry: Entry): Missing {
  const missing = found.get(entry) ?? computeMissing(entry);
  found.set(entry, missing);
  return missing;
}

function computeMissing(entry: Entry): Missing {
  const { state, message, priorNext } = entry;
  const signed = message.signatures.map((signature) => decodePrimitive(indexedSignatures, signature));
  const indices = signed.map(({ index }) => index);
  const ondices = signed.flatMap(({ ondex }) => ondex ?? []);
  const met =
    unsigned(state.keys, state.threshold, indices).length === 0 &&
    (!priorNext || unsigned(priorNext.digests, priorNext.threshold, ondices).length === 0);

  return {
    signatures: met ? [] : state.keys.filter((_, index) => !indices.includes(index)),
    receipts:
      state.witnesses.length === 0
        ? []
        : unsigned(state.witnesses, state.witnessThreshold, message.witnessSignatures.map(signatureIndex)),
    anchor: needsAnchor(entry) ? state.delegator : null,
  };
}

export function isComplete(entry: Entry): boolean {
  const { signatures, receipts, anchor } = findMissing(entry);
  return signatures.length === 0 && receipts.length === 0 && anchor === null;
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

/**
 * With the keys of the latest establishment event, or of the one that `at` names. Throws when that event, or
 * one before it, is not signed. Receipts and an anchor may be missing.
 */
export function findSpeaker(entries: Entries, at?: Speaker["establishment"]): Speaker {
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
