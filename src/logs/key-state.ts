import { decodePrimitive, keys, prefixes, VersionString } from "../cesr/main.ts";
import {
  type DipEventBody,
  type DrtEventBody,
  type InceptEventBody,
  type InteractEventBody,
  type KeyEventBody,
  type RotateEventBody,
  verifyEventSaid,
} from "../events/main.ts";
import { isDelegated, isInception, isRotation } from "../key-events/main.ts";
import { decodeThreshold, indexOfCommitment, isTransferable, parseThreshold, type Threshold } from "../keys/main.ts";
import { unsigned } from "./signatures.ts";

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

type Inception = InceptEventBody | DipEventBody;
type Rotation = RotateEventBody | DrtEventBody;

/**
 * The key state after an event, or a throw when the event cannot follow `prior`. Whether it has the evidence
 * it needs is not checked here.
 */
export function applyEvent(body: KeyEventBody, prior: KeyState | null): KeyState {
  if (isInception(body)) {
    if (prior) {
      throw new Error(`${prior.identifier} is incepted already`);
    }
    return incepted(body);
  }

  if (!prior) {
    throw new Error(`A ${body.t} needs the log that it follows`);
  }
  return isRotation(body) ? rotated(body, prior) : interacted(body, prior);
}

function incepted(body: Inception): KeyState {
  verifyUnique(body.b, "Witness");
  verifyEstablishment(body, body.b.length);
  verifyInception(body);

  return Object.freeze({
    identifier: body.i,
    version: protocolVersion(body),
    sequence: 0,
    digest: body.d,
    keys: frozen(body.k),
    threshold: frozenThreshold(body.kt),
    next: frozen(body.n),
    nextThreshold: frozenThreshold(body.nt),
    witnesses: frozen(body.b),
    witnessThreshold: Number.parseInt(body.bt, 16),
    delegator: body.t === "dip" ? body.di : null,
    establishmentOnly: body.c.includes("EO"),
    doNotDelegate: body.c.includes("DND"),
  });
}

function rotated(body: Rotation, prior: KeyState): KeyState {
  const witnesses = rotatedWitnesses(body, prior.witnesses);
  verifyEstablishment(body, witnesses.length);

  // A log moves to version 2 with a rotation, and never back.
  const version = protocolVersion(body);
  verifyContinuation(body, prior, version === 2 ? 2 : prior.version);

  if (isDelegated(body) !== (prior.delegator !== null)) {
    throw new Error(`Cannot apply ${body.t} to ${prior.delegator === null ? "an undelegated" : "a delegated"} log`);
  }
  verifyRevealed(body, prior);

  return Object.freeze({
    ...prior,
    version,
    sequence: prior.sequence + 1,
    digest: body.d,
    keys: frozen(body.k),
    threshold: frozenThreshold(body.kt),
    next: frozen(body.n),
    nextThreshold: frozenThreshold(body.nt),
    witnesses: frozen(witnesses),
    witnessThreshold: Number.parseInt(body.bt, 16),
  });
}

function interacted(body: InteractEventBody, prior: KeyState): KeyState {
  verifyContinuation(body, prior, prior.version);

  if (prior.establishmentOnly) {
    throw new Error(`${prior.identifier} is establishment only, so it has no interaction events`);
  }

  return Object.freeze({ ...prior, sequence: prior.sequence + 1, digest: body.d });
}

/** Binds the identifier to the event: either as its SAID, or as the one key that signs it. */
function verifyInception(body: Inception): void {
  if (body.s !== "0") {
    throw new Error(`Inception event must have sequence number 0, got ${body.s}`);
  }

  // Covers `i` too, unless it is a key.
  verifySaid(body);

  if (body.t === "dip" || !Object.hasOwn(keys.codes, decodePrimitive(prefixes, body.i).code)) {
    return;
  }

  if (body.k.length !== 1 || body.k[0] !== body.i) {
    throw new Error(`Identifier ${body.i} is a key, so it must be the only signing key`);
  }

  if (!isTransferable(body.i) && (body.n.length > 0 || body.b.length > 0 || body.a.length > 0)) {
    throw new Error(`Non-transferable identifier ${body.i} cannot have next keys, witnesses or seals`);
  }
}

function verifyContinuation(body: Rotation | InteractEventBody, prior: KeyState, version: 1 | 2): void {
  verifySaid(body);

  if (body.i !== prior.identifier) {
    throw new Error(`Event belongs to ${body.i}, not ${prior.identifier}`);
  }

  if (protocolVersion(body) !== version) {
    throw new Error(`The log is in version ${prior.version}, and the event is not`);
  }

  if (prior.next.length === 0) {
    throw new Error(`${prior.identifier} has no next keys, so nothing can follow its last event`);
  }

  const expected = (prior.sequence + 1).toString(16);
  if (body.s !== expected) {
    throw new Error(`Expected sequence number ${expected}, got ${body.s}`);
  }

  if (body.p !== prior.digest) {
    throw new Error(`Expected prior event ${prior.digest}`);
  }
}

/** Reserve rotations, and rotations to keys that were not committed to, are not supported. */
function verifyRevealed(body: Rotation, prior: KeyState): void {
  const revealed = body.k.map((key) => indexOfCommitment(prior.next, key));
  const unknown = revealed.indexOf(-1);
  if (unknown !== -1) {
    throw new Error(`Rotation key ${body.k[unknown]} was not committed to by the prior establishment event`);
  }

  if (unsigned(prior.next, prior.nextThreshold, revealed).length > 0) {
    throw new Error(`The keys of ${body.d} cannot meet the prior next threshold`);
  }
}

/** What KERIpy checks of the keys and thresholds of an establishment event */
function verifyEstablishment(body: Inception | Rotation, witnesses: number): void {
  verifyUnique(body.k, "Key");
  verifyUnique(body.n, "Next key digest");
  verifyThreshold(body.kt, body.k.length, "signing");
  if (body.n.length > 0 || (body.nt !== "0" && body.nt.length > 0)) {
    verifyThreshold(body.nt, body.n.length, "next");
  }

  const bt = Number.parseInt(body.bt, 16);
  if (witnesses === 0 ? bt !== 0 : bt < 1 || bt > witnesses) {
    throw new Error(`Invalid witness threshold ${body.bt} for ${witnesses} witnesses`);
  }
}

function rotatedWitnesses(body: Rotation, prior: readonly string[]): string[] {
  verifyUnique(body.br, "Removed witness");
  verifyUnique(body.ba, "Added witness");

  const absent = body.br.find((witness) => !prior.includes(witness));
  if (absent !== undefined) {
    throw new Error(`${absent} is removed, and it is not a witness`);
  }
  const present = body.ba.find((witness) => prior.includes(witness));
  if (present !== undefined) {
    throw new Error(`${present} is added, and it is a witness already`);
  }

  return prior.filter((witness) => !body.br.includes(witness)).concat(body.ba);
}

function verifySaid(body: KeyEventBody): void {
  const said = verifyEventSaid(body);
  if (!said.ok) {
    throw new Error(said.error);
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

/** A copy, so that freezing it leaves the body of the event alone */
function frozen<T>(values: readonly T[]): readonly T[] {
  return Object.freeze([...values]);
}

function frozenThreshold(value: string | readonly string[]): Threshold {
  return Object.freeze(decodeThreshold(value));
}

function protocolVersion(body: { v: string }): 1 | 2 {
  const version = VersionString.parse(body.v);
  return version.legacy ? 1 : 2;
}
