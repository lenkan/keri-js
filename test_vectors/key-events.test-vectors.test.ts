import assert from "node:assert";
import { Buffer } from "node:buffer";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test, { describe } from "node:test";
import { decodePrimitive, decodeUtf8, indexedSignatures } from "../src/cesr/main.ts";
import {
  createDelegatedInception,
  createDelegatedRotation,
  createInception,
  createInteraction,
  createRotation,
} from "../src/key-events/internal.ts";
import * as KeyEvent from "../src/key-events/main.ts";
import { KeyEventLog, type KeyState } from "../src/key-events/main.ts";
import { ed25519Signer, type Signer, type Threshold } from "../src/keys/main.ts";
import { encodeAttachments, type KeriMessage, type KeyEventMessage, parse } from "../src/main.ts";
import { sign } from "../src/signing/main.ts";
import { streamDifference } from "../test_utils/stream-difference.ts";

/** A seed and the one of its two derivable public keys that this log uses. */
interface Key {
  seed: string;
  public: string;
}

interface Case {
  name: string;
  sad: Record<string, unknown> & { t: string };
  raw: string;
  attachments: string;
}

/** KERIpy's `KeyStateRecord`, minus the first-seen `dt` the generator drops as non-deterministic. */
interface KeyStateRecord {
  i: string;
  s: string;
  d: string;
  kt: Threshold;
  k: string[];
  nt: Threshold;
  n: string[];
  bt: string;
  b: string[];
  c: string[];
  di: string;
  ee: { s: string; d: string };
}

interface Log {
  keripy: string;
  name: string;
  version: string;
  controllers: Key[];
  backers: Key[];
  events: Case[];
  state: KeyStateRecord;
}

/** The wire fields the constructors take their arguments from. `ixn` carries none of them. */
type Establishment = {
  k: string[];
  kt: Threshold;
  n: string[];
  nt: Threshold;
  bt: string;
  b?: string[];
  br?: string[];
  ba?: string[];
  c?: string[];
  di?: string;
};

const FIXTURES = new URL("../fixtures/events/", import.meta.url);

/** One file per log, one directory per KERIpy version, so a new version is a directory to drop in. */
function load(): Log[] {
  const logs: Log[] = [];

  for (const version of readdirSync(FIXTURES).sort()) {
    const directory = new URL(`${version}/`, FIXTURES);
    for (const file of readdirSync(directory).sort()) {
      if (file.endsWith(".json")) {
        logs.push(JSON.parse(readFileSync(new URL(file, directory), "utf8")));
      }
    }
  }

  if (logs.length === 0) {
    throw new Error(`No event vectors under ${FIXTURES.pathname} — run scripts/generate-event-vectors.py`);
  }

  return logs;
}

function message(entry: Case): string {
  return entry.raw + entry.attachments;
}

function indexOf(signature: string): number {
  return decodePrimitive(indexedSignatures, signature).index;
}

function parsed(entry: Case): KeriMessage {
  const parsedMessage = received.get(entry);
  assert.ok(parsedMessage, `${entry.name} has no message`);
  return parsedMessage;
}

/** Also checks the log's own claim: the seed has to derive the public key listed beside it. */
function signerFor(key: Key): Signer {
  const raw = Uint8Array.from(Buffer.from(key.seed, "hex"));

  for (const signer of [ed25519Signer(raw), ed25519Signer(raw, { nonTransferable: true })]) {
    if (signer.publicKey === key.public) {
      return signer;
    }
  }

  return assert.fail(`the seed listed for ${key.public} derives neither form of that key`);
}

/**
 * Which keys signed, read off the indices the attached signatures carry. The fixture records no
 * signer list of its own — a 2-of-3 signed by keys 0 and 2 says so in its attachments.
 */
function signers(entry: Case, keys: string[], available: ReadonlyMap<string, Signer>): Signer[] {
  const event = parsed(entry);
  assert.ok(event.kind === "key-event", `${entry.name} is not a key event`);

  return event.signatures.map((sig) => {
    const key = keys[indexOf(sig)];
    const signer = available.get(key);
    assert.ok(signer, `${entry.name} is signed by ${key}, which the log declares no seed for`);
    return signer;
  });
}

/**
 * Which backers receipted, read off the same wire the controller indices come from. A couple names
 * its signer by prefix and an indexed signature by position, so both resolve against `backers`.
 */
function receiptors(entry: Case, backers: string[], available: ReadonlyMap<string, Signer>): Signer[] {
  const wire = parsed(entry);
  const keys =
    wire.kind === "key-event" || wire.kind === "receipt"
      ? [
          ...wire.witnessSignatures.map((sig) => backers[indexOf(sig)]),
          ...("couples" in wire ? wire.couples.map((couple) => couple.publicKey) : []),
        ]
      : [];

  return keys.map((key) => {
    const signer = available.get(key);
    assert.ok(signer, `${entry.name} is receipted by ${key}, which the log declares no seed for`);
    return signer;
  });
}

function build(entry: Case, state: KeyState | null): KeyEventMessage {
  const sad = entry.sad as unknown as Establishment;
  const version = entry.raw.startsWith('{"v":"KERI10') ? 1 : 2;

  const inception = {
    signingKeys: sad.k,
    signingThreshold: sad.kt,
    nextKeyDigests: sad.n,
    nextThreshold: sad.nt,
    backers: sad.b,
    backerThreshold: Number.parseInt(sad.bt, 16),
    configTraits: sad.c,
  };

  const rotation = {
    signingKeys: sad.k,
    signingThreshold: sad.kt,
    nextKeyDigests: sad.n,
    nextThreshold: sad.nt,
    removeBackers: sad.br,
    addBackers: sad.ba,
    backerThreshold: Number.parseInt(sad.bt, 16),
  };

  switch (entry.sad.t) {
    case "icp":
      return createInception(version, inception);
    case "dip":
      return createDelegatedInception(version, { ...inception, delegator: sad.di as string });
    case "ixn": {
      const data = (entry.sad as { a?: Record<string, unknown>[] }).a ?? [];
      return createInteraction(version, state as KeyState, { data });
    }
    case "rot":
      return createRotation(version, state as KeyState, rotation);
    case "drt":
      return createDelegatedRotation(version, state as KeyState, rotation);
    default:
      throw new Error(`Unhandled event type ${entry.sad.t}`);
  }
}

/** `vn`, `f` and `et` have no keri-js counterpart; `ee.br`/`ee.ba` are folded into `backers`. */
function expectedState(state: KeyStateRecord): KeyState {
  return {
    identifier: state.i,
    signingThreshold: state.kt,
    signingKeys: state.k,
    nextThreshold: state.nt,
    nextKeyDigests: state.n,
    backerThreshold: state.bt,
    backers: state.b,
    configTraits: state.c,
    // KERIpy writes "" for an undelegated AID; keri-js leaves the key present and undefined.
    delegator: state.di || undefined,
    lastEvent: { i: state.i, s: state.s, d: state.d },
    lastEstablishment: { i: state.i, s: state.ee.s, d: state.ee.d },
  };
}

/**
 * The delegator's event that commits to `message`, found by the seal it carries. Derived rather
 * than read out of the fixture's own `SealSourceCouple`, which would assert nothing.
 */
function anchoringEvent(message: KeyEventMessage, delegator: KeyEventLog): KeyEventMessage {
  const { i, s, d } = message.body;
  const anchoring = delegator.events.find((event) =>
    event.body.a.some((candidate) => candidate.i === i && candidate.s === s && candidate.d === d),
  );

  assert.ok(anchoring, `no event in ${delegator.state.identifier} anchors ${message.body.t} ${message.body.d}`);
  return anchoring;
}

/**
 * Each event is built from the state its own identifier's predecessors settled, so one failure
 * blocks the rest of that identifier — they report that instead of a stale diff. A delegated log
 * carries two identifiers, and a broken delegate must not be reported as a diff on the delegator.
 *
 * A backered event is receipted the way the protocol does it: every backer the fixture says signed
 * issues a receipt, and the receipts are folded back onto the event. Nothing fabricates a witness
 * signature directly, because nothing in KERI does.
 */
function rebuild(log: Log) {
  const available = new Map([...log.controllers, ...log.backers].map((key) => [key.public, signerFor(key)]));

  const results: { entry: Case; message?: KeriMessage; error?: unknown }[] = [];
  const logs = new Map<string, KeyEventLog>();
  const blocked = new Map<string, string>();
  const built = new Map<string, { message: KeyEventMessage; backers: string[] }>();

  for (const entry of log.events) {
    const identifier = entry.sad.i as string;
    const stalled = blocked.get(identifier);
    if (stalled) {
      results.push({ entry, error: new Error(`not reached: ${stalled} failed earlier in the KEL`) });
      continue;
    }

    try {
      const events = logs.get(identifier) ?? KeyEventLog.empty();
      const state = events.events.length > 0 ? events.state : null;

      // A receipt is not a KEL event, so it is rebuilt from the event it receipts and never appended.
      if (entry.sad.t === "rct") {
        const target = built.get(entry.sad.d as string);
        assert.ok(target, `${entry.name} receipts ${entry.sad.d}, which the log does not carry`);
        const { backers } = target;
        // Whether a backer receipted as a witness or in the generic form is a caller's choice in
        // both implementations — `Hab.witness` against `Hab.receipt` — so it is read off the wire,
        // the same way which keys signed is.
        const wire = parsed(entry);
        const asWitness = (wire.kind === "receipt" || wire.kind === "key-event") && wire.witnessSignatures.length > 0;
        results.push({
          entry,
          message: KeyEvent.receipt(target.message, {
            signers: receiptors(entry, backers, available),
            backers: asWitness ? backers : [],
          }),
        });
        continue;
      }

      const keys = (entry.sad as unknown as Establishment).k ?? (state as KeyState).signingKeys;
      let message = sign(build(entry, state), {
        signers: signers(entry, keys, available),
        state: state ?? undefined,
      });

      let delegator: KeyEventLog | undefined;
      if (message.body.t === "dip" || message.body.t === "drt") {
        const delegatorAid = message.body.t === "dip" ? (entry.sad.di as string) : (state as KeyState).delegator;
        delegator = logs.get(delegatorAid as string);
        assert.ok(delegator, `${entry.name} is delegated by ${delegatorAid}, which the log does not carry`);
        message = KeyEvent.attachSourceSeal(message, anchoringEvent(message, delegator));
      }

      const backers = KeyEvent.backersFor(message, state);
      const witnesses = receiptors(entry, backers, available);
      if (witnesses.length > 0) {
        message = KeyEvent.applyReceipt(message, KeyEvent.receipt(message, { signers: witnesses, backers }), backers);
      }

      // `append` verifies the signatures — controller and witness both — and, for a delegated
      // event, the anchor, so the chain also checks that what we built parses back.
      logs.set(identifier, events.append(message, { delegator }));
      built.set(message.body.d, { message, backers });
      results.push({ entry, message });
    } catch (error) {
      blocked.set(identifier, entry.name);
      results.push({ entry, error });
    }
  }

  return results;
}

function serialize(message: KeriMessage): string {
  return decodeUtf8(message.raw) + encodeAttachments(message);
}

const logs = load();
const byVersion = Map.groupBy(logs, (log) => log.keripy);

/** Read beforehand, since the tests are declared synchronously */
const received = new Map<Case, KeriMessage>();
for (const entry of logs.flatMap((log) => log.events)) {
  for await (const read of parse(message(entry))) {
    received.set(entry, read);
  }
}

describe(path.parse(import.meta.url).base, () => {
  for (const [keripy, logs] of byVersion) {
    describe(`keripy ${keripy}`, () => {
      for (const log of logs) {
        describe(log.name, () => {
          const rebuilt = rebuild(log);
          const stream = log.events.map(message).join("");
          const writable = log.events.map((entry) => entry.raw + entry.attachments).join("");

          for (const entry of log.events) {
            test(`reads ${entry.name}`, async () => {
              const messages = await Array.fromAsync(parse(message(entry)));

              assert.strictEqual(messages.length, 1);
              assert.notEqual(messages[0].kind, "unknown");
              assert.deepStrictEqual(messages[0].body, entry.sad);
            });
          }

          for (const { entry, message, error } of rebuilt) {
            test(`writes ${entry.name}`, () => {
              if (error || !message) {
                throw error;
              }

              // Bodies first: a field-level diff names the culprit where two 400-character JSON
              // strings do not. The byte comparison is the real claim — it also pins field order.
              assert.deepStrictEqual(message.body, entry.sad, "event body");
              assert.strictEqual(decodeUtf8(message.raw), entry.raw, "serialized body");
              assert.strictEqual(encodeAttachments(message), entry.attachments, "attachments");
            });
          }

          test("rebuilds the same KEL from the same seeds", () => {
            const failed = rebuilt.find(({ error }) => error);
            if (failed) {
              throw failed.error;
            }

            const written = rebuilt.map(({ message }) => serialize(message as KeriMessage)).join("");
            assert.ok(written === writable, streamDifference(written, writable));
          });

          // Against KERIpy's own bytes on both sides, so it holds whether or not the rebuild works:
          // a couple naming a backer has to promote to the very signature the event already carries.
          for (const entry of log.events.filter((candidate) => candidate.sad.t === "rct")) {
            test(`applies ${entry.name} to the event it receipts`, async () => {
              const target = log.events.find(
                (candidate) => candidate.sad.t !== "rct" && candidate.sad.d === entry.sad.d,
              );
              assert.ok(target, `${entry.name} receipts ${entry.sad.d}, which the log does not carry`);

              const receipt = parsed(entry);
              const event = parsed(target);
              assert.ok(receipt.kind === "receipt" && event.kind === "key-event");

              const backers = KeyEvent.backersFor(event, null);
              const applied = KeyEvent.applyReceipt({ ...event, witnessSignatures: [] }, receipt, backers);

              assert.ok(applied.witnessSignatures.length > 0, "no witness signature came out of the receipt");
              for (const sig of applied.witnessSignatures) {
                assert.ok(
                  event.witnessSignatures.includes(sig),
                  `${sig} is not one of the witness signatures ${target.name} carries`,
                );
              }
            });
          }

          // No `allowPartiallyWitnessed` here: the fixture carries KERIpy's own witness signatures,
          // so a backered log has to clear its own backer threshold to settle.
          test("settles the same key state", async () => {
            const parsed = await KeyEventLog.parse(stream);

            assert.deepStrictEqual(parsed.state, expectedState(log.state));
          });
        });
      }
    });
  }
});
