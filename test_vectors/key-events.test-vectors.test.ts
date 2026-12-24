import assert from "node:assert";
import { Buffer } from "node:buffer";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test, { describe } from "node:test";
import { decodePrimitive, decodeUtf8, indexedSignatures } from "../src/cesr/main.ts";
import { digestCode } from "../src/keys/main.ts";
import {
  createReceipt,
  type EventSeal,
  ed25519Signer,
  encodeAttachments,
  incept,
  type KeriMessage,
  type KeyEventLog,
  type KeyEventMessage,
  type KeyState,
  type PendingEvent,
  parse,
  propose,
  type Signer,
  type Threshold,
  verify,
} from "../src/main.ts";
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
  kt: string | string[];
  k: string[];
  nt: string | string[];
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
  kt: string | string[];
  n: string[];
  nt: string | string[];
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
function signers(entry: Case, keys: readonly string[], available: ReadonlyMap<string, Signer>): Signer[] {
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
function receiptors(entry: Case, backers: readonly string[], available: ReadonlyMap<string, Signer>): Signer[] {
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

/** KERI writes a count in hex: ten is "a" */
function threshold(value: string | string[]): Threshold {
  return typeof value === "string" ? Number.parseInt(value, 16) : value;
}

function seal(anchor: Record<string, unknown>): EventSeal {
  const { i, s, d, ...rest } = anchor;
  if (typeof i !== "string" || typeof s !== "string" || typeof d !== "string" || Object.keys(rest).length > 0) {
    throw new Unwritable("it anchors data that is not a seal");
  }
  return { identifier: i, sequence: Number.parseInt(s, 16), digest: d };
}

/** What the API makes on purpose not to: KERIpy's own message continues the log, and is not compared. */
class Unwritable extends Error {}

/** The event, made with the API, before it is signed */
function build(entry: Case, current: KeyEventLog | null): PendingEvent {
  const sad = entry.sad as unknown as Establishment & { i: string; a?: Record<string, unknown>[] };
  const version = entry.raw.startsWith('{"v":"KERI10') ? 1 : 2;

  const traits = sad.c ?? [];
  if (traits.some((trait) => trait !== "EO" && trait !== "DND")) {
    throw new Unwritable("the API has no other traits than EO and DND");
  }
  if (traits.length > 0 && entry.sad.t !== "icp" && entry.sad.t !== "dip") {
    throw new Unwritable("the API takes traits only at inception");
  }
  if (!current && digestCode(sad.i) !== "E") {
    throw new Unwritable("the API makes SAIDs with Blake3 only");
  }
  if (current && current.state.version !== version) {
    throw new Unwritable("the API does not change the version of a log");
  }

  const keys = { keys: sad.k, threshold: threshold(sad.kt), next: sad.n, nextThreshold: threshold(sad.nt) };

  switch (entry.sad.t) {
    case "icp":
    case "dip":
      return incept({
        version,
        ...keys,
        witnesses: sad.b,
        witnessThreshold: Number.parseInt(sad.bt, 16),
        delegator: sad.di,
        establishmentOnly: traits.includes("EO"),
        doNotDelegate: traits.includes("DND"),
      });
    case "ixn":
      assert.ok(current, `${entry.name} has no log to follow`);
      return current.interact({ anchors: (sad.a ?? []).map(seal) });
    case "rot":
    case "drt": {
      assert.ok(current, `${entry.name} has no log to follow`);
      const removed = sad.br ?? [];
      const witnesses = current.state.witnesses.filter((witness) => !removed.includes(witness)).concat(sad.ba ?? []);
      return current.rotate({ ...keys, witnesses, witnessThreshold: Number.parseInt(sad.bt, 16) });
    }
    default:
      throw new Error(`Unhandled event type ${entry.sad.t}`);
  }
}

/** `vn`, `f` and `et` have no keri-js counterpart; `ee.br`/`ee.ba` are folded into `witnesses`. */
function expectedState(state: KeyStateRecord, version: 1 | 2): KeyState {
  return {
    identifier: state.i,
    version,
    sequence: Number.parseInt(state.s, 16),
    digest: state.d,
    keys: state.k,
    threshold: threshold(state.kt),
    next: state.n,
    nextThreshold: threshold(state.nt),
    witnesses: state.b,
    witnessThreshold: Number.parseInt(state.bt, 16),
    delegator: state.di || null,
    establishmentOnly: state.c.includes("EO"),
    doNotDelegate: state.c.includes("DND"),
  };
}

interface Rebuilt {
  entry: Case;
  message?: KeriMessage;
  /** Why the API does not make it, when it does not */
  unwritable?: string;
  error?: unknown;
}

/**
 * Each event is made from the log its predecessors settled, so one failure blocks the rest of that
 * identifier — they report that instead of a stale diff. A delegated log carries two identifiers, and a
 * broken delegate must not be reported as a diff on the delegator.
 *
 * Which keys signed and which backers receipted is read off the wire, since the fixture records it
 * nowhere else. Every backer that receipted signs a receipt, and the receipt is added to the event, as
 * KERI does it.
 */
function rebuild(log: Log): Rebuilt[] {
  const available = new Map([...log.controllers, ...log.backers].map((key) => [key.public, signerFor(key)]));

  const results: Rebuilt[] = [];
  const logs = new Map<string, KeyEventLog>();
  const blocked = new Map<string, string>();
  const built = new Map<string, PendingEvent>();

  for (const entry of log.events) {
    const identifier = entry.sad.i as string;
    const stalled = blocked.get(identifier);
    if (stalled) {
      results.push({ entry, error: new Error(`not reached: ${stalled} failed earlier in the KEL`) });
      continue;
    }

    try {
      const current = logs.get(identifier) ?? null;

      // A receipt is not a KEL event, so it is made from the event it receipts and never committed.
      if (entry.sad.t === "rct") {
        const target = built.get(entry.sad.d as string);
        assert.ok(target, `${entry.name} receipts ${entry.sad.d}, which the log does not carry`);
        const wire = parsed(entry);
        assert.ok(wire.kind === "receipt");
        if (wire.witnessSignatures.length > 0 || wire.couples.length !== 1) {
          results.push({ entry, message: wire, unwritable: "the API makes a receipt of one couple" });
        } else {
          const [witness] = receiptors(entry, target.state.witnesses, available);
          results.push({ entry, message: createReceipt(target, witness.sign(target.raw)) });
        }
        continue;
      }

      let pending: PendingEvent;
      let unwritable: string | undefined;
      try {
        pending = build(entry, current);
        for (const signer of signers(entry, pending.state.keys, available)) {
          pending = pending.addSignature(signer.sign(pending.raw));
        }
        for (const witness of receiptors(entry, pending.state.witnesses, available)) {
          pending = pending.addReceipt(createReceipt(pending, witness.sign(pending.raw)));
        }
      } catch (error) {
        if (!(error instanceof Unwritable)) {
          throw error;
        }
        unwritable = error.message;
        pending = propose(parsed(entry) as KeyEventMessage, current);
      }

      const delegator = pending.state.delegator;
      if (pending.missing.anchor !== null && delegator) {
        const anchoring = logs.get(delegator);
        assert.ok(anchoring, `${entry.name} is delegated by ${delegator}, which the log does not carry`);
        pending = pending.addAnchor(anchoring);
      }

      // `commit` throws unless every signature, receipt and anchor is there and verifies.
      logs.set(identifier, pending.commit());
      built.set(pending.seal.digest, pending);
      results.push({ entry, message: pending.message, unwritable });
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

          for (const { entry, message, unwritable, error } of rebuilt) {
            test(`writes ${entry.name}`, { skip: unwritable }, () => {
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

              const applied = propose({ ...event, witnessSignatures: [] }).addReceipt(receipt).message;

              assert.ok(applied.witnessSignatures.length > 0, "no witness signature came out of the receipt");
              for (const sig of applied.witnessSignatures) {
                assert.ok(
                  event.witnessSignatures.includes(sig),
                  `${sig} is not one of the witness signatures ${target.name} carries`,
                );
              }
            });
          }

          // The fixture carries KERIpy's own witness signatures, so a backered log has to clear its own
          // backer threshold to settle.
          test("settles the same key state", async () => {
            const result = await verify([stream]);

            assert.deepStrictEqual(result.problems, []);
            const version = log.version.endsWith("2.0") ? 2 : 1;
            assert.deepStrictEqual(result.logs.get(log.state.i)?.state, expectedState(log.state, version));
          });
        });
      }
    });
  }
});
