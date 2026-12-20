import assert from "node:assert";
import { Buffer } from "node:buffer";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test, { describe } from "node:test";
import { decodePrimitive, decodeUtf8, indexedSignatures } from "../src/cesr/main.ts";
import {
  createRegistry,
  type EventSeal,
  ed25519Signer,
  encodeAttachments,
  incept,
  type KeriMessage,
  type KeyEventLog,
  type PendingEvent,
  parse,
  type Signer,
  verify,
} from "../src/main.ts";
import { streamDifference } from "../test_utils/stream-difference.ts";

interface Key {
  seed: string;
  public: string;
}

interface Case {
  name: string;
  sad: Record<string, unknown> & { t?: string };
  raw: string;
  attachments: string;
}

interface Log {
  keripy: string;
  name: string;
  version: string;
  controllers: Key[];
  events: Case[];
  states: Record<string, { s: string; d: string }>;
}

const FIXTURES = new URL("../fixtures/credentials/", import.meta.url);

/** The recorded events, and beside them the stream a `kli vc export --full` of the same log emits. */
interface Fixture {
  log: Log;
  stream: string;
}

function load(): Fixture[] {
  const fixtures: Fixture[] = [];

  for (const version of readdirSync(FIXTURES).sort()) {
    const directory = new URL(`${version}/`, FIXTURES);
    for (const file of readdirSync(directory).sort()) {
      if (file.endsWith(".json")) {
        const log: Log = JSON.parse(readFileSync(new URL(file, directory), "utf8"));
        fixtures.push({ log, stream: readFileSync(new URL(`${log.name}.cesr`, directory), "utf8") });
      }
    }
  }

  if (fixtures.length === 0) {
    throw new Error(`No credential vectors under ${FIXTURES.pathname} — run scripts/generate-credential-vectors.py`);
  }

  return fixtures;
}

function message(entry: Case): string {
  return entry.raw + entry.attachments;
}

function signerFor(key: Key): Signer {
  const raw = Uint8Array.from(Buffer.from(key.seed, "hex"));

  for (const signer of [ed25519Signer(raw), ed25519Signer(raw, { nonTransferable: true })]) {
    if (signer.publicKey === key.public) {
      return signer;
    }
  }

  return assert.fail(`the seed listed for ${key.public} derives neither form of that key`);
}

/** Which keys signed, read off the indices the attached signatures carry. */
function signers(entry: Case, keys: string[], available: ReadonlyMap<string, Signer>): Signer[] {
  const event = received.get(entry);
  assert.ok(event?.kind === "key-event", `${entry.name} is not a key event`);

  return event.signatures.map((sig) => {
    const key = keys[decodePrimitive(indexedSignatures, sig).index];
    const signer = available.get(key);
    assert.ok(signer, `${entry.name} is signed by ${key}, which the log declares no seed for`);
    return signer;
  });
}

function seal(anchor: Record<string, unknown>): EventSeal {
  return {
    identifier: anchor.i as string,
    sequence: Number.parseInt(anchor.s as string, 16),
    digest: anchor.d as string,
  };
}

interface Rebuilt {
  entry: Case;
  message?: KeriMessage;
  /** Why the API does not make it, when it does not */
  unwritable?: string;
  error?: unknown;
}

const MICROSECONDS = "KERIpy writes the time in microseconds, and a Date has milliseconds";

/** The key events and registries with the API. An issuance and a credential are KERIpy's own. */
function rebuild(log: Log): Rebuilt[] {
  const available = new Map(log.controllers.map((key) => [key.public, signerFor(key)]));
  const logs = new Map<string, KeyEventLog>();

  return log.events.map((entry) => {
    const sad = entry.sad;
    const sign = (event: PendingEvent) => {
      const signed = signers(entry, event.state.keys, available).reduce(
        (pending, signer) => pending.addSignature(signer.sign(pending.raw)),
        event,
      );
      const committed = signed.commit();
      logs.set(committed.identifier, committed);
      return signed.message;
    };

    try {
      switch (sad.t) {
        case "icp":
          return {
            entry,
            message: sign(
              incept({
                keys: sad.k as string[],
                threshold: Number.parseInt(sad.kt as string, 16),
                next: sad.n as string[],
                nextThreshold: Number.parseInt(sad.nt as string, 16),
              }),
            ),
          };
        case "ixn": {
          const issuer = logs.get(sad.i as string);
          assert.ok(issuer, `${entry.name} extends ${String(sad.i)}, which has no inception yet`);
          return { entry, message: sign(issuer.interact({ anchors: (sad.a as Record<string, unknown>[]).map(seal) })) };
        }
        case "vcp": {
          const issuer = logs.get(sad.ii as string);
          assert.ok(issuer, `${entry.name} is anchored in ${String(sad.ii)}, which has no KEL yet`);
          const registry = createRegistry({ issuer: issuer.identifier, nonce: sad.n as string });
          return { entry, message: registry.addAnchor(issuer).commit().messages[0] };
        }
        default:
          return { entry, message: received.get(entry), unwritable: MICROSECONDS };
      }
    } catch (error) {
      return { entry, error };
    }
  });
}

/**
 * keripy pipelines a message's attachments but not a credential's proof: `messagize` opens an
 * attachment group, `keri.app.signing.serialize` writes the seal bare. keri-js always pipelines,
 * which is valid CESR and what keripy's own parser accepts, so for an ACDC the byte claim is over
 * the groups inside the wrapper rather than the wrapper itself.
 */
function attachmentsOf(entry: Case, message: KeriMessage): string {
  const text = encodeAttachments(message);
  return isCredential(entry) ? text.slice(4) : text;
}

function isCredential(entry: Case): boolean {
  return String(entry.sad.v).startsWith("ACDC");
}

function serialize(entry: Case, message: KeriMessage): string {
  return decodeUtf8(message.raw) + attachmentsOf(entry, message);
}

const fixtures = load();
const byVersion = Map.groupBy(fixtures, (fixture) => fixture.log.keripy);

/** Read beforehand, since the tests are declared synchronously */
const received = new Map<Case, KeriMessage>();
for (const entry of fixtures.flatMap(({ log }) => log.events)) {
  for await (const read of parse(message(entry))) {
    received.set(entry, read);
  }
}

describe(path.parse(import.meta.url).base, () => {
  for (const [keripy, fixtures] of byVersion) {
    describe(`keripy ${keripy}`, () => {
      for (const { log, stream } of fixtures) {
        describe(log.name, () => {
          const rebuilt = rebuild(log);

          for (const entry of log.events) {
            test(`reads ${entry.name}`, async () => {
              const messages = await Array.fromAsync(parse(message(entry)));

              assert.strictEqual(messages.length, 1);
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
              assert.strictEqual(attachmentsOf(entry, message), entry.attachments, "attachments");
            });
          }

          // The two files are one fixture, so a stale pair is a failure rather than a puzzle.
          test("exports the events it records", () => {
            const recorded = log.events.map(message).join("");
            assert.ok(recorded === stream, streamDifference(recorded, stream));
          });

          test("rebuilds the same stream from the same seeds", () => {
            const failed = rebuilt.find(({ error }) => error);
            if (failed) {
              throw failed.error;
            }

            const written = rebuilt.map(({ entry, message }) => serialize(entry, message as KeriMessage)).join("");
            assert.ok(written === stream, streamDifference(written, stream));
          });

          test("settles the same key state", async () => {
            const { logs } = await verify([stream]);

            for (const [identifier, expected] of Object.entries(log.states)) {
              const settled = logs.get(identifier);
              assert.strictEqual(settled?.state.sequence, Number.parseInt(expected.s, 16), identifier);
              assert.strictEqual(settled?.messages.at(-1)?.body.d, expected.d, identifier);
            }
          });

          // The claim the whole fixture exists to make: KERIpy's own bytes, read end to end, give issued
          // credentials, and the edge of one names the other.
          test("verifies the chain KERIpy issued", async () => {
            const result = await verify([stream]);

            assert.deepStrictEqual(result.problems, []);
            assert.strictEqual(result.issuances.size, 2);

            for (const issuance of result.issuances.values()) {
              assert.strictEqual(issuance.status, "issued");
            }

            const chained = [...result.issuances.values()].find(({ credential }) => "qvi" in credential.edges);
            assert.ok(chained, "no credential in the fixture carries an edge");
            assert.strictEqual(result.issuances.get(chained.credential.edges.qvi)?.status, "issued");
          });
        });
      }
    });
  }
});
