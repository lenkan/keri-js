import assert from "node:assert";
import { Buffer } from "node:buffer";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import test, { describe } from "node:test";
import { decodePrimitive, decodeUtf8, indexedSignatures } from "../src/cesr/main.ts";
import {
  createCredential,
  createRegistry,
  type EventSeal,
  ed25519Signer,
  encodeAttachments,
  type Issuance,
  incept,
  issue,
  type KeriMessage,
  type KeyEventLog,
  type PendingEvent,
  parse,
  type Registry,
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
function signers(entry: Case, keys: readonly string[], available: ReadonlyMap<string, Signer>): Signer[] {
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
    kind: "event",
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

/** The credential that KERIpy issued, made with the API */
function issueOf(log: Log, iss: Case, registry: Registry, issuer: KeyEventLog): Issuance {
  const acdc = log.events.find((entry) => isCredential(entry) && entry.sad.d === iss.sad.i);
  assert.ok(acdc, `${iss.name} issues ${String(iss.sad.i)}, which the log does not carry`);

  const { d, i, dt, ...claims } = acdc.sad.a as Record<string, unknown>;
  const credential = createCredential({
    registry,
    schema: acdc.sad.s as string,
    issuee: i as string | undefined,
    claims,
    edges: acdc.sad.e as Record<string, unknown> | undefined,
    rules: acdc.sad.r as Record<string, unknown> | undefined,
    timestamp: new Date(dt as string),
  });

  return issue(credential, { timestamp: new Date(iss.sad.dt as string) })
    .addAnchor(issuer)
    .commit();
}

/** Every event and credential, with the API */
function rebuild(log: Log): Rebuilt[] {
  const available = new Map(log.controllers.map((key) => [key.public, signerFor(key)]));
  const logs = new Map<string, KeyEventLog>();
  const registries = new Map<string, Registry>();
  const issuances = new Map<string, Issuance>();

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
          const registry = createRegistry({ issuer, nonce: sad.n as string })
            .addAnchor(issuer)
            .commit();
          registries.set(registry.identifier, registry);
          return { entry, message: registry.messages[0] };
        }
        case "iss": {
          const registry = registries.get(sad.ri as string);
          assert.ok(registry, `${entry.name} is in ${String(sad.ri)}, which has no inception yet`);
          const issuer = logs.get(registry.issuer);
          assert.ok(issuer, `${entry.name} is anchored in ${registry.issuer}, which has no KEL yet`);
          const issuance = issueOf(log, entry, registry, issuer);
          issuances.set(issuance.credential.said, issuance);
          return { entry, message: issuance.messages[1] };
        }
        default: {
          const issuance = issuances.get(sad.d as string);
          assert.ok(issuance, `${entry.name} has no issuance before it`);
          return { entry, message: issuance.messages[0] };
        }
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

      describe("a credential without a registry or rules", () => {
        const bare = readFileSync(new URL(`keri-${keripy}/without-registry.cesr`, FIXTURES), "utf8");

        test("reads as a credential", async () => {
          const [credential] = await Array.fromAsync(parse(bare));

          assert.strictEqual(credential.kind, "credential");
          assert.ok(!("ri" in credential.body));
          assert.ok(!("r" in credential.body));
        });

        test("verifies no issuance, and says why", async () => {
          const result = await verify([bare]);

          assert.strictEqual(result.issuances.size, 0);
          assert.match(result.problems[0].detail, /has no registry/);
        });
      });
    });
  }
});
