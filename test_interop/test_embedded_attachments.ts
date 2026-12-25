import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import test, { describe } from "node:test";
import { fileURLToPath } from "node:url";
import { decodeUtf8, encodeUtf8 } from "../src/cesr/main.ts";
import { encode, encodeEvent, type KeriMessage } from "../src/events/main.ts";
import { AID, bodies, indexedSig, readOne, SAID } from "../test_utils/samples.ts";

/**
 * What KERIpy's own parser makes of an exchange with a signed message embedded in it. An embed that
 * carries enough signatures is a group too large for its small count code. KERIpy 1.3 reads that only
 * in the `-0L` form and 2.x only in the `--L` form.
 */

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

interface Parsed {
  events: { said: string; signers: string[]; couples: number; pathed: { size: number; start: string }[] }[];
  left: number;
  errors: string[];
}

function hasUv(): boolean {
  return spawnSync("uv", ["--version"]).status === 0;
}

type Release = "1.3.6" | "2.1.0.dev3";

/** KERIpy 2.x reads CESR 2 unless it is told that the stream is version 1. */
function command(release: Release): [string, string[]] {
  const script = join(ROOT, "test_interop/parse_stream.py");
  return release === "1.3.6"
    ? [join(ROOT, ".venv/bin/python"), ["-I", "-W", "ignore", script]]
    : [
        "uv",
        [
          "run",
          "--no-project",
          "--python",
          "3.14",
          "--with",
          `keri==${release}`,
          "python",
          "-I",
          "-W",
          "ignore",
          script,
          "1",
        ],
      ];
}

function parseWithKeripy(release: Release, stream: Uint8Array): Promise<Parsed> {
  return new Promise((resolve, reject) => {
    const [file, args] = command(release);
    const child = spawn(file, args);
    const out: Buffer[] = [];
    const err: Buffer[] = [];

    child.stdout.on("data", (chunk) => out.push(chunk));
    child.stderr.on("data", (chunk) => err.push(chunk));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`KERIpy exited with ${code}: ${Buffer.concat(err).toString()}`));
        return;
      }
      resolve(JSON.parse(Buffer.concat(out).toString()));
    });
    child.stdin.end(stream);
  });
}

async function exchangeWithEmbed(signatures: number): Promise<Uint8Array> {
  const embedded = {
    ...(await readOne(bodies().ixn)),
    signatures: Array.from({ length: signatures }, (_, index) => indexedSig(index % 64, "D")),
    witnessSignatures: [],
    sourceSeals: [],
  };

  const body = encodeEvent({ ...bodies().exn, d: "", e: { evt: JSON.parse(decodeUtf8(embedded.raw)) } });
  const exchange = {
    ...(await readOne(body)),
    endorsements: [{ identifier: AID, establishment: { sequence: 0, digest: SAID }, signatures: [indexedSig(0)] }],
    nonTransferableSignatures: [],
    embeds: { evt: embedded },
  } as KeriMessage;

  return encode([exchange]);
}

/** The large form of a group that counts quadlets, in the other prefix */
function toKeripy2(stream: Uint8Array): Uint8Array {
  return encodeUtf8(decodeUtf8(stream).replace("-0L", "--L"));
}

test("KERIpy 1.3.6 reads an exchange with a small embedded message", async () => {
  const stream = await exchangeWithEmbed(3);
  assert.ok(decodeUtf8(stream).includes("-L"));

  const parsed = await parseWithKeripy("1.3.6", stream);

  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.left, 0);
  assert.equal(parsed.events.length, 1);
  assert.deepEqual(parsed.events[0].signers, [AID]);
  // The path, the attachment group, the counter of the signatures and the signatures themselves.
  assert.deepEqual(parsed.events[0].pathed, [{ start: "5AACAA-e-evt", size: 12 + 4 + 4 + 3 * 88 }]);
});

test("KERIpy 1.3.6 reads the -0L form of a large embedded message", async () => {
  const stream = await exchangeWithEmbed(250);
  assert.ok(decodeUtf8(stream).includes("-0L"));

  const parsed = await parseWithKeripy("1.3.6", stream);

  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.left, 0);
  assert.equal(parsed.events.length, 1);
  assert.deepEqual(parsed.events[0].signers, [AID]);
  assert.deepEqual(parsed.events[0].pathed, [{ start: "5AACAA-e-evt", size: 12 + 4 + 250 * 88 }]);
});

test("KERIpy 1.3.6 does not read the --L form", async () => {
  const parsed = await parseWithKeripy("1.3.6", toKeripy2(await exchangeWithEmbed(250)));

  assert.deepEqual(parsed.events, []);
  assert.equal(parsed.errors.length, 1);
  assert.match(parsed.errors[0], /Unsupported code =--LAA/);
});

// The two releases cannot be written for at the same time, so these pin which side reads what.
// A large group is written as `-0L`, which is what the stable release reads.
describe("KERIpy 2.1.0.dev3", { skip: hasUv() ? false : "uv is not installed" }, () => {
  test("reads a small embedded message of version 1", async () => {
    const parsed = await parseWithKeripy("2.1.0.dev3", await exchangeWithEmbed(3));

    assert.deepEqual(parsed.errors, []);
    assert.equal(parsed.left, 0);
    assert.equal(parsed.events.length, 1);
    assert.deepEqual(parsed.events[0].signers, [AID]);
  });

  test("reads the --L form of a large embedded message", async () => {
    const parsed = await parseWithKeripy("2.1.0.dev3", toKeripy2(await exchangeWithEmbed(250)));

    assert.deepEqual(parsed.errors, []);
    assert.equal(parsed.left, 0);
    assert.equal(parsed.events.length, 1);
    assert.deepEqual(parsed.events[0].signers, [AID]);
  });

  test("does not read the -0L form", async () => {
    const parsed = await parseWithKeripy("2.1.0.dev3", await exchangeWithEmbed(250));

    assert.deepEqual(parsed.events, []);
    assert.notDeepEqual(parsed.errors, []);
  });
});
