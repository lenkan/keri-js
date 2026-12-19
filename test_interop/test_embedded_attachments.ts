import assert from "node:assert";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { decodeUtf8 } from "../src/cesr/main.ts";
import { encode, encodeEvent, type KeriMessage } from "../src/events/main.ts";
import { AID, bodies, indexedSig, messageOf, SAID } from "../test_utils/samples.ts";

/**
 * What KERIpy's own parser makes of an exchange with a signed message embedded in it. An embed that
 * carries enough signatures is a group too large for its small count code, which KERIpy 1.x reads
 * only in the `-0L` form.
 */

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

interface Parsed {
  events: { said: string; signers: string[]; couples: number; pathed: { size: number; start: string }[] }[];
  left: number;
  errors: string[];
}

function parseWithKeripy(stream: Uint8Array): Promise<Parsed> {
  return new Promise((resolve, reject) => {
    const child = spawn(join(ROOT, ".venv/bin/python"), [
      "-I",
      "-W",
      "ignore",
      join(ROOT, "test_interop/parse_stream.py"),
    ]);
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

function exchangeWithEmbed(signatures: number): Uint8Array {
  const embedded = {
    ...messageOf(bodies().ixn),
    signatures: Array.from({ length: signatures }, (_, index) => indexedSig(index % 64, "D")),
    witnessSignatures: [],
    sourceSeals: [],
  };

  const body = encodeEvent(
    { ...bodies().exn, d: "", e: { evt: JSON.parse(decodeUtf8(embedded.raw)) } },
    { labels: ["d"] },
  );
  const exchange = {
    ...messageOf(body),
    endorsements: [{ i: AID, establishment: { s: "0", d: SAID }, signatures: [indexedSig(0)] }],
    couples: [],
    embeds: { evt: embedded },
  } as KeriMessage;

  return encode([exchange]);
}

for (const [name, signatures, form, wrapper] of [
  ["small", 3, "-L", 4],
  ["large", 250, "-0L", 0],
] as const) {
  test(`KERIpy reads an exchange with a ${name} embedded message`, async () => {
    const stream = exchangeWithEmbed(signatures);
    assert.ok(decodeUtf8(stream).includes(form));

    const parsed = await parseWithKeripy(stream);

    assert.deepEqual(parsed.errors, []);
    assert.equal(parsed.left, 0);
    assert.equal(parsed.events.length, 1);
    assert.deepEqual(parsed.events[0].signers, [AID]);
    assert.equal(parsed.events[0].pathed.length, 1);
    assert.equal(parsed.events[0].pathed[0].start, "5AACAA-e-evt");

    // The path, the attachment group when it is small enough to have one, the counter of the
    // signatures and the signatures themselves.
    assert.equal(parsed.events[0].pathed[0].size, 12 + wrapper + 4 + signatures * 88);
  });
}
