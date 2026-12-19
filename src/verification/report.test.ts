import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readAll } from "../../test_utils/samples.ts";
import { signWith } from "../../test_utils/signing.ts";
import { decodeUtf8 } from "../cesr/main.ts";
import { encode, encodeAttachments, encodeEvent, keyEventMessage, serialize } from "../events/main.ts";
import { incept, KeyEventLog } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { verify } from "./report.ts";

async function fixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../../fixtures/${name}.cesr`, import.meta.url)));
}

function makeInception() {
  const key = generateKeyPair();
  const next = generateKeyPair();
  return { key, icp: incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }) };
}

describe(basename(import.meta.url), () => {
  test("should report an inception that claims someone else's identifier", async () => {
    const victim = makeInception().icp.body.i;
    const { key, icp } = makeInception();
    const forged = keyEventMessage({ ...icp.body, i: victim });
    const signed = { ...forged, signatures: signWith(forged, [key]) };
    const stream = decodeUtf8(forged.raw) + encodeAttachments(signed);

    const report = await verify(stream);
    assert.deepEqual(
      report.identifiers.map(({ aid, ok, state }) => ({ aid, ok, state })),
      [{ aid: victim, ok: false, state: null }],
    );
    assert.match(report.problems[0], /SAID mismatch/);
    await assert.rejects(KeyEventLog.parse(stream), /SAID mismatch/);
  });

  test("should verify events of version 2", async () => {
    const { key, icp } = makeInception();
    const keripy = keyEventMessage(encodeEvent(icp.body, { labels: ["d", "i"], version: "KERICAAJSONAAAA." }));
    const spec = keyEventMessage(encodeEvent(icp.body, { labels: ["d", "i"], version: "KERICAACAAJSONAAAA." }));

    const report = await verify([
      encode([{ ...keripy, signatures: signWith(keripy, [key]) }]),
      encode([{ ...spec, signatures: signWith(spec, [key]) }]),
    ]);

    assert.deepEqual(report.problems, []);
    assert.deepEqual(
      report.identifiers.map(({ aid, ok }) => ({ aid, ok })),
      [
        { aid: keripy.body.i, ok: true },
        { aid: spec.body.i, ok: true },
      ],
    );
  });

  describe("input", () => {
    test("should verify a stream, a message and a list of both the same way", async () => {
      const bytes = await fixture("credential");
      const messages = await readAll(bytes);
      const expected = await verify(bytes);

      assert.equal(expected.credentials.length, 1);
      assert.ok(expected.credentials[0].ok);

      for (const input of [bytes, messages, [bytes], [messages[0], messages.slice(1)], encode(messages)]) {
        const report = await verify(input);
        assert.deepEqual(report.problems, expected.problems);
        assert.deepEqual(
          report.credentials.map(({ said, ok }) => ({ said, ok })),
          expected.credentials.map(({ said, ok }) => ({ said, ok })),
        );
      }
    });

    test("should verify what is held together with what arrives", async () => {
      const messages = await readAll(await fixture("credential"));
      const held = messages.filter((message) => message.kind === "key-event");
      const arriving = messages.filter((message) => message.kind !== "key-event");

      const alone = await verify(arriving);
      assert.equal(alone.credentials[0].ok, false);

      const together = await verify([held, encode(arriving)]);
      assert.equal(together.credentials[0].ok, true);
    });
  });

  describe("malformed messages", () => {
    test("should report a credential that is missing a field", async () => {
      const [icp, , , vcp, iss, acdc] = await readAll(await fixture("credential"));
      const { r: _rules, ...body } = JSON.parse(decodeUtf8(acdc.raw));
      const broken = await readAll(serialize({ ...body, v: "ACDC10JSON000000_" }));

      assert.equal(broken[0].kind, "unknown");

      const report = await verify([icp, vcp, iss, broken[0]]);
      assert.equal(report.credentials.length, 0);
      assert.match(report.problems.join("\n"), /Malformed ACDC message/);
    });

    test("should not report messages of other types", async () => {
      const report = await verify(await fixture("mailbox"));
      assert.deepEqual(report.problems, []);
    });
  });
});
