import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signWith } from "../../test_utils/signing.ts";
import { decodeUtf8, encodeText, Message } from "../cesr/main.ts";
import { incept, KeyEventLog } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { collect, verify } from "./report.ts";

describe(basename(import.meta.url), () => {
  test("should report an inception that claims someone else's identifier", async () => {
    const make = () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      return { key, icp: incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }) };
    };
    const victim = make().icp.body.i;
    const { key, icp } = make();
    const forged = new Message({ ...icp.body, i: victim });
    forged.attachments.ControllerIdxSigs.push(...signWith(forged, [key]));
    const stream = decodeUtf8(forged.raw) + encodeText(forged.attachments.frames());

    const report = verify(await collect(stream));
    assert.deepEqual(
      report.identifiers.map(({ aid, ok, state }) => ({ aid, ok, state })),
      [{ aid: victim, ok: false, state: null }],
    );
    assert.match(report.problems[0], /SAID mismatch/);
    await assert.rejects(KeyEventLog.parse(stream), /SAID mismatch/);
  });
});
