import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, bodies, indexedSig, KEY, messageOf, OTHER_SAID, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { decodeUtf8, encodeBase64Int } from "../cesr/main.ts";
import { encode, encodeAttachments, type KeriMessage, parseAll, serialize } from "./main.ts";

async function fixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../../fixtures/${name}.cesr`, import.meta.url)));
}

const sig = (index: number, fill?: string) => indexedSig(index, fill);
const seen = { fn: "a", dt: "2024-01-01T00:00:00.000000+00:00" };
const triple = { i: AID, s: "a", d: SAID };
const couple = { s: "1", d: OTHER_SAID };

const with_ = (body: { readonly v: string; readonly [key: string]: unknown }, extra: object) =>
  ({ ...messageOf(body), ...extra }) as KeriMessage;

/** One message of every kind that has attachments, with every field, on a version of the tables */
function messages(version: "v1" | "v2"): Record<string, KeriMessage> {
  const keri = version === "v1" ? "KERI10JSON000000_" : "KERICAAJSONAAAA.";
  const acdc = version === "v1" ? "ACDC10JSON000000_" : "ACDCCAAJSONAAAA.";
  const all = bodies();
  const body = <T extends { v: string }>(value: T, v = keri) => ({ ...value, v });

  const embedded = {
    ixn: with_(body(all.ixn), {
      signatures: [sig(0)],
      witnessSignatures: [sig(1)],
      sourceSeals: [couple],
      firstSeen: seen,
    }),
    vcp: with_(body(all.vcp), { sourceSeals: [couple] }),
    acdc: with_(body(all.acdc, acdc), { sourceSeals: [triple] }),
  };
  const embeds = Object.fromEntries(
    Object.entries(embedded).map(([label, message]) => [label, JSON.parse(decodeUtf8(message.raw))]),
  );

  return {
    keyEvent: with_(body(all.icp), {
      signatures: [sig(0), sig(1)],
      witnessSignatures: [sig(0, "C")],
      sourceSeals: [triple, couple],
      firstSeen: seen,
    }),
    receipt: with_(body(all.rct), { witnessSignatures: [sig(1)], couples: [{ publicKey: KEY, signature: SIGNATURE }] }),
    registry: with_(body(all.vcp), { sourceSeals: [couple] }),
    credential: with_(body(all.acdc, acdc), { sourceSeals: [triple] }),
    reply: with_(body(all.rpy), {
      endorsements: [{ i: AID, signatures: [sig(0)] }],
      couples: [{ publicKey: KEY, signature: SIGNATURE }],
      embeds: {},
    }),
    exchange: with_(body({ ...all.exn, e: embeds }), {
      endorsements: [
        { i: AID, establishment: { s: "0", d: SAID }, signatures: [sig(0), sig(2)] },
        { i: KEY, signatures: [sig(1)] },
      ],
      couples: [],
      embeds: embedded,
    }),
  };
}

describe(basename(import.meta.url), () => {
  describe("fixtures", () => {
    for (const name of ["alice", "cesr_20", "delegated", "geda", "mailbox", "witness"]) {
      test(`should write ${name} as it was received`, async () => {
        const bytes = await fixture(name);
        assert.deepEqual(encode(parseAll(bytes)), bytes);
      });
    }

    for (const name of ["credential", "grant", "credentials/keri-1.3.6/chained"]) {
      test(`should write ${name} so that it reads the same`, async () => {
        const messages = parseAll(await fixture(name));
        const written = encode(messages);

        assert.deepEqual(parseAll(written), messages);
        assert.deepEqual(encode(parseAll(written)), written);
      });
    }
  });

  for (const version of ["v1", "v2"] as const) {
    describe(`messages of ${version}`, () => {
      for (const [name, message] of Object.entries(messages(version))) {
        test(`should read back a ${name}`, () => {
          const written = encode([message]);
          assert.deepEqual(parseAll(written), [message]);
          assert.deepEqual(encode(parseAll(written)), written);
        });
      }

      test("should write the groups of the tables of its version", () => {
        const text = encodeAttachments(messages(version).keyEvent);
        assert.ok(text.startsWith(version === "v1" ? "-V" : "-C"));
        assert.ok(text.includes(version === "v1" ? "-AAC" : `-K${encodeBase64Int(44, 2)}`));
      });
    });
  }

  describe("groups", () => {
    test("should write the groups in the order KERIpy does", () => {
      const text = encodeAttachments(messages("v1").keyEvent);
      const order = ["-AAC", "-BAB", "-IAB", "-GAB", "-EAB"].map((code) => text.indexOf(code));

      assert.ok(order.every((position) => position > 0));
      assert.deepEqual(
        [...order].sort((a, b) => a - b),
        order,
      );
    });

    test("should write the groups of an exchange before the embeds", () => {
      const text = encodeAttachments(messages("v1").exchange);
      assert.ok(text.indexOf("-FAB") < text.indexOf("-HAB"));
      assert.ok(text.indexOf("-HAB") < text.indexOf("-LA"));
    });

    test("should put every group in one attachment group", () => {
      const text = encodeAttachments(messages("v1").keyEvent);
      assert.equal(text.match(/-V/g)?.length, 1);
      assert.equal(text.slice(0, 4), `-V${encodeBase64Int((text.length - 4) / 4, 2)}`);
    });

    test("should write nothing for a message without attachments", () => {
      const bare = with_(bodies().icp, { signatures: [], witnessSignatures: [], sourceSeals: [] });
      assert.equal(encodeAttachments(bare), "");
      assert.deepEqual(encode([bare]), bare.raw);
    });

    test("should write the body only for a message of unknown kind", () => {
      const unknown = messageOf({ ...bodies().icp, k: 1 });
      assert.equal(unknown.kind, "unknown");
      assert.deepEqual(encode([unknown]), unknown.raw);
    });

    test("should leave out an embed without attachments", () => {
      const embedded = JSON.parse(decodeUtf8(serialize(bodies().ixn)));
      const exchange = with_({ ...bodies().exn, e: { evt: embedded } }, { endorsements: [], couples: [], embeds: {} });
      assert.equal(encodeAttachments(exchange), "");
      const [read] = parseAll(encode([exchange]));
      assert.ok(read.kind === "routed" && read.embeds.evt.kind === "key-event");
    });

    test("should write several messages one after another", () => {
      const { keyEvent, receipt } = messages("v1");
      const expected = [keyEvent, receipt]
        .map((message) => decodeUtf8(message.raw) + encodeAttachments(message))
        .join("");
      assert.equal(decodeUtf8(encode([keyEvent, receipt])), expected);
      assert.deepEqual(encode([]), new Uint8Array(0));
    });

    test("should throw on a value that is not valid", () => {
      const message = (extra: object) => with_(bodies().icp, extra);

      assert.throws(() => encodeAttachments(message({ signatures: ["nonsense"] })));
      assert.throws(
        () => encodeAttachments(message({ signatures: [SIGNATURE] })),
        /Expected indexedSignature|Unexpected/,
      );
      assert.throws(() => encodeAttachments(message({ sourceSeals: [{ s: "x", d: SAID }] })), /Expected a hex number/);
      assert.throws(
        () => encodeAttachments(message({ sourceSeals: [{ s: "1", d: AID }] })),
        /Expected digest, got code D/,
      );
      assert.throws(() => encodeAttachments(message({ firstSeen: { fn: "0", dt: "yesterday" } })), /Expected a date/);
    });
  });

  describe("large attachments", () => {
    const signatures = Array.from({ length: 250 }, (_, index) => sig(index % 64, "D"));

    test("should leave out the attachment group of version 1, which KERIpy cannot read", () => {
      const message = with_(bodies().icp, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("-AD6"));
      assert.deepEqual(parseAll(encode([message])), [message]);
    });

    test("should write the large form of the attachment group of version 2", () => {
      const message = with_({ ...bodies().icp, v: "KERICAAJSONAAAA." }, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("--C"));
      assert.deepEqual(parseAll(encode([message])), [message]);
    });

    test("should write the form of KERIpy 1.x for large embedded attachments", () => {
      const embedded = with_(bodies().ixn, { signatures, witnessSignatures: [], sourceSeals: [] });
      const e = { evt: JSON.parse(decodeUtf8(embedded.raw)) };
      const exchange = with_({ ...bodies().exn, e }, { endorsements: [], couples: [], embeds: { evt: embedded } });
      const text = encodeAttachments(exchange);

      assert.ok(text.startsWith("-0L"));
      assert.deepEqual(parseAll(encode([exchange])), [exchange]);
    });

    test("should not write more than a group can count", () => {
      const message = with_(bodies().icp, { signatures: Array.from({ length: 4096 }, () => sig(0)) });
      assert.throws(() => encodeAttachments(message), /holds at most 4095 items/);
    });
  });
});
