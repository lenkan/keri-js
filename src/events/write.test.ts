import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import { AID, bodies, indexedSig, KEY, messageOf, OTHER_SAID, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { decodeUtf8, encodeBase64Int } from "../cesr/main.ts";
import { encode, encodeAttachments, type KeriMessage, parseAll, serialize } from "./main.ts";

const seen = { fn: "a", dt: "2024-01-01T00:00:00.000000+00:00" };
const triple = { i: AID, s: "a", d: SAID };
const couple = { s: "1", d: OTHER_SAID };

function messageWith(body: { readonly v: string; readonly [key: string]: unknown }, attachments: object): KeriMessage {
  return { ...messageOf(body), ...attachments } as KeriMessage;
}

/** One message of every kind that has attachments, with every field, on a version of the tables */
function messages(version: "v1" | "v2") {
  const keri = version === "v1" ? "KERI10JSON000000_" : "KERICAAJSONAAAA.";
  const acdc = version === "v1" ? "ACDC10JSON000000_" : "ACDCCAAJSONAAAA.";
  const all = bodies();

  const embedded = {
    ixn: messageWith(
      { ...all.ixn, v: keri },
      {
        signatures: [indexedSig(0)],
        witnessSignatures: [indexedSig(1)],
        sourceSeals: [couple],
        firstSeen: seen,
      },
    ),
    vcp: messageWith({ ...all.vcp, v: keri }, { sourceSeals: [couple] }),
    acdc: messageWith({ ...all.acdc, v: acdc }, { sourceSeals: [triple] }),
  };
  const embeds = Object.fromEntries(
    Object.entries(embedded).map(([label, message]) => [label, JSON.parse(decodeUtf8(message.raw))]),
  );

  return {
    keyEvent: messageWith(
      { ...all.icp, v: keri },
      {
        signatures: [indexedSig(0), indexedSig(1)],
        witnessSignatures: [indexedSig(0, "C")],
        sourceSeals: [triple, couple],
        firstSeen: seen,
      },
    ),
    receipt: messageWith(
      { ...all.rct, v: keri },
      { witnessSignatures: [indexedSig(1)], couples: [{ publicKey: KEY, signature: SIGNATURE }] },
    ),
    registry: messageWith({ ...all.vcp, v: keri }, { sourceSeals: [couple] }),
    credential: messageWith({ ...all.acdc, v: acdc }, { sourceSeals: [triple] }),
    reply: messageWith(
      { ...all.rpy, v: keri },
      {
        endorsements: [{ i: AID, signatures: [indexedSig(0)] }],
        couples: [{ publicKey: KEY, signature: SIGNATURE }],
        embeds: {},
      },
    ),
    exchange: messageWith(
      { ...all.exn, v: keri, e: embeds },
      {
        endorsements: [
          { i: AID, establishment: { s: "0", d: SAID }, signatures: [indexedSig(0), indexedSig(2)] },
          { i: KEY, signatures: [indexedSig(1)] },
        ],
        couples: [],
        embeds: embedded,
      },
    ),
  };
}

describe(basename(import.meta.url), () => {
  describe("fixtures", () => {
    test("should write alice as it was received", async () => {
      const bytes = await readFixture("alice");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write cesr_20 as it was received", async () => {
      const bytes = await readFixture("cesr_20");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write delegated as it was received", async () => {
      const bytes = await readFixture("delegated");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write geda as it was received", async () => {
      const bytes = await readFixture("geda");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write mailbox as it was received", async () => {
      const bytes = await readFixture("mailbox");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write witness as it was received", async () => {
      const bytes = await readFixture("witness");
      assert.deepEqual(encode(parseAll(bytes)), bytes);
    });

    test("should write credential so that it reads the same", async () => {
      const messages = parseAll(await readFixture("credential"));
      assert.deepEqual(parseAll(encode(messages)), messages);
    });

    test("should write grant so that it reads the same", async () => {
      const messages = parseAll(await readFixture("grant"));
      assert.deepEqual(parseAll(encode(messages)), messages);
    });

    test("should write chained so that it reads the same", async () => {
      const messages = parseAll(await readFixture("credentials/keri-1.3.6/chained"));
      assert.deepEqual(parseAll(encode(messages)), messages);
    });
  });

  describe("messages of v1", () => {
    test("should read back a key event", () => {
      const { keyEvent } = messages("v1");
      assert.deepEqual(parseAll(encode([keyEvent])), [keyEvent]);
    });

    test("should read back a receipt", () => {
      const { receipt } = messages("v1");
      assert.deepEqual(parseAll(encode([receipt])), [receipt]);
    });

    test("should read back a registry event", () => {
      const { registry } = messages("v1");
      assert.deepEqual(parseAll(encode([registry])), [registry]);
    });

    test("should read back a credential", () => {
      const { credential } = messages("v1");
      assert.deepEqual(parseAll(encode([credential])), [credential]);
    });

    test("should read back a reply", () => {
      const { reply } = messages("v1");
      assert.deepEqual(parseAll(encode([reply])), [reply]);
    });

    test("should read back an exchange", () => {
      const { exchange } = messages("v1");
      assert.deepEqual(parseAll(encode([exchange])), [exchange]);
    });

    test("should write the groups of the v1 table", () => {
      const text = encodeAttachments(messages("v1").keyEvent);
      assert.ok(text.startsWith("-V"));
      assert.ok(text.includes("-AAC"));
    });
  });

  describe("messages of v2", () => {
    test("should read back a key event", () => {
      const { keyEvent } = messages("v2");
      assert.deepEqual(parseAll(encode([keyEvent])), [keyEvent]);
    });

    test("should read back a receipt", () => {
      const { receipt } = messages("v2");
      assert.deepEqual(parseAll(encode([receipt])), [receipt]);
    });

    test("should read back a registry event", () => {
      const { registry } = messages("v2");
      assert.deepEqual(parseAll(encode([registry])), [registry]);
    });

    test("should read back a credential", () => {
      const { credential } = messages("v2");
      assert.deepEqual(parseAll(encode([credential])), [credential]);
    });

    test("should read back a reply", () => {
      const { reply } = messages("v2");
      assert.deepEqual(parseAll(encode([reply])), [reply]);
    });

    test("should read back an exchange", () => {
      const { exchange } = messages("v2");
      assert.deepEqual(parseAll(encode([exchange])), [exchange]);
    });

    test("should write the groups of the v2 table", () => {
      const text = encodeAttachments(messages("v2").keyEvent);
      assert.ok(text.startsWith("-C"));
      assert.ok(text.includes(`-K${encodeBase64Int(44, 2)}`));
    });
  });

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
      const bare = messageWith(bodies().icp, { signatures: [], witnessSignatures: [], sourceSeals: [] });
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
      const exchange = messageWith(
        { ...bodies().exn, e: { evt: embedded } },
        { endorsements: [], couples: [], embeds: {} },
      );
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
      const { icp } = bodies();
      const nonsense = messageWith(icp, { signatures: ["nonsense"] });
      const notIndexed = messageWith(icp, { signatures: [SIGNATURE] });
      const notHex = messageWith(icp, { sourceSeals: [{ s: "x", d: SAID }] });
      const notDigest = messageWith(icp, { sourceSeals: [{ s: "1", d: AID }] });
      const notDate = messageWith(icp, { firstSeen: { fn: "0", dt: "yesterday" } });

      assert.throws(() => encodeAttachments(nonsense));
      assert.throws(() => encodeAttachments(notIndexed), /Expected 156 characters for code 0B, got 88/);
      assert.throws(() => encodeAttachments(notHex), /Expected a hex number/);
      assert.throws(() => encodeAttachments(notDigest), /Expected digest, got D/);
      assert.throws(() => encodeAttachments(notDate), /Expected a date/);
    });
  });

  describe("large attachments", () => {
    const signatures = Array.from({ length: 250 }, (_, index) => indexedSig(index % 64, "D"));

    test("should leave out the attachment group of version 1, which KERIpy cannot read", () => {
      const message = messageWith(bodies().icp, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("-AD6"));
      assert.deepEqual(parseAll(encode([message])), [message]);
    });

    test("should write the large form of the attachment group of version 2", () => {
      const message = messageWith({ ...bodies().icp, v: "KERICAAJSONAAAA." }, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("--C"));
      assert.deepEqual(parseAll(encode([message])), [message]);
    });

    test("should write the form of KERIpy 1.x for large embedded attachments", () => {
      const embedded = messageWith(bodies().ixn, { signatures, witnessSignatures: [], sourceSeals: [] });
      const e = { evt: JSON.parse(decodeUtf8(embedded.raw)) };
      const exchange = messageWith(
        { ...bodies().exn, e },
        { endorsements: [], couples: [], embeds: { evt: embedded } },
      );
      const text = encodeAttachments(exchange);

      assert.ok(text.startsWith("-0L"));
      assert.deepEqual(parseAll(encode([exchange])), [exchange]);
    });

    test("should not write more than a group can count", () => {
      const message = messageWith(bodies().icp, { signatures: Array.from({ length: 4096 }, () => indexedSig(0)) });
      assert.throws(() => encodeAttachments(message), /holds at most 4095 items/);
    });
  });
});
