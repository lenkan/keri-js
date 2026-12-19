import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import {
  AID,
  bodies,
  indexedSig,
  KEY,
  messageOf,
  OTHER_SAID,
  readAll,
  SAID,
  SIGNATURE,
} from "../../test_utils/samples.ts";
import { decodeUtf8, encodeBase64Int } from "../cesr/main.ts";
import { encode, encodeAttachments, type KeriMessage, serialize } from "./main.ts";

const seen = { fn: "a", dt: "2024-01-01T00:00:00.000000+00:00" };
const triple = { i: AID, s: "a", d: SAID };
const couple = { s: "1", d: OTHER_SAID };

async function messageWith(
  body: { readonly v: string; readonly [key: string]: unknown },
  attachments: object,
): Promise<KeriMessage> {
  return { ...(await messageOf(body)), ...attachments } as KeriMessage;
}

/** One message of every kind that has attachments, with every field, on a version of the tables */
async function messages(version: "v1" | "v2") {
  const keri = version === "v1" ? "KERI10JSON000000_" : "KERICAAJSONAAAA.";
  const acdc = version === "v1" ? "ACDC10JSON000000_" : "ACDCCAAJSONAAAA.";
  const all = bodies();

  const embedded = {
    ixn: await messageWith(
      { ...all.ixn, v: keri },
      {
        signatures: [indexedSig(0)],
        witnessSignatures: [indexedSig(1)],
        sourceSeals: [couple],
        firstSeen: seen,
      },
    ),
    vcp: await messageWith({ ...all.vcp, v: keri }, { sourceSeals: [couple] }),
    acdc: await messageWith({ ...all.acdc, v: acdc }, { sourceSeals: [triple] }),
  };
  const embeds = Object.fromEntries(
    Object.entries(embedded).map(([label, message]) => [label, JSON.parse(decodeUtf8(message.raw))]),
  );

  return {
    keyEvent: await messageWith(
      { ...all.icp, v: keri },
      {
        signatures: [indexedSig(0), indexedSig(1)],
        witnessSignatures: [indexedSig(0, "C")],
        sourceSeals: [triple, couple],
        firstSeen: seen,
      },
    ),
    receipt: await messageWith(
      { ...all.rct, v: keri },
      { witnessSignatures: [indexedSig(1)], couples: [{ publicKey: KEY, signature: SIGNATURE }] },
    ),
    registry: await messageWith({ ...all.vcp, v: keri }, { sourceSeals: [couple] }),
    credential: await messageWith({ ...all.acdc, v: acdc }, { sourceSeals: [triple] }),
    reply: await messageWith(
      { ...all.rpy, v: keri },
      {
        endorsements: [{ i: AID, signatures: [indexedSig(0)] }],
        couples: [{ publicKey: KEY, signature: SIGNATURE }],
        embeds: {},
      },
    ),
    exchange: await messageWith(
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
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write cesr_20 as it was received", async () => {
      const bytes = await readFixture("cesr_20");
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write delegated as it was received", async () => {
      const bytes = await readFixture("delegated");
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write geda as it was received", async () => {
      const bytes = await readFixture("geda");
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write mailbox as it was received", async () => {
      const bytes = await readFixture("mailbox");
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write witness as it was received", async () => {
      const bytes = await readFixture("witness");
      assert.deepEqual(encode(await readAll(bytes)), bytes);
    });

    test("should write credential so that it reads the same", async () => {
      const messages = await readAll(await readFixture("credential"));
      assert.deepEqual(await readAll(encode(messages)), messages);
    });

    test("should write grant so that it reads the same", async () => {
      const messages = await readAll(await readFixture("grant"));
      assert.deepEqual(await readAll(encode(messages)), messages);
    });

    test("should write chained so that it reads the same", async () => {
      const messages = await readAll(await readFixture("credentials/keri-1.3.6/chained"));
      assert.deepEqual(await readAll(encode(messages)), messages);
    });
  });

  describe("messages of v1", () => {
    test("should read back a key event", async () => {
      const { keyEvent } = await messages("v1");
      assert.deepEqual(await readAll(encode([keyEvent])), [keyEvent]);
    });

    test("should read back a receipt", async () => {
      const { receipt } = await messages("v1");
      assert.deepEqual(await readAll(encode([receipt])), [receipt]);
    });

    test("should read back a registry event", async () => {
      const { registry } = await messages("v1");
      assert.deepEqual(await readAll(encode([registry])), [registry]);
    });

    test("should read back a credential", async () => {
      const { credential } = await messages("v1");
      assert.deepEqual(await readAll(encode([credential])), [credential]);
    });

    test("should read back a reply", async () => {
      const { reply } = await messages("v1");
      assert.deepEqual(await readAll(encode([reply])), [reply]);
    });

    test("should read back an exchange", async () => {
      const { exchange } = await messages("v1");
      assert.deepEqual(await readAll(encode([exchange])), [exchange]);
    });

    test("should write the groups of the v1 table", async () => {
      const text = encodeAttachments((await messages("v1")).keyEvent);
      assert.ok(text.startsWith("-V"));
      assert.ok(text.includes("-AAC"));
    });
  });

  describe("messages of v2", () => {
    test("should read back a key event", async () => {
      const { keyEvent } = await messages("v2");
      assert.deepEqual(await readAll(encode([keyEvent])), [keyEvent]);
    });

    test("should read back a receipt", async () => {
      const { receipt } = await messages("v2");
      assert.deepEqual(await readAll(encode([receipt])), [receipt]);
    });

    test("should read back a registry event", async () => {
      const { registry } = await messages("v2");
      assert.deepEqual(await readAll(encode([registry])), [registry]);
    });

    test("should read back a credential", async () => {
      const { credential } = await messages("v2");
      assert.deepEqual(await readAll(encode([credential])), [credential]);
    });

    test("should read back a reply", async () => {
      const { reply } = await messages("v2");
      assert.deepEqual(await readAll(encode([reply])), [reply]);
    });

    test("should read back an exchange", async () => {
      const { exchange } = await messages("v2");
      assert.deepEqual(await readAll(encode([exchange])), [exchange]);
    });

    test("should write the groups of the v2 table", async () => {
      const text = encodeAttachments((await messages("v2")).keyEvent);
      assert.ok(text.startsWith("-C"));
      assert.ok(text.includes(`-K${encodeBase64Int(44, 2)}`));
    });
  });

  describe("groups", () => {
    test("should write the groups in the order KERIpy does", async () => {
      const text = encodeAttachments((await messages("v1")).keyEvent);
      const order = ["-AAC", "-BAB", "-IAB", "-GAB", "-EAB"].map((code) => text.indexOf(code));

      assert.ok(order.every((position) => position > 0));
      assert.deepEqual(
        [...order].sort((a, b) => a - b),
        order,
      );
    });

    test("should write the groups of an exchange before the embeds", async () => {
      const text = encodeAttachments((await messages("v1")).exchange);
      assert.ok(text.indexOf("-FAB") < text.indexOf("-HAB"));
      assert.ok(text.indexOf("-HAB") < text.indexOf("-LA"));
    });

    test("should put every group in one attachment group", async () => {
      const text = encodeAttachments((await messages("v1")).keyEvent);
      assert.equal(text.match(/-V/g)?.length, 1);
      assert.equal(text.slice(0, 4), `-V${encodeBase64Int((text.length - 4) / 4, 2)}`);
    });

    test("should write nothing for a message without attachments", async () => {
      const bare = await messageWith(bodies().icp, { signatures: [], witnessSignatures: [], sourceSeals: [] });
      assert.equal(encodeAttachments(bare), "");
      assert.deepEqual(encode([bare]), bare.raw);
    });

    test("should write the body only for a message of unknown kind", async () => {
      const unknown = await messageOf({ ...bodies().icp, k: 1 });
      assert.equal(unknown.kind, "unknown");
      assert.deepEqual(encode([unknown]), unknown.raw);
    });

    test("should leave out an embed without attachments", async () => {
      const embedded = JSON.parse(decodeUtf8(serialize(bodies().ixn)));
      const exchange = await messageWith(
        { ...bodies().exn, e: { evt: embedded } },
        { endorsements: [], couples: [], embeds: {} },
      );
      assert.equal(encodeAttachments(exchange), "");
      const [read] = await readAll(encode([exchange]));
      assert.ok(read.kind === "routed" && read.embeds.evt.kind === "key-event");
    });

    test("should write several messages one after another", async () => {
      const { keyEvent, receipt } = await messages("v1");
      const expected = [keyEvent, receipt]
        .map((message) => decodeUtf8(message.raw) + encodeAttachments(message))
        .join("");
      assert.equal(decodeUtf8(encode([keyEvent, receipt])), expected);
      assert.deepEqual(encode([]), new Uint8Array(0));
    });

    test("should throw on a value that is not valid", async () => {
      const { icp } = bodies();
      const nonsense = await messageWith(icp, { signatures: ["nonsense"] });
      const notIndexed = await messageWith(icp, { signatures: [SIGNATURE] });
      const notHex = await messageWith(icp, { sourceSeals: [{ s: "x", d: SAID }] });
      const notDigest = await messageWith(icp, { sourceSeals: [{ s: "1", d: AID }] });
      const notDate = await messageWith(icp, { firstSeen: { fn: "0", dt: "yesterday" } });

      assert.throws(() => encodeAttachments(nonsense));
      assert.throws(() => encodeAttachments(notIndexed), /Expected 156 characters for code 0B, got 88/);
      assert.throws(() => encodeAttachments(notHex), /Expected a hex number/);
      assert.throws(() => encodeAttachments(notDigest), /Expected digest, got D/);
      assert.throws(() => encodeAttachments(notDate), /Expected a date/);
    });
  });

  describe("large attachments", () => {
    const signatures = Array.from({ length: 250 }, (_, index) => indexedSig(index % 64, "D"));

    test("should leave out the attachment group of version 1, which KERIpy cannot read", async () => {
      const message = await messageWith(bodies().icp, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("-AD6"));
      assert.deepEqual(await readAll(encode([message])), [message]);
    });

    test("should write the large form of the attachment group of version 2", async () => {
      const message = await messageWith({ ...bodies().icp, v: "KERICAAJSONAAAA." }, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("--C"));
      assert.deepEqual(await readAll(encode([message])), [message]);
    });

    test("should write the form of KERIpy 1.x for large embedded attachments", async () => {
      const embedded = await messageWith(bodies().ixn, { signatures, witnessSignatures: [], sourceSeals: [] });
      const e = { evt: JSON.parse(decodeUtf8(embedded.raw)) };
      const exchange = await messageWith(
        { ...bodies().exn, e },
        { endorsements: [], couples: [], embeds: { evt: embedded } },
      );
      const text = encodeAttachments(exchange);

      assert.ok(text.startsWith("-0L"));
      assert.deepEqual(await readAll(encode([exchange])), [exchange]);
    });

    test("should not write more than a group can count", async () => {
      const message = await messageWith(bodies().icp, {
        signatures: Array.from({ length: 4096 }, () => indexedSig(0)),
      });
      assert.throws(() => encodeAttachments(message), /holds at most 4095 items/);
    });
  });
});
