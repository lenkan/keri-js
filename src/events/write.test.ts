import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import {
  AID,
  bodies,
  bodiesV2,
  indexedSig,
  KEY,
  OTHER_SAID,
  readAll,
  readOne,
  SAID,
  SIGNATURE,
} from "../../test_utils/samples.ts";
import { decodeUtf8, encodeBase64Int } from "../cesr/main.ts";
import { encode, encodeAttachments, type KeriMessage, serialize } from "./main.ts";

const seen = { ordinal: 10, timestamp: "2024-01-01T00:00:00.000000+00:00" };
const triple = { identifier: AID, sequence: 10, digest: SAID };
const couple = { sequence: 1, digest: OTHER_SAID };

async function messageWith(
  body: { readonly v: string; readonly [key: string]: unknown },
  attachments: object,
): Promise<KeriMessage> {
  return { ...(await readOne(body)), ...attachments } as KeriMessage;
}

/** One message of every kind that has attachments, with every field. Version 2 has no registries, credentials or embeds. */
async function messages(version: "v1" | "v2") {
  const all = version === "v1" ? bodies() : bodiesV2();
  const v1 = bodies();

  const embedded: Record<string, KeriMessage> = {
    ixn: await messageWith(v1.ixn, {
      signatures: [indexedSig(0)],
      witnessSignatures: [indexedSig(1)],
      sourceSeals: [couple],
      firstSeen: seen,
    }),
    vcp: await messageWith(v1.vcp, { sourceSeals: [couple] }),
    acdc: await messageWith(v1.acdc, { sourceSeals: [triple] }),
  };
  const embeds = Object.fromEntries(
    Object.entries(embedded).map(([label, message]) => [label, JSON.parse(decodeUtf8(message.raw))]),
  );

  return {
    keyEvent: await messageWith(all.icp, {
      signatures: [indexedSig(0), indexedSig(1)],
      witnessSignatures: [indexedSig(0, "C")],
      sourceSeals: [triple, couple],
      firstSeen: seen,
    }),
    receipt: await messageWith(all.rct, {
      witnessSignatures: [indexedSig(1)],
      nonTransferableSignatures: [{ publicKey: KEY, signature: SIGNATURE }],
    }),
    registry: embedded.vcp,
    credential: embedded.acdc,
    reply: await messageWith(all.rpy, {
      endorsements: [{ identifier: AID, signatures: [indexedSig(0)] }],
      nonTransferableSignatures: [{ publicKey: KEY, signature: SIGNATURE }],
    }),
    exchange: await messageWith(version === "v1" ? { ...v1.exn, e: embeds } : all.exn, {
      endorsements: [
        {
          identifier: AID,
          establishment: { sequence: 0, digest: SAID },
          signatures: [indexedSig(0), indexedSig(2)],
        },
        { identifier: KEY, signatures: [indexedSig(1)] },
      ],
      nonTransferableSignatures: [],
      embeds: version === "v1" ? embedded : {},
    }),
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
      const unknown = await readOne({ ...bodies().icp, k: 1 });
      assert.equal(unknown.kind, "unknown");
      assert.deepEqual(encode([unknown]), unknown.raw);
    });

    test("should leave out an embed without attachments", async () => {
      const embedded = JSON.parse(decodeUtf8(serialize(bodies().ixn)));
      const exchange = await messageWith(
        { ...bodies().exn, e: { evt: embedded } },
        { endorsements: [], nonTransferableSignatures: [], embeds: {} },
      );
      assert.equal(encodeAttachments(exchange), "");
      const [read] = await readAll(encode([exchange]));
      assert.ok(read.kind === "exchange" && read.embeds.evt.kind === "key-event");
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
      const negative = await messageWith(icp, { sourceSeals: [{ sequence: -1, digest: SAID }] });
      const fraction = await messageWith(icp, { sourceSeals: [{ sequence: 1.5, digest: SAID }] });
      const tooLarge = await messageWith(icp, { sourceSeals: [{ sequence: 2 ** 53, digest: SAID }] });
      const notDigest = await messageWith(icp, { sourceSeals: [{ sequence: 1, digest: AID }] });
      const notDate = await messageWith(icp, { firstSeen: { ordinal: 0, timestamp: "yesterday" } });

      assert.throws(() => encodeAttachments(nonsense));
      assert.throws(() => encodeAttachments(notIndexed), /Expected 156 characters for code 0B, got 88/);
      assert.throws(() => encodeAttachments(negative), /Expected a whole number/);
      assert.throws(() => encodeAttachments(fraction), /Expected a whole number/);
      assert.throws(() => encodeAttachments(tooLarge), /Expected a whole number/);
      assert.throws(() => encodeAttachments(notDigest), /Expected digest, got D/);
      assert.throws(() => encodeAttachments(notDate), /Expected a date/);
    });

    test("should write a number in 16 bytes in version 1", async () => {
      const message = await messageWith(bodies().icp, { sourceSeals: [{ sequence: 10, digest: SAID }] });
      assert.ok(encodeAttachments(message).endsWith(`-GAB0AAAAAAAAAAAAAAAAAAAAAAK${SAID}`));
    });

    test("should write the shortest number in version 2", async () => {
      async function write(sequence: number): Promise<string> {
        const message = await messageWith(bodiesV2().icp, { sourceSeals: [{ sequence, digest: SAID }] });
        assert.deepEqual(await readAll(encode([message])), [message]);
        return encodeAttachments(message).slice(8, -SAID.length);
      }

      assert.equal(await write(0xffff), "MP__");
      assert.equal(await write(0x10000), "RAAAAQAA");
      assert.equal((await write(0x10000000000))[0], "N");
    });

    test("should write the path of an embed in base64 only when its label is", async () => {
      const signed = await messageWith(bodies().ixn, { signatures: [indexedSig(0)] });
      const body = JSON.parse(decodeUtf8(signed.raw));

      async function write(label: string): Promise<string> {
        const message = await messageWith(
          { ...bodies().exn, e: { [label]: body } },
          { endorsements: [], nonTransferableSignatures: [], embeds: { [label]: signed } },
        );
        assert.deepEqual(await readAll(encode([message])), [message]);
        return encodeAttachments(message);
      }

      assert.ok((await write("acdc")).includes("-e-acdc"));
      assert.ok(!(await write("a b")).includes("-e-"));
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
      const message = await messageWith({ ...bodies().icp, v: "KERICAACAAJSONAAAA." }, { signatures });
      const text = encodeAttachments(message);

      assert.ok(text.startsWith("--C"));
      assert.deepEqual(await readAll(encode([message])), [message]);
    });

    test("should write the form of KERIpy 1.x for large embedded attachments", async () => {
      const embedded = await messageWith(bodies().ixn, { signatures, witnessSignatures: [], sourceSeals: [] });
      const e = { evt: JSON.parse(decodeUtf8(embedded.raw)) };
      const exchange = await messageWith(
        { ...bodies().exn, e },
        { endorsements: [], nonTransferableSignatures: [], embeds: { evt: embedded } },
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
