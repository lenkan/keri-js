import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import { nativeEvents } from "../../test_utils/native-events.ts";
import { decodeBase64Url } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import { Encoder } from "./encoder.ts";
import type { AnyContent, AnyValue, Frame, GroupContent } from "./frames.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import type { Field, Table } from "./tables/table.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const sig = { code: "A", value: new Uint8Array(64).fill(1), index: 0, ondex: 0 };
const digest = { code: "E", value: new Uint8Array(32).fill(2) } as const;
const samples: Record<string, AnyValue> = {
  identifier: { code: "D", value: new Uint8Array(32).fill(3) },
  key: { code: "B", value: new Uint8Array(32).fill(4) },
  digest,
  signature: { code: "0B", value: new Uint8Array(64).fill(5) },
  number: { code: "0A", value: 2n ** 100n },
  date: { code: "1AAG", value: "2021-06-27T21:26:21.233257+00:00" },
  path: { code: "5A", value: "-a-b-c" },
  "indexed signature": sig,
};

function sampleValue(table: Table, field: Field): AnyValue {
  if ("table" in field) {
    return samples[field.table.name];
  }
  if ("anyGroups" in field) {
    return [sampleGroup(table, "ControllerIdxSigs"), sampleGroup(table, "SealSourceCouples")];
  }
  const name = Object.keys(table.groups).find((name) => table.groups[name] === field.group) ?? "";
  return sampleGroup(table, name) as AnyValue;
}

function sampleGroup(table: Table, name: string): AnyContent {
  const { item } = table.groups[name];
  if (!item) {
    return { type: "group", name, raw: new Uint8Array(9).fill(6) };
  }
  const sampled = Object.fromEntries(item.map((field) => [field.name, sampleValue(table, field)]));
  const repeats = !item.some((field) => "anyGroups" in field);
  return { type: "group", name, items: repeats ? [sampled, sampled] : [sampled] };
}

function seals(length: number): GroupContent<typeof v1> {
  return {
    type: "group",
    name: "SealSourceCouples",
    items: Array.from({ length }, () => ({ snu: { code: "0A", value: 1n }, digest })),
  };
}

describe(basename(import.meta.url), () => {
  test("should round-trip every v1 group in text", () => {
    const groups = Object.keys(v1.groups).map((name) => sampleGroup(v1, name));
    const bytes = new Encoder({ table: v1, domain: "text", genus: false }).encode(groups as Frame<typeof v1>[]);

    assert.deepEqual(new Decoder({ table: v1 }).decode(bytes), groups);
  });

  test("should round-trip every v1 group in binary", () => {
    const groups = Object.keys(v1.groups).map((name) => sampleGroup(v1, name));
    const bytes = new Encoder({ table: v1, domain: "binary", genus: false }).encode(groups as Frame<typeof v1>[]);

    assert.deepEqual(new Decoder({ table: v1 }).decode(bytes), groups);
  });

  test("should round-trip every v2 group in text", () => {
    const groups = Object.keys(v2.groups).map((name) => sampleGroup(v2, name));
    const bytes = new Encoder({ table: v2, domain: "text", genus: false }).encode(groups as Frame<typeof v2>[]);

    assert.deepEqual(new Decoder({ table: v2 }).decode(bytes), groups);
  });

  test("should round-trip every v2 group in binary", () => {
    const groups = Object.keys(v2.groups).map((name) => sampleGroup(v2, name));
    const bytes = new Encoder({ table: v2, domain: "binary", genus: false }).encode(groups as Frame<typeof v2>[]);

    assert.deepEqual(new Decoder({ table: v2 }).decode(bytes), groups);
  });

  describe("fixtures", () => {
    test("should write alice as it was received", async () => {
      const bytes = await readFixture("alice");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write cesr_20 as it was received", async () => {
      const bytes = await readFixture("cesr_20");
      const frames = new Decoder({ table: v2 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v2, genus: false }).encode(frames), bytes);
    });

    test("should write credential as it was received", async () => {
      const bytes = await readFixture("credential");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write delegated as it was received", async () => {
      const bytes = await readFixture("delegated");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write geda as it was received", async () => {
      const bytes = await readFixture("geda");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write grant as it was received", async () => {
      const bytes = await readFixture("grant");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write mailbox as it was received", async () => {
      const bytes = await readFixture("mailbox");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write witness as it was received", async () => {
      const bytes = await readFixture("witness");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });

    test("should write chained as it was received", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const frames = new Decoder({ table: v1 }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(frames), bytes);
    });
  });

  describe("native bodies", () => {
    const { icp, rot, ixn } = nativeEvents;
    const text = `-_AAACAA${icp.text}${rot.text}${ixn.text}`;

    test("should write them in text as they were received", () => {
      const frames = new Decoder({ table: v2 }).decode(text);
      assert.equal(decodeUtf8(new Encoder({ table: v2 }).encode(frames)), text);
    });

    test("should write them in binary as they were received", () => {
      const bytes = decodeBase64Url(text);
      const frames = new Decoder({ table: v2 }).decode(bytes);
      assert.deepEqual(new Encoder({ table: v2, domain: "binary" }).encode(frames), bytes);
    });
  });

  describe("genus", () => {
    const group = sampleGroup(v2, "SealSourceCouples") as Frame<typeof v2>;

    test("should start a v2 stream with a genus code once", () => {
      const encoder = new Encoder({ table: v2 });
      assert.equal(encoder.encode([]).length, 0);
      assert.match(decodeUtf8(encoder.encode([group])), /^-_AAACAA-S/);
      assert.match(decodeUtf8(encoder.encode([group])), /^-S/);
    });

    test("should not repeat a genus code the stream already has", () => {
      const first = new Encoder({ table: v2 }).encode([group]);
      const frames = new Decoder({ table: v2 }).decode(first);
      assert.deepEqual(new Encoder({ table: v2 }).encode(frames), first);
    });

    test("should leave out the genus code of a v2 stream when told to", () => {
      const encoder = new Encoder({ table: v2, genus: false });
      assert.match(decodeUtf8(encoder.encode([group])), /^-S/);
    });

    test("should start a v1 stream without a genus code", () => {
      const encoder = new Encoder();
      assert.match(decodeUtf8(encoder.encode([seals(1)])), /^-GAB/);
    });

    test("should start a v1 stream with a genus code when told to", () => {
      const encoder = new Encoder({ genus: true });
      assert.match(decodeUtf8(encoder.encode([seals(1)])), /^-_AAABAA-GAB/);
    });

    test("should throw on a genus code that selects another table", () => {
      const encoder = new Encoder();
      assert.throws(
        () => encoder.encode([{ type: "genus", genus: "AAA", major: 2, minor: 0 }]),
        /Expected genus AAA version 1/,
      );
    });

    test("should throw on a body that selects another table", () => {
      const encoder = new Encoder();
      const version = VersionString.parse("KERICAACAAJSONAAAe.");
      assert.throws(() => encoder.encode([{ type: "body", version, raw: encodeUtf8("{}") }]), /selects version 2/);
    });
  });

  describe("counts", () => {
    test("should throw on more items than a group can hold", () => {
      const encoder = new Encoder();
      assert.match(decodeUtf8(encoder.encode([seals(4095)])), /^-G__/);
      assert.throws(() => encoder.encode([seals(4096)]), /Group -G holds at most 4095 items, got 4096/);
    });

    test("should write the first large form of the table", () => {
      const large: Frame<typeof v1> = {
        type: "group",
        name: "AttachmentGroup",
        items: [{ attachments: [seals(300)] }],
      };
      const keripy2 = { ...v1, big: ["-", "0"] } as const;

      assert.match(decodeUtf8(new Encoder({ table: v1 }).encode([large])), /^-0V/);
      assert.match(decodeUtf8(new Encoder({ table: keripy2 }).encode([large])), /^--V/);
    });
  });

  test("should name the primitive that is not valid", () => {
    const encoder = new Encoder();
    const short = { code: "E", value: new Uint8Array(31) } as const;
    const group: Frame<typeof v1> = {
      type: "group",
      name: "SealSourceCouples",
      items: [{ snu: { code: "0A", value: 1n }, digest: short }],
    };
    assert.throws(() => encoder.encode([group]), /Invalid digest: Expected 32 bytes for code E, got 31/);
  });

  test("should throw on a group that the table does not have", () => {
    const encoder = new Encoder();
    const group = { type: "group", name: "constructor", items: [] } as unknown as Frame<typeof v1>;
    assert.throws(() => encoder.encode([group]), /Unknown group constructor/);
  });

  test("should throw on a group with a missing field", () => {
    const encoder = new Encoder();
    const group = { type: "group", name: "SealSourceCouples", items: [{ digest }] } as unknown as Frame<typeof v1>;
    assert.throws(() => encoder.encode([group]), /Missing field snu/);
  });

  test("should throw on an unknown group in v1", () => {
    const encoder = new Encoder();
    const group = { type: "unknown", code: "d", raw: new Uint8Array(3) } as unknown as Frame<typeof v1>;
    assert.throws(() => encoder.encode([group]), /Cannot write group -d/);
  });

  test("should throw on an unknown group with a code that the table has", () => {
    const encoder = new Encoder({ table: v2 });
    assert.throws(
      () => encoder.encode([{ type: "unknown", code: "K", raw: new Uint8Array(3) }]),
      /Cannot write group -K as unknown/,
    );
  });
});
