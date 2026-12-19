import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import { decodeBase64Url } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import { Encoder } from "./encoder.ts";
import type { AnyContent, AnyValue, GroupContent, Item, PrimitiveOf } from "./items.ts";
import { indexedSignatures } from "./tables/indexed-signatures.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { dates, keys, numbers, paths, tags } from "./tables/primitives.ts";
import type { CodeTable, Field, Table } from "./tables/table.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const sig = { code: "A", value: new Uint8Array(64).fill(1), index: 0, ondex: 0 };
const digest = { code: "E", value: new Uint8Array(32).fill(2) } as const;
const samples: Record<string, AnyValue> = {
  prefix: { code: "D", value: new Uint8Array(32).fill(3) },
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
  return field.group === "*"
    ? [sampleGroup(table, "ControllerIdxSigs"), sampleGroup(table, "SealSourceCouples")]
    : (sampleGroup(table, field.group) as AnyValue);
}

function sampleGroup(table: Table, name: string): AnyContent {
  const { item } = table.groups[name];
  if (!item) {
    return { type: "group", name, raw: new Uint8Array(9).fill(6) };
  }
  const sampled = Object.fromEntries(item.map((field) => [field.name, sampleValue(table, field)]));
  const repeats = !item.some((field) => "group" in field && field.group === "*");
  return { type: "group", name, items: repeats ? [sampled, sampled] : [sampled] };
}

function encodeText(items: Item<typeof v1>[]): string {
  return decodeUtf8(new Encoder().encode(items));
}

function encodeValue(type: CodeTable, value: object): string {
  return decodeUtf8(new Encoder({ type }).encode([value as PrimitiveOf<CodeTable>]));
}

function seals(length: number): GroupContent<typeof v1> {
  return {
    type: "group",
    name: "SealSourceCouples",
    items: Array.from({ length }, () => ({ snu: { code: "0A", value: 1n }, digest })),
  };
}

function firstCode(bytes: Uint8Array): string {
  return decodeUtf8(bytes.slice(0, 8));
}

describe(basename(import.meta.url), () => {
  test("should round-trip every v1 group in text", () => {
    const groups = Object.keys(v1.groups).map((name) => sampleGroup(v1, name));
    const bytes = new Encoder({ table: v1, domain: "text", genus: false }).encode(groups as Item<typeof v1>[]);

    assert.deepEqual(new Decoder({ tables: [v1] }).decode(bytes), groups);
  });

  test("should round-trip every v1 group in binary", () => {
    const groups = Object.keys(v1.groups).map((name) => sampleGroup(v1, name));
    const bytes = new Encoder({ table: v1, domain: "binary", genus: false }).encode(groups as Item<typeof v1>[]);

    assert.deepEqual(new Decoder({ tables: [v1] }).decode(bytes), groups);
  });

  test("should round-trip every v2 group in text", () => {
    const groups = Object.keys(v2.groups).map((name) => sampleGroup(v2, name));
    const bytes = new Encoder({ table: v2, domain: "text", genus: false }).encode(groups as Item<typeof v2>[]);

    assert.deepEqual(new Decoder({ tables: [v2] }).decode(bytes), groups);
  });

  test("should round-trip every v2 group in binary", () => {
    const groups = Object.keys(v2.groups).map((name) => sampleGroup(v2, name));
    const bytes = new Encoder({ table: v2, domain: "binary", genus: false }).encode(groups as Item<typeof v2>[]);

    assert.deepEqual(new Decoder({ tables: [v2] }).decode(bytes), groups);
  });

  describe("fixtures", () => {
    test("should write alice as it was received", async () => {
      const bytes = await readFixture("alice");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write cesr_20 as it was received", async () => {
      const bytes = await readFixture("cesr_20");
      const items = new Decoder({ tables: [v2] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v2, genus: false }).encode(items), bytes);
    });

    test("should write credential as it was received", async () => {
      const bytes = await readFixture("credential");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write delegated as it was received", async () => {
      const bytes = await readFixture("delegated");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write geda as it was received", async () => {
      const bytes = await readFixture("geda");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write grant as it was received", async () => {
      const bytes = await readFixture("grant");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write mailbox as it was received", async () => {
      const bytes = await readFixture("mailbox");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write witness as it was received", async () => {
      const bytes = await readFixture("witness");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });

    test("should write chained as it was received", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const items = new Decoder({ tables: [v1] }).decode(bytes);

      assert.deepEqual(new Encoder({ table: v1, genus: false }).encode(items), bytes);
    });
  });

  describe("genus", () => {
    const group = sampleGroup(v2, "SealSourceCouples") as Item<typeof v2>;

    test("should start a v2 stream with a genus code once", () => {
      const encoder = new Encoder({ table: v2 });
      assert.equal(encoder.encode([]).length, 0);
      assert.equal(firstCode(encoder.encode([group])), "-_AAACAA");
      assert.ok(firstCode(encoder.encode([group])).startsWith("-S"));
    });

    test("should not repeat a genus code the stream already has", () => {
      const first = new Encoder({ table: v2 }).encode([group]);
      const items = new Decoder({ tables: [v2] }).decode(first);
      assert.deepEqual(new Encoder({ table: v2 }).encode(items), first);
    });

    test("should follow the genus option", () => {
      assert.ok(firstCode(new Encoder({ table: v2, genus: false }).encode([group])).startsWith("-S"));
      assert.equal(firstCode(new Encoder({ genus: true }).encode([seals(1)])), "-_AAABAA");
      assert.ok(encodeText([seals(1)]).startsWith("-GAB"));
    });

    test("should throw on anything that selects another table", () => {
      const version = VersionString.parse("KERICAACAAJSONAAAe.");
      assert.throws(
        () => encodeText([{ type: "genus", genus: "AAA", major: 2, minor: 0 }]),
        /Expected genus AAA version 1/,
      );
      assert.throws(() => encodeText([{ type: "body", version, raw: encodeUtf8("{}") }]), /selects version 2/);
    });
  });

  describe("counts", () => {
    test("should throw on more items than a group can hold", () => {
      assert.ok(encodeText([seals(4095)]).startsWith("-G__"));
      assert.throws(() => encodeText([seals(4096)]), /Group -G holds at most 4095 items, got 4096/);
    });

    test("should write the first large form of the table", () => {
      const large: Item<typeof v1> = { type: "group", name: "AttachmentGroup", items: [{ attachments: [seals(300)] }] };
      assert.ok(encodeText([large]).startsWith("-0V"));

      const keripy2 = { ...v1, big: ["-", "0"] } as const;
      assert.ok(decodeUtf8(new Encoder({ table: keripy2 }).encode([large])).startsWith("--V"));
    });
  });

  describe("values", () => {
    test("should encode single values without a genus code", () => {
      const encoder = new Encoder({ table: v2, type: numbers });
      assert.equal(decodeUtf8(encoder.encode([{ code: "M", value: 5n }])), "MAAF");
      const binary = new Encoder({ type: numbers, domain: "binary" });
      assert.deepEqual(binary.encode([{ code: "M", value: 5n }]), decodeBase64Url("MAAF"));
    });

    test("should pick the variable code that fits", () => {
      assert.equal(encodeValue(paths, { code: "4A", value: "-e-acdc" }), "4AACA-e-acdc");
      assert.equal(encodeValue(paths, { code: "4A", value: "-a-b" }), "4AAB-a-b");
      assert.equal(encodeValue(paths, { code: "4A", value: "-ab-c" }), "6AACAAA-ab-c");
      assert.ok(encodeValue(paths, { code: "4B", value: "é".repeat(8000) }).startsWith("9AAB"));
    });

    test("should keep a large code for a small value", () => {
      const text = "7AAAAAAB-a-b";
      assert.equal(encodeValue(paths, new Decoder({ type: paths }).decode(text)[0]), text);
    });

    test("should throw on values that do not fit", () => {
      const raw = new Uint8Array(64);
      assert.throws(
        () => encodeValue(keys, { code: "D", value: new Uint8Array(31) }),
        /Invalid key: Expected 32 bytes for code D, got 31/,
      );
      assert.throws(
        () => encodeValue(keys, { code: "E", value: new Uint8Array(32) }),
        /Invalid key: Unexpected code E/,
      );
      assert.throws(() => encodeValue(keys, { code: "D", value: "text" }), /Expected a value of format bytes/);
      assert.throws(() => encodeValue(numbers, { code: "M", value: 65536n }), /at most 2 bytes/);
      assert.throws(() => encodeValue(numbers, { code: "M", value: -1n }), /at most 2 bytes/);
      assert.throws(
        () => encodeValue(dates, { code: "1AAG", value: "2021-06-27T21:26:21.233Z" }),
        /Expected a date like/,
      );
      assert.throws(() => encodeValue(tags, { code: "X", value: "ab" }), /Expected 3 characters/);
      assert.throws(() => encodeValue(tags, { code: "X", value: "a b" }), /Expected base64 characters/);
      assert.throws(() => encodeValue(paths, { code: "4A", value: "Abcd" }), /leading A/);
      assert.throws(() => encodeValue(indexedSignatures, { code: "A", value: raw, index: 64 }), /too big/);
      assert.throws(() => encodeValue(indexedSignatures, { code: "A", value: raw, index: -1 }), /positive integer/);
      assert.throws(
        () => encodeValue(indexedSignatures, { code: "A", value: raw, index: 1, ondex: 2 }),
        /Expected ondex 1/,
      );
      assert.throws(() => encodeValue(indexedSignatures, { code: "2A", value: raw, index: 1 }), /Expected an ondex/);
      assert.throws(
        () => encodeValue(indexedSignatures, { code: "2B", value: raw, index: 1, ondex: 1 }),
        /Expected no ondex/,
      );
    });
  });

  test("should throw on groups that do not match the table", () => {
    function encode(item: object): string {
      return encodeText([item as Item<typeof v1>]);
    }

    const raw = new Uint8Array(3);
    assert.throws(() => encode({ type: "group", name: "constructor", items: [] }), /Unknown group constructor/);
    assert.throws(() => encode({ type: "group", name: "SealSourceCouples", items: [{ digest }] }), /Missing field snu/);
    assert.throws(() => encode({ type: "unknown", code: "d", raw }), /Cannot write group -d/);
    assert.throws(
      () => new Encoder({ table: v2 }).encode([{ type: "unknown", code: "K", raw }]),
      /Cannot write group -K as unknown/,
    );
  });
});
