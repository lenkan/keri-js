import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeBase64Url } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import { Encoder } from "./encoder.ts";
import type { AnyContent, AnyValue, GroupContent, Item } from "./items.ts";
import type { Field, Table } from "./tables/table.ts";
import { v1, v2 } from "./tables/tables.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const sig = { code: "A", value: new Uint8Array(64).fill(1), index: 0, ondex: 0 };
const digest = { code: "E", value: new Uint8Array(32).fill(2) };
const samples: Record<string, AnyValue> = {
  aid: { code: "D", value: new Uint8Array(32).fill(3) },
  key: { code: "B", value: new Uint8Array(32).fill(4) },
  digest,
  signature: { code: "0B", value: new Uint8Array(64).fill(5) },
  number: { code: "0A", value: 2n ** 100n },
  date: { code: "1AAG", value: "2021-06-27T21:26:21.233257+00:00" },
  path: { code: "5A", value: "-a-b-c" },
  indexedSignature: sig,
};

function sampleGroup(table: Table, name: string): AnyContent {
  const { item } = table.groups[name];
  if (!item) {
    return { type: "group", name, raw: new Uint8Array(9).fill(6) };
  }
  const sample = (field: Field): AnyValue => {
    if ("type" in field) {
      return samples[field.type];
    }
    return field.group === "*"
      ? [sampleGroup(table, "ControllerIdxSigs"), sampleGroup(table, "SealSourceCouples")]
      : (sampleGroup(table, field.group) as AnyValue);
  };
  const sampled = Object.fromEntries(item.map((field) => [field.name, sample(field)]));
  const repeats = !item.some((field) => "group" in field && field.group === "*");
  return { type: "group", name, items: repeats ? [sampled, sampled] : [sampled] };
}

const encodeText = (items: Item<typeof v1>[]) => decodeUtf8(new Encoder().encode(items));
const seals = (length: number): GroupContent<typeof v1> => ({
  type: "group",
  name: "SealSourceCouples",
  items: Array.from({ length }, () => ({ snu: { code: "0A", value: 1n }, digest })),
});

describe(basename(import.meta.url), () => {
  for (const [version, table] of [
    ["v1", v1],
    ["v2", v2],
  ] as const) {
    for (const domain of ["text", "binary"] as const) {
      test(`should round-trip every ${version} group in ${domain}`, () => {
        const groups = Object.keys(table.groups).map((name) => sampleGroup(table, name));
        const bytes = new Encoder({ table, domain, genus: false }).encode(groups as Item<typeof table>[]);
        assert.deepEqual(new Decoder({ tables: [table] }).decode(bytes), groups);
      });
    }
  }

  describe("genus", () => {
    const group = sampleGroup(v2, "SealSourceCouples") as Item<typeof v2>;
    const starts = (bytes: Uint8Array) => decodeUtf8(bytes.slice(0, 8));

    test("should start a v2 stream with a genus code once", () => {
      const encoder = new Encoder({ table: v2 });
      assert.equal(encoder.encode([]).length, 0);
      assert.equal(starts(encoder.encode([group])), "-_AAACAA");
      assert.ok(starts(encoder.encode([group])).startsWith("-S"));
    });

    test("should not repeat a genus code the stream already has", () => {
      const first = new Encoder({ table: v2 }).encode([group]);
      const items = new Decoder({ tables: [v2] }).decode(first);
      assert.deepEqual(new Encoder({ table: v2 }).encode(items), first);
    });

    test("should follow the genus option", () => {
      assert.ok(starts(new Encoder({ table: v2, genus: false }).encode([group])).startsWith("-S"));
      assert.equal(starts(new Encoder({ genus: true }).encode([seals(1)])), "-_AAABAA");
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
    const write = (type: string, value: object) =>
      decodeUtf8(new Encoder({ type: type as "key" }).encode([value as { code: string; value: Uint8Array }]));

    test("should encode single values without a genus code", () => {
      const encoder = new Encoder({ table: v2, type: "number" });
      assert.equal(decodeUtf8(encoder.encode([{ code: "M", value: 5n }])), "MAAF");
      const binary = new Encoder({ type: "number", domain: "binary" });
      assert.deepEqual(binary.encode([{ code: "M", value: 5n }]), decodeBase64Url("MAAF"));
    });

    test("should pick the variable code that fits", () => {
      assert.equal(write("path", { code: "4A", value: "-e-acdc" }), "4AACA-e-acdc");
      assert.equal(write("path", { code: "4A", value: "-a-b" }), "4AAB-a-b");
      assert.equal(write("path", { code: "4A", value: "-ab-c" }), "6AACAAA-ab-c");
      assert.ok(write("path", { code: "4B", value: "é".repeat(8000) }).startsWith("9AAB"));
    });

    test("should keep a large code for a small value", () => {
      const text = "7AAAAAAB-a-b";
      assert.equal(write("path", new Decoder({ type: "path" }).decode(text)[0]), text);
    });

    test("should throw on values that do not fit", () => {
      const raw = new Uint8Array(64);
      for (const [type, value, error] of [
        ["key", { code: "D", value: new Uint8Array(31) }, /Invalid key: Expected 32 bytes for code D, got 31/],
        ["key", { code: "E", value: new Uint8Array(32) }, /Invalid key: Unexpected code E/],
        ["key", { code: "D", value: "text" }, /Expected a value of format bytes/],
        ["number", { code: "M", value: 65536n }, /at most 2 bytes/],
        ["number", { code: "M", value: -1n }, /at most 2 bytes/],
        ["date", { code: "1AAG", value: "2021-06-27T21:26:21.233Z" }, /Expected a date like/],
        ["tag", { code: "X", value: "ab" }, /Expected 3 characters/],
        ["tag", { code: "X", value: "a b" }, /Expected base64 characters/],
        ["path", { code: "4A", value: "Abcd" }, /leading A/],
        ["indexedSignature", { code: "A", value: raw, index: 64 }, /too big/],
        ["indexedSignature", { code: "A", value: raw, index: -1 }, /positive integer/],
        ["indexedSignature", { code: "A", value: raw, index: 1, ondex: 2 }, /Expected ondex 1/],
        ["indexedSignature", { code: "2A", value: raw, index: 1 }, /Expected an ondex/],
        ["indexedSignature", { code: "2B", value: raw, index: 1, ondex: 1 }, /Expected no ondex/],
      ] as const) {
        assert.throws(() => write(type, value), error);
      }
    });
  });

  test("should throw on groups that do not match the table", () => {
    const encode = (item: object) => encodeText([item as Item<typeof v1>]);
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
