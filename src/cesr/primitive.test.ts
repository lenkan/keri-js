import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, indexedSig, KEY, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import type { TablePrimitive } from "./frames.ts";
import { decodePrimitive, encodePrimitive, slicePrimitive } from "./primitive.ts";
import { indexedSignatures } from "./tables/indexed-signatures.ts";
import { dates, digests, identifiers, keys, numbers, paths, signatures, tags } from "./tables/primitives.ts";
import type { CodeTable } from "./tables/table.ts";

/** Without the type check, to pass values that do not fit */
function encodeValue(table: CodeTable, value: object): string {
  return encodePrimitive(table, value as TablePrimitive<CodeTable>);
}

describe(basename(import.meta.url), () => {
  test("should read and write an identifier that is a key", () => {
    const id = decodePrimitive(identifiers, AID);
    assert.equal(id.code, "D");
    assert.equal(encodePrimitive(identifiers, id), AID);
  });

  test("should read and write an identifier that is a digest", () => {
    const id = decodePrimitive(identifiers, SAID);
    assert.equal(id.code, "E");
    assert.equal(encodePrimitive(identifiers, id), SAID);
  });

  test("should read and write a key", () => {
    assert.equal(encodePrimitive(keys, decodePrimitive(keys, KEY)), KEY);
  });

  test("should read and write a digest", () => {
    assert.equal(encodePrimitive(digests, decodePrimitive(digests, SAID)), SAID);
  });

  test("should read and write a signature", () => {
    assert.equal(encodePrimitive(signatures, decodePrimitive(signatures, SIGNATURE)), SIGNATURE);
  });

  test("should read and write an indexed signature", () => {
    const signature = decodePrimitive(indexedSignatures, indexedSig(3));
    assert.equal(signature.index, 3);
    assert.equal(encodePrimitive(indexedSignatures, signature), indexedSig(3));
  });

  test("should read every format", () => {
    assert.deepEqual(decodePrimitive(numbers, "MAAF"), { code: "M", value: 5n });
    assert.deepEqual(decodePrimitive(dates, "1AAG2021-06-27T21c26c21d233257p00c00"), {
      code: "1AAG",
      value: "2021-06-27T21:26:21.233257+00:00",
    });
    assert.deepEqual(decodePrimitive(tags, "Xicp"), { code: "X", value: "icp" });
    assert.deepEqual(decodePrimitive(tags, "0J_a"), { code: "0J", value: "a" });
    assert.deepEqual(decodePrimitive(paths, "4AACA-e-acdc"), { code: "4A", value: "-e-acdc" });
    assert.equal(decodePrimitive(keys, `D${"A".repeat(43)}`).value.length, 32);
  });

  test("should read the ondex of a signature", () => {
    const raw = "B".repeat(86);
    const small = decodePrimitive(indexedSignatures, `AD${raw}`);
    const large = decodePrimitive(indexedSignatures, `2AADAE${raw}`);

    assert.partialDeepStrictEqual(small, { code: "A", index: 3, ondex: 3 });
    assert.partialDeepStrictEqual(large, { code: "2A", index: 3, ondex: 4 });
  });

  test("should read no ondex of a signature for current keys only", () => {
    const raw = "B".repeat(86);
    const small = decodePrimitive(indexedSignatures, `BD${raw}`);
    const large = decodePrimitive(indexedSignatures, `2BBGAA${raw}`);

    assert.partialDeepStrictEqual(small, { code: "B", index: 3 });
    assert.equal(small.ondex, undefined);
    assert.partialDeepStrictEqual(large, { code: "2B", index: 70 });
    assert.equal(large.ondex, undefined);
  });

  test("should throw on an ondex in a signature for current keys only", () => {
    assert.throws(() => decodePrimitive(indexedSignatures, `2BBGAB${"B".repeat(86)}`), /Malformed value for code 2B/);
  });

  test("should throw on bits that would be lost", () => {
    assert.throws(() => decodePrimitive(keys, `D${"_".repeat(43)}`), /Malformed value for code D/);
    assert.throws(() => decodePrimitive(tags, "0JAa"), /Malformed value for code 0J/);
  });

  test("should throw on a code of another table", () => {
    assert.throws(() => decodePrimitive(keys, SAID), /Expected key, got EBBB/);
    assert.throws(() => decodePrimitive(digests, AID), /Expected digest, got DBBB/);
  });

  test("should throw on text that is not exactly one primitive", () => {
    assert.throws(() => decodePrimitive(keys, ""), /Expected key, got/);
    assert.throws(() => decodePrimitive(keys, KEY.slice(0, -1)), /Expected 44 characters for code B, got 43/);
    assert.throws(() => decodePrimitive(keys, KEY + KEY), /Expected 44 characters for code B, got 88/);
    assert.throws(() => decodePrimitive(paths, "4AAB-a-b4AAB-a-b"), /Malformed value for code 4A/);
    assert.throws(() => decodePrimitive(paths, "4AAB-a-"), /Malformed value for code 4A/);
  });

  test("should pick the variable code that fits", () => {
    assert.equal(encodeValue(paths, { code: "4A", value: "-e-acdc" }), "4AACA-e-acdc");
    assert.equal(encodeValue(paths, { code: "4A", value: "-a-b" }), "4AAB-a-b");
    assert.equal(encodeValue(paths, { code: "4A", value: "-ab-c" }), "6AACAAA-ab-c");
    assert.ok(encodeValue(paths, { code: "4B", value: "é".repeat(8000) }).startsWith("9AAB"));
  });

  test("should keep a large code for a small value", () => {
    const text = "7AAAAAAB-a-b";
    assert.equal(encodeValue(paths, decodePrimitive(paths, text)), text);
  });

  test("should throw on values that do not fit", () => {
    const raw = new Uint8Array(64);
    assert.throws(
      () => encodeValue(keys, { code: "D", value: new Uint8Array(31) }),
      /Expected 32 bytes for code D, got 31/,
    );
    assert.throws(() => encodeValue(keys, { code: "E", value: new Uint8Array(32) }), /Unexpected code E/);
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

  test("should slice the primitive that a text starts with", () => {
    assert.equal(slicePrimitive(identifiers, SAID + AID), SAID);
    assert.equal(slicePrimitive(paths, `4AADA1s2c1s2c1s2${AID}`), "4AADA1s2c1s2c1s2");
  });

  test("should throw on slicing a primitive that is cut off", () => {
    assert.throws(() => slicePrimitive(identifiers, SAID.slice(0, -1)), /Expected 44 characters for code E, got 43/);
    assert.throws(() => slicePrimitive(paths, "4AADA1s2"), /Expected 16 characters for code 4A, got 8/);
  });
});
