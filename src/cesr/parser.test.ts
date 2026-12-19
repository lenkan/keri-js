import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { concat } from "./array-utils.ts";
import { decodeBase64Url, encodeBase64Int } from "./base64.ts";
import { Parser } from "./parser.ts";
import { encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const SIG0 = `AA${"B".repeat(86)}`;
const SIG1 = `AB${"B".repeat(86)}`;
const DIGEST = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const NUMBER = `0A${"A".repeat(21)}B`;
const SEAL = NUMBER + DIGEST;

/** A body whose size is the one its version string declares */
function inceptionBody(version: VersionString): string {
  const text = `{"v":"${version.text}","t":"icp"}`;
  return text.replace(version.text, new VersionString({ ...version, size: text.length }).text);
}

const LEGACY = inceptionBody(new VersionString({ protocol: "KERI" }));
const KERIPY1_V2 = inceptionBody(new VersionString({ protocol: "KERI", major: 2, legacy: false }));
const SPEC_V2 = inceptionBody(
  new VersionString({ protocol: "KERI", major: 2, legacy: false, genus: { major: 2, minor: 0 } }),
);
const SPEC_V2_GENUS_V1 = inceptionBody(
  new VersionString({ protocol: "KERI", major: 2, legacy: false, genus: { major: 1, minor: 0 } }),
);

function parse(chunks: (Uint8Array | string)[]) {
  const parser = new Parser();
  const items = chunks.flatMap((bytes) => parser.push(bytes));
  parser.end();
  return items;
}

function parseText(text: string) {
  return parse([text]);
}

function names(items: readonly { type: string; name?: string }[]) {
  return items.map((item) => item.name ?? item.type);
}

describe(basename(import.meta.url), () => {
  describe("streams", () => {
    test("should read alice in chunks", async () => {
      const bytes = await readFixture("alice");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = parse([bytes]);

      assert.deepEqual(parse(chunk(bytes, 1)), expected);
      assert.deepEqual(parse(chunk(bytes, 7)), expected);
      assert.deepEqual(parse(chunk(bytes, 100)), expected);
    });

    test("should read bare groups cut at any byte", () => {
      const bytes = encodeUtf8(`${LEGACY}-AAC${SIG0}${SIG1}-GAB${SEAL}${LEGACY}`);
      const expected = parse([bytes]);
      assert.deepEqual(names(expected), ["body", "ControllerIdxSigs", "SealSourceCouples", "body"]);

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(parse([bytes.slice(0, cut), bytes.slice(cut)]), expected);
      }
    });

    test("should read binary groups between text", () => {
      const binary = decodeBase64Url(`-AAB${SIG0}-GAB${SEAL}`);
      const bytes = concat([encodeUtf8(LEGACY), binary, encodeUtf8(`${LEGACY}-AAB${SIG1}`)]);
      const expected = parseText(`${LEGACY}-AAB${SIG0}-GAB${SEAL}${LEGACY}-AAB${SIG1}`);

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(parse([bytes.slice(0, cut), bytes.slice(cut)]), expected);
      }
    });

    test("should throw when it ends in the middle of an item", () => {
      const parser = new Parser();
      assert.equal(parser.push(`${LEGACY}-AAB`).length, 1);
      assert.throws(() => parser.end(), /Unexpected end of input/);
    });

    test("should not take more after the end", () => {
      const parser = new Parser();
      parser.end();
      assert.throws(() => parser.push(LEGACY), /The stream has ended/);
    });

    test("should return what precedes a malformed item, then throw", () => {
      const parser = new Parser();
      assert.deepEqual(names(parser.push(`${LEGACY}-AAB${SIG0}!`)), ["body", "ControllerIdxSigs"]);
      assert.throws(() => parser.push(LEGACY), /Expected a count code/);
      assert.throws(() => parser.end(), /Expected a count code/);
    });

    test("should limit how much it holds", () => {
      const parser = new Parser({ maxBuffer: 200 });
      parser.push(`-AAE${SIG0}`);
      parser.push(SIG0);
      assert.throws(() => parser.push(SIG0), /Unfinished item exceeds 200 bytes/);
    });

    test("should not count finished items towards the limit", () => {
      const parser = new Parser({ maxBuffer: 200 });
      assert.equal(parser.push(`-AAD${SIG0}${SIG0}${SIG0}`).length, 1);
      assert.equal(parser.push(`-AAD${SIG0}${SIG0}${SIG0}`).length, 1);
      parser.end();
    });
  });

  describe("versions", () => {
    const V1_SIGS = `-AAB${SIG0}`;
    const V2_SIGS = `-KAW${SIG0}`;

    test("should read v1 until told otherwise", () => {
      assert.deepEqual(names(parseText(V1_SIGS)), ["ControllerIdxSigs"]);
      assert.throws(() => parseText("-KAW"), /Unknown group -K/);
    });

    test("should follow genus codes", () => {
      const items = parseText(`-_AAACAA${V2_SIGS}-_AAABAA${V1_SIGS}`);
      assert.deepEqual(names(items), ["genus", "ControllerIdxSigs", "genus", "ControllerIdxSigs"]);
      assert.deepEqual(items[0], { type: "genus", genus: "AAA", major: 2, minor: 0 });
    });

    test("should follow the genus version of a body", () => {
      assert.deepEqual(names(parseText(`${KERIPY1_V2}${V2_SIGS}`)), ["body", "ControllerIdxSigs"]);
      assert.deepEqual(names(parseText(`${SPEC_V2}${V2_SIGS}`)), ["body", "ControllerIdxSigs"]);
      assert.deepEqual(names(parseText(`${SPEC_V2_GENUS_V1}${V1_SIGS}`)), ["body", "ControllerIdxSigs"]);
    });

    test("should go back to the version of the stream for a legacy body", () => {
      assert.equal(parseText(`${SPEC_V2}${V2_SIGS}${LEGACY}${V1_SIGS}`).length, 4);
      assert.equal(parseText(`-_AAACAA${LEGACY}${V2_SIGS}`).length, 3);
    });

    test("should throw on versions without a table", () => {
      assert.throws(() => parseText("-_AAADAA"), /No table for genus AAA version 3/);
      assert.throws(() => parseText("-_ABCBAA"), /No table for genus ABC version 1/);
    });

    test("should switch tables inside an attachment group only", () => {
      const nested = `-_AAABAA${V1_SIGS}`;
      const group = `-C${encodeBase64Int(nested.length / 4, 2)}${nested}`;
      const items = parseText(`-_AAACAA${group}${V2_SIGS}`);
      assert.deepEqual(names(items), ["genus", "AttachmentGroup", "ControllerIdxSigs"]);

      const pathed = `4AABA-a-${nested}`;
      assert.throws(
        () => parseText(`-_AAACAA-P${encodeBase64Int(pathed.length / 4, 2)}${pathed}`),
        /Unexpected genus code/,
      );
    });
  });
});
