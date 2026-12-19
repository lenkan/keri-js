import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { concat } from "./array-utils.ts";
import { decodeBase64Url, encodeBase64Int } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import type { IndexedSignature, Primitive } from "./items.ts";
import { indexedSignatures } from "./tables/indexed-signatures.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { dates, digests, keys, numbers, paths, tags } from "./tables/primitives.ts";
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

function decode(text: string) {
  return new Decoder().decode(text);
}

function names(items: readonly { type: string; name?: string }[]) {
  return items.map((item) => item.name ?? item.type);
}

function decodeChunks(chunks: Uint8Array[]) {
  const decoder = new Decoder();
  const items = chunks.flatMap((bytes) => decoder.decode(bytes, { stream: true }));
  return [...items, ...decoder.decode()];
}

function nestedGroups(depth: number): string {
  const content = depth === 0 ? "" : nestedGroups(depth - 1);
  return `-V${encodeBase64Int(content.length / 4, 2)}${content}`;
}

describe(basename(import.meta.url), () => {
  describe("streams", () => {
    test("should decode alice in chunks", async () => {
      const bytes = await readFixture("alice");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = new Decoder().decode(bytes);

      assert.deepEqual(decodeChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(decodeChunks(chunk(bytes, 100)), expected);
    });

    test("should decode bare groups cut at any byte", () => {
      const bytes = encodeUtf8(`${LEGACY}-AAC${SIG0}${SIG1}-GAB${SEAL}${LEGACY}`);
      const expected = new Decoder().decode(bytes);
      assert.deepEqual(names(expected), ["body", "ControllerIdxSigs", "SealSourceCouples", "body"]);

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(decodeChunks([bytes.slice(0, cut), bytes.slice(cut)]), expected);
      }
    });

    test("should decode binary groups between text", () => {
      const binary = decodeBase64Url(`-AAB${SIG0}-GAB${SEAL}`);
      const bytes = concat(concat(encodeUtf8(LEGACY), binary), encodeUtf8(`${LEGACY}-AAB${SIG1}`));
      const expected = decode(`${LEGACY}-AAB${SIG0}-GAB${SEAL}${LEGACY}-AAB${SIG1}`);

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(decodeChunks([bytes.slice(0, cut), bytes.slice(cut)]), expected);
      }
    });

    test("should throw on an unfinished item", () => {
      assert.throws(() => decode(LEGACY.slice(0, 3)), /Unexpected end of input/);
      assert.throws(() => decode(LEGACY.slice(0, -1)), /Unexpected end of input/);
      assert.throws(() => decode("-"), /Unexpected end of input/);
      assert.throws(() => decode("-AAB"), /Unexpected end of input/);
      assert.throws(() => decode(`-AAB${SIG0.slice(0, -1)}`), /Unexpected end of input/);
      assert.throws(() => decode("-VAB"), /Unexpected end of input/);
    });

    test("should return what precedes a malformed item, then throw until it is restarted", () => {
      const decoder = new Decoder();
      assert.deepEqual(names(decoder.decode(`${LEGACY}-AAB${SIG0}!`, { stream: true })), ["body", "ControllerIdxSigs"]);
      assert.throws(() => decoder.decode(LEGACY, { stream: true }), /Expected a count code/);
      assert.throws(() => decoder.decode(), /Expected a count code/);
      assert.equal(decoder.decode(LEGACY).length, 1);
    });

    test("should limit how much it holds", () => {
      const decoder = new Decoder({ maxBuffer: 200 });
      decoder.decode(`-AAE${SIG0}`, { stream: true });
      decoder.decode(SIG0, { stream: true });
      assert.throws(() => decoder.decode(SIG0, { stream: true }), /Unfinished item exceeds 200 bytes/);

      const complete = new Decoder({ maxBuffer: 200 });
      assert.equal(complete.decode(`-AAD${SIG0}${SIG0}${SIG0}`, { stream: true }).length, 1);
    });

    test("should limit how deep groups are nested", () => {
      assert.equal(decode(nestedGroups(32)).length, 1);
      assert.throws(() => decode(nestedGroups(33)), /nested more than 32 deep/);
    });

    test("should reject what is not supported", () => {
      assert.throws(() => decode("_AAA"), /Op codes/);
      assert.throws(() => decode("\n-AAA"), /Annotated/);
      assert.throws(() => new Decoder().decode(Uint8Array.of(0xa1)), /CBOR/);
      assert.throws(() => decode(LEGACY.replace("JSON", "CBOR")), /CBOR/);
    });
  });

  describe("bodies", () => {
    test("should return the bytes it was given", () => {
      const [item] = decode(LEGACY);
      assert.ok(item.type === "body");
      assert.deepEqual(item.raw, encodeUtf8(LEGACY));
      assert.equal(item.version.protocol, "KERI");
    });

    test("should find the end of a version string whose size contains a terminator", () => {
      const size = 63 * 64 + 2;
      const version = new VersionString({
        protocol: "KERI",
        major: 2,
        legacy: false,
        genus: { major: 2, minor: 0 },
        size,
      });
      const start = `{"v":"${version.text}","t":"icp","x":"`;
      const text = `${start}${"x".repeat(size - start.length - 2)}"}`;

      assert.equal(version.text, "KERICAACAAJSONAA_C.");
      assert.equal(text.length, size);
      assert.deepEqual(names(decode(text)), ["body"]);
    });

    test("should throw on a malformed version string", () => {
      assert.throws(() => decode(LEGACY.replace('{"v"', '{"w"')), /ersion string/);
      assert.throws(() => decode(LEGACY.replace(/JSON.{6}/, "JSON000000")), /ersion string/);
      assert.throws(() => decode(LEGACY.replace(/JSON.{6}/, "JSONzzzzzz")), /ersion string/);
      assert.throws(() => decode(`{"v":"${"x".repeat(40)}"}`), /ersion string/);
    });
  });

  describe("versions", () => {
    const V1_SIGS = `-AAB${SIG0}`;
    const V2_SIGS = `-KAW${SIG0}`;

    test("should read v1 until told otherwise", () => {
      assert.deepEqual(names(decode(V1_SIGS)), ["ControllerIdxSigs"]);
      assert.throws(() => decode("-KAW"), /Unknown group -K/);
    });

    test("should follow genus codes", () => {
      const items = decode(`-_AAACAA${V2_SIGS}-_AAABAA${V1_SIGS}`);
      assert.deepEqual(names(items), ["genus", "ControllerIdxSigs", "genus", "ControllerIdxSigs"]);
      assert.deepEqual(items[0], { type: "genus", genus: "AAA", major: 2, minor: 0 });
    });

    test("should follow the genus version of a body", () => {
      assert.deepEqual(names(decode(`${KERIPY1_V2}${V2_SIGS}`)), ["body", "ControllerIdxSigs"]);
      assert.deepEqual(names(decode(`${SPEC_V2}${V2_SIGS}`)), ["body", "ControllerIdxSigs"]);
      assert.deepEqual(names(decode(`${SPEC_V2_GENUS_V1}${V1_SIGS}`)), ["body", "ControllerIdxSigs"]);
    });

    test("should go back to the version of the stream for a legacy body", () => {
      assert.equal(decode(`${SPEC_V2}${V2_SIGS}${LEGACY}${V1_SIGS}`).length, 4);
      assert.equal(decode(`-_AAACAA${LEGACY}${V2_SIGS}`).length, 3);
    });

    test("should throw on versions without a table", () => {
      assert.throws(() => decode("-_AAADAA"), /No table for genus AAA version 3/);
      assert.throws(() => decode("-_ABCBAA"), /No table for genus ABC version 1/);
      assert.throws(() => new Decoder({ tables: [v1] }).decode(SPEC_V2), /No table for genus AAA version 2/);
    });

    test("should switch tables inside an attachment group only", () => {
      const nested = `-_AAABAA${V1_SIGS}`;
      const group = `-C${encodeBase64Int(nested.length / 4, 2)}${nested}`;
      const items = new Decoder({ tables: [v2, v1] }).decode(`${group}${V2_SIGS}`);
      assert.deepEqual(names(items), ["AttachmentGroup", "ControllerIdxSigs"]);

      const pathed = `4AABA-a-${nested}`;
      assert.throws(
        () => new Decoder({ tables: [v2, v1] }).decode(`-P${encodeBase64Int(pathed.length / 4, 2)}${pathed}`),
        /Unexpected genus code/,
      );
    });
  });

  describe("groups", () => {
    test("should read both forms of a large v1 group", () => {
      const sigs = `-A${encodeBase64Int(200, 2)}${SIG0.repeat(200)}`;
      const count = encodeBase64Int(sigs.length / 4, 5);
      const [zero] = decode(`-0V${count}${sigs}`);
      const [dash] = decode(`--V${count}${sigs}`);

      assert.ok(zero.type === "group" && zero.name === "AttachmentGroup");
      assert.deepEqual(zero, dash);
    });

    test("should throw on the large form of KERIpy 1.x in v2", () => {
      assert.throws(() => new Decoder({ tables: [v2] }).decode("-0CAAAAA"), /Unsupported count code -0CA/);
    });

    test("should return the content of groups it does not interpret", () => {
      const decoder = new Decoder({ tables: [v2] });
      const raw = decodeBase64Url(DIGEST);
      assert.deepEqual(decoder.decode(`-DAL${DIGEST}`), [{ type: "group", name: "DatagramSegmentGroup", raw }]);
      assert.deepEqual(decoder.decode(`-dAL${DIGEST}`), [{ type: "unknown", code: "d", raw }]);
      assert.deepEqual(decoder.decode(decodeBase64Url(`-dAL${DIGEST}`)), [{ type: "unknown", code: "d", raw }]);
    });

    test("should throw on a value of the wrong type", () => {
      assert.throws(() => decode(`-GAB${DIGEST}${DIGEST}`), /Expected number, got code E/);
      assert.throws(() => decode(`-AAB${DIGEST}`), /Unexpected end of input/);
      assert.throws(() => decode(`-HAB${DIGEST}-BAB${SIG0}`), /Expected ControllerIdxSigs, got WitnessIdxSigs/);
    });

    test("should throw when the count cuts through an item", () => {
      assert.throws(() => new Decoder({ tables: [v2] }).decode(`-KAV${SIG0}`), /Unexpected end of input/);
    });
  });

  describe("single values", () => {
    test("should decode every format", () => {
      assert.deepEqual(new Decoder({ type: numbers }).decode(NUMBER), [{ code: "0A", value: 1n }]);
      assert.deepEqual(new Decoder({ type: dates }).decode("1AAG2021-06-27T21c26c21d233257p00c00"), [
        { code: "1AAG", value: "2021-06-27T21:26:21.233257+00:00" },
      ]);
      assert.deepEqual(new Decoder({ type: tags }).decode("Xicp0J_a"), [
        { code: "X", value: "icp" },
        { code: "0J", value: "a" },
      ]);
      assert.deepEqual(new Decoder({ type: paths }).decode("4AACA-e-acdc"), [{ code: "4A", value: "-e-acdc" }]);
      assert.equal(new Decoder({ type: keys }).decode(`D${"A".repeat(43)}`)[0].value.length, 32);
    });

    test("should follow KERIpy on when a signature has an ondex", () => {
      const decoder = new Decoder({ type: indexedSignatures });
      function pick(text: string) {
        const [{ code, index, ondex }] = decoder.decode(text + "B".repeat(86));
        return [code, index, ondex];
      }

      assert.deepEqual(pick("AD"), ["A", 3, 3]);
      assert.deepEqual(pick("BD"), ["B", 3, undefined]);
      assert.deepEqual(pick("2AADAE"), ["2A", 3, 4]);
      assert.deepEqual(pick("2BBGAA"), ["2B", 70, undefined]);
      assert.throws(() => pick("2BBGAB"), /Malformed value for code 2B/);
    });

    test("should decode binary values when told to", () => {
      const decoder = new Decoder({ type: digests, domain: "binary" });
      assert.deepEqual(decoder.decode(decodeBase64Url(DIGEST)), new Decoder({ type: digests }).decode(DIGEST));
      assert.throws(() => decoder.decode(DIGEST), /Expected bytes/);
    });

    test("should be usable after an error", () => {
      const decoder = new Decoder({ type: digests });
      assert.throws(() => decoder.decode(DIGEST.slice(0, -1)), /Unexpected end of input/);
      assert.throws(() => decoder.decode(`${DIGEST}!!!!`));
      assert.equal(decoder.decode(DIGEST).length, 1);
    });

    test("should throw on bits that would be lost", () => {
      assert.throws(() => new Decoder({ type: keys }).decode(`D${"_".repeat(43)}`), /Malformed value for code D/);
      assert.throws(() => new Decoder({ type: tags }).decode("0JAa"), /Malformed value for code 0J/);
    });
  });

  test("should type items from the table", () => {
    for (const item of new Decoder().decode(`-AAB${SIG0}-GAB${SEAL}`)) {
      if (item.type === "group" && item.name === "ControllerIdxSigs") {
        const sig: IndexedSignature = item.items[0].sig;
        assert.equal(sig.index, 0);
      }
      if (item.type === "group" && item.name === "SealSourceCouples") {
        const snu: Primitive<bigint> = item.items[0].snu;
        assert.equal(snu.value, 1n);
        // @ts-expect-error
        assert.equal(item.items[0].prefix, undefined);
      }
    }

    // @ts-expect-error
    assert.throws(() => new Decoder({ type: "dat" }).decode("1AAG"));
  });
});
