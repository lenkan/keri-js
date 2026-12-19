import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeBase64Url, encodeBase64Int } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import type { IndexedSignature, Primitive } from "./frames.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

const SIG0 = `AA${"B".repeat(86)}`;
const DIGEST = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const NUMBER = `0A${"A".repeat(21)}B`;
const SEAL = NUMBER + DIGEST;

/** A body whose size is the one its version string declares */
function inceptionBody(version: VersionString): string {
  const text = `{"v":"${version.text}","t":"icp"}`;
  return text.replace(version.text, new VersionString({ ...version, size: text.length }).text);
}

const LEGACY = inceptionBody(new VersionString({ protocol: "KERI" }));
const SPEC_V2 = inceptionBody(
  new VersionString({ protocol: "KERI", major: 2, legacy: false, genus: { major: 2, minor: 0 } }),
);

function decode(text: string) {
  return new Decoder().decode(text);
}

function names(frames: readonly { type: string; name?: string }[]) {
  return frames.map((frame) => frame.name ?? frame.type);
}

function nestedGroups(depth: number): string {
  const content = depth === 0 ? "" : nestedGroups(depth - 1);
  return `-V${encodeBase64Int(content.length / 4, 2)}${content}`;
}

describe(basename(import.meta.url), () => {
  describe("input", () => {
    test("should read one version only", () => {
      const decoder = new Decoder({ table: v2 });
      assert.deepEqual(names(decoder.decode(`-_AAACAA${SPEC_V2}-KAW${SIG0}`)), ["genus", "body", "ControllerIdxSigs"]);
      assert.throws(() => decoder.decode("-_AAABAA"), /No table for genus AAA version 1/);
      assert.throws(() => decode("-_AAACAA"), /No table for genus AAA version 2/);
      assert.throws(() => decode(SPEC_V2), /No table for genus AAA version 2/);
    });

    test("should be usable after an error", () => {
      const decoder = new Decoder();
      assert.throws(() => decoder.decode(`${LEGACY}!`), /Unexpected end of input/);
      assert.equal(decoder.decode(LEGACY).length, 1);
    });

    test("should throw on an unfinished frame", () => {
      assert.throws(() => decode(LEGACY.slice(0, 3)), /Unexpected end of input/);
      assert.throws(() => decode(LEGACY.slice(0, -1)), /Unexpected end of input/);
      assert.throws(() => decode("-"), /Unexpected end of input/);
      assert.throws(() => decode("-AAB"), /Unexpected end of input/);
      assert.throws(() => decode(`-AAB${SIG0.slice(0, -1)}`), /Unexpected end of input/);
      assert.throws(() => decode("-VAB"), /Unexpected end of input/);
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
      const [frame] = decode(LEGACY);
      assert.ok(frame.type === "body");
      assert.deepEqual(frame.raw, encodeUtf8(LEGACY));
      assert.equal(frame.version.protocol, "KERI");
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
      assert.deepEqual(names(new Decoder({ table: v2 }).decode(text)), ["body"]);
    });

    test("should throw on a malformed version string", () => {
      assert.throws(() => decode(LEGACY.replace('{"v"', '{"w"')), /ersion string/);
      assert.throws(() => decode(LEGACY.replace(/JSON.{6}/, "JSON000000")), /ersion string/);
      assert.throws(() => decode(LEGACY.replace(/JSON.{6}/, "JSONzzzzzz")), /ersion string/);
      assert.throws(() => decode(`{"v":"${"x".repeat(40)}"}`), /ersion string/);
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
      assert.throws(() => new Decoder({ table: v2 }).decode("-0CAAAAA"), /Unsupported count code -0CA/);
    });

    test("should return the content of groups it does not interpret", () => {
      const decoder = new Decoder({ table: v2 });
      const raw = decodeBase64Url(DIGEST);
      assert.deepEqual(decoder.decode(`-DAL${DIGEST}`), [{ type: "group", name: "DatagramSegmentGroup", raw }]);
      assert.deepEqual(decoder.decode(`-dAL${DIGEST}`), [{ type: "unknown", code: "d", raw }]);
      assert.deepEqual(decoder.decode(decodeBase64Url(`-dAL${DIGEST}`)), [{ type: "unknown", code: "d", raw }]);
    });

    test("should throw on a value of the wrong type", () => {
      assert.throws(() => decode(`-GAB${DIGEST}${DIGEST}`), /Expected number, got EEXV/);
      assert.throws(() => decode(`-AAB${DIGEST}`), /Unexpected end of input/);
      assert.throws(() => decode(`-HAB${DIGEST}-BAB${SIG0}`), /Expected ControllerIdxSigs, got WitnessIdxSigs/);
    });

    test("should throw when the count cuts through an item", () => {
      assert.throws(() => new Decoder({ table: v2 }).decode(`-KAV${SIG0}`), /Unexpected end of input/);
    });
  });

  test("should type frames from the table", () => {
    for (const frame of new Decoder().decode(`-AAB${SIG0}-GAB${SEAL}`)) {
      if (frame.type === "group" && frame.name === "ControllerIdxSigs") {
        const sig: IndexedSignature = frame.items[0].sig;
        assert.equal(sig.index, 0);
      }
      if (frame.type === "group" && frame.name === "SealSourceCouples") {
        const snu: Primitive<bigint> = frame.items[0].snu;
        assert.equal(snu.value, 1n);
        // @ts-expect-error
        assert.equal(frame.items[0].prefix, undefined);
      }
    }
  });
});
