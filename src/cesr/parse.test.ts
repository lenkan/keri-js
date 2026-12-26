import assert from "node:assert/strict";
import { basename } from "node:path";
import { ReadableStream } from "node:stream/web";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { nativeEvents } from "../../test_utils/native-events.ts";
import { concat } from "./array-utils.ts";
import { decodeBase64Url, encodeBase64Int } from "./base64.ts";
import { Decoder } from "./decoder.ts";
import type { Frame } from "./frames.ts";
import { type ParseInput, parse } from "./parse.ts";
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
const SPEC_V2 = inceptionBody(
  new VersionString({ protocol: "KERI", major: 2, legacy: false, genus: { major: 2, minor: 0 } }),
);
const SPEC_V2_GENUS_V1 = inceptionBody(
  new VersionString({ protocol: "KERI", major: 2, legacy: false, genus: { major: 1, minor: 0 } }),
);

function readAll(input: ParseInput): Promise<Frame[]> {
  return Array.fromAsync(parse(input));
}

describe(basename(import.meta.url), () => {
  describe("streams", () => {
    test("should read alice in chunks", async () => {
      const bytes = await readFixture("alice");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = await readAll(bytes);

      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read bare groups cut at any byte", async () => {
      const bytes = encodeUtf8(`${LEGACY}-AAC${SIG0}${SIG1}-GAB${SEAL}${LEGACY}`);
      const expected = await readAll(bytes);

      assert.equal(expected.length, 4);
      assert.partialDeepStrictEqual(expected[0], { type: "body" });
      assert.partialDeepStrictEqual(expected[1], { type: "group", name: "ControllerIdxSigs" });
      assert.partialDeepStrictEqual(expected[2], { type: "group", name: "SealSourceCouples" });
      assert.partialDeepStrictEqual(expected[3], { type: "body" });

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(await readAll(ReadableStream.from([bytes.slice(0, cut), bytes.slice(cut)])), expected);
      }
    });

    test("should read binary groups between text", async () => {
      const binary = decodeBase64Url(`-AAB${SIG0}-GAB${SEAL}`);
      const bytes = concat([encodeUtf8(LEGACY), binary, encodeUtf8(`${LEGACY}-AAB${SIG1}`)]);
      const expected = await readAll(`${LEGACY}-AAB${SIG0}-GAB${SEAL}${LEGACY}-AAB${SIG1}`);

      for (let cut = 0; cut <= bytes.length; cut++) {
        assert.deepEqual(await readAll(ReadableStream.from([bytes.slice(0, cut), bytes.slice(cut)])), expected);
      }
    });

    test("should read from every kind of input", async () => {
      const text = `${LEGACY}-AAB${SIG0}`;
      const bytes = encodeUtf8(text);
      const expected = new Decoder().decode(text);

      assert.deepEqual(await readAll(text), expected);
      assert.deepEqual(await readAll(bytes), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 50))), expected);
      assert.deepEqual(await readAll(new Response(text).body ?? ""), expected);
    });

    test("should read from an async iterable that is not a stream", async () => {
      const text = `${LEGACY}-AAB${SIG0}`;

      async function* chunks() {
        yield* chunk(encodeUtf8(text), 50);
      }

      assert.deepEqual(await readAll(chunks()), new Decoder().decode(text));
    });

    test("should read nothing from an empty stream", async () => {
      assert.deepEqual(await readAll(""), []);
      assert.deepEqual(await readAll(ReadableStream.from([])), []);
      assert.deepEqual(await readAll(ReadableStream.from([new Uint8Array(0)])), []);
    });

    test("should give the complete frames before it throws on a malformed one", async () => {
      const frames = parse(`${LEGACY}-AAB${SIG0}!!!!`);

      assert.equal((await frames.next()).value.type, "body");
      assert.equal((await frames.next()).value.name, "ControllerIdxSigs");
      await assert.rejects(frames.next(), /Expected a count code/);
    });

    test("should give the complete frames before it throws on a stream that is cut off", async () => {
      const frames = parse(`${LEGACY}-AAB`);

      assert.equal((await frames.next()).value.type, "body");
      await assert.rejects(frames.next(), /Unexpected end of input/);
    });

    test("should give a frame as soon as it is complete", async () => {
      let delivered = 0;
      async function* chunks() {
        for (const bytes of [encodeUtf8(LEGACY), encodeUtf8(LEGACY)]) {
          delivered++;
          yield bytes;
        }
      }

      await parse(chunks()).next();
      assert.equal(delivered, 1);
    });

    test("should cancel the stream when the reader stops early", async () => {
      let cancelled = false;
      const stream = new ReadableStream<Uint8Array>({
        pull: (controller) => controller.enqueue(encodeUtf8(LEGACY)),
        cancel: () => {
          cancelled = true;
        },
      });

      for await (const frame of parse(stream)) {
        assert.equal(frame.type, "body");
        break;
      }
      assert.ok(cancelled);
    });

    test("should limit how much it holds", async () => {
      const chunks = [`-AAE${SIG0}`, SIG0, SIG0].map(encodeUtf8);
      const frames = parse(ReadableStream.from(chunks), { maxBuffer: 200 });
      await assert.rejects(frames.next(), /Unfinished frame exceeds 200 bytes/);
    });

    test("should not count finished frames towards the limit", async () => {
      const group = encodeUtf8(`-AAD${SIG0}${SIG0}${SIG0}`);
      const frames = await Array.fromAsync(parse(ReadableStream.from([group, group]), { maxBuffer: 200 }));
      assert.equal(frames.length, 2);
    });
  });

  describe("native bodies", () => {
    const { icp, rot, ixn } = nativeEvents;
    const text = `-_AAACAA${icp.text}${rot.text}${ixn.text}`;
    const expected = [
      { type: "genus", genus: "AAA", major: 2, minor: 0 },
      { type: "group", name: "FixBodyGroup", raw: decodeBase64Url(icp.text.slice(4)) },
      { type: "group", name: "FixBodyGroup", raw: decodeBase64Url(rot.text.slice(4)) },
      { type: "group", name: "FixBodyGroup", raw: decodeBase64Url(ixn.text.slice(4)) },
    ];

    test("should read them as groups in text", async () => {
      assert.deepEqual(await readAll(text), expected);
    });

    test("should read them as groups in binary", async () => {
      assert.deepEqual(await readAll(decodeBase64Url(text)), expected);
    });

    test("should read them in chunks", async () => {
      assert.deepEqual(await readAll(ReadableStream.from(chunk(encodeUtf8(text), 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(encodeUtf8(text), 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(decodeBase64Url(text), 7))), expected);
    });

    test("should read the signatures after one", async () => {
      const frames = await readAll(`-_AAACAA${ixn.text}-KAW${SIG0}`);

      assert.equal(frames.length, 3);
      assert.deepEqual(frames[1], expected[3]);
      assert.partialDeepStrictEqual(frames[2], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should throw on one that is cut off", async () => {
      await assert.rejects(readAll(`-_AAACAA${ixn.text.slice(0, -4)}`), /Unexpected end of input/);
    });
  });

  describe("versions", () => {
    const V1_SIGS = `-AAB${SIG0}`;
    const V2_SIGS = `-KAW${SIG0}`;

    test("should read v1 groups by default", async () => {
      const frames = await readAll(V1_SIGS);

      assert.equal(frames.length, 1);
      assert.partialDeepStrictEqual(frames[0], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should throw on a v2 group by default", async () => {
      await assert.rejects(readAll("-KAW"), /Unknown group -K/);
    });

    test("should follow genus codes", async () => {
      const frames = await readAll(`-_AAACAA${V2_SIGS}-_AAABAA${V1_SIGS}`);

      assert.equal(frames.length, 4);
      assert.deepEqual(frames[0], { type: "genus", genus: "AAA", major: 2, minor: 0 });
      assert.partialDeepStrictEqual(frames[1], { type: "group", name: "ControllerIdxSigs" });
      assert.deepEqual(frames[2], { type: "genus", genus: "AAA", major: 1, minor: 0 });
      assert.partialDeepStrictEqual(frames[3], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should read v2 groups after a body with genus version 2", async () => {
      const frames = await readAll(`${SPEC_V2}${V2_SIGS}`);

      assert.equal(frames.length, 2);
      assert.partialDeepStrictEqual(frames[0], { type: "body" });
      assert.partialDeepStrictEqual(frames[1], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should read v1 groups after a v2 body with genus version 1", async () => {
      const frames = await readAll(`${SPEC_V2_GENUS_V1}${V1_SIGS}`);

      assert.equal(frames.length, 2);
      assert.partialDeepStrictEqual(frames[0], { type: "body" });
      assert.partialDeepStrictEqual(frames[1], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should go back to the version of the stream for a legacy body", async () => {
      assert.equal((await readAll(`${SPEC_V2}${V2_SIGS}${LEGACY}${V1_SIGS}`)).length, 4);
      assert.equal((await readAll(`-_AAACAA${LEGACY}${V2_SIGS}`)).length, 3);
    });

    test("should throw on versions without a table", async () => {
      await assert.rejects(readAll("-_AAADAA"), /No table for genus AAA version 3/);
      await assert.rejects(readAll("-_ABCBAA"), /No table for genus ABC version 1/);
    });

    test("should switch tables inside an attachment group", async () => {
      const nested = `-_AAABAA${V1_SIGS}`;
      const group = `-C${encodeBase64Int(nested.length / 4, 2)}${nested}`;
      const frames = await readAll(`-_AAACAA${group}${V2_SIGS}`);

      assert.equal(frames.length, 3);
      assert.partialDeepStrictEqual(frames[0], { type: "genus", major: 2 });
      assert.partialDeepStrictEqual(frames[1], { type: "group", name: "AttachmentGroup" });
      assert.partialDeepStrictEqual(frames[2], { type: "group", name: "ControllerIdxSigs" });
    });

    test("should throw on a genus code inside any other group", async () => {
      const pathed = `4AABA-a--_AAABAA${V1_SIGS}`;
      await assert.rejects(
        readAll(`-_AAACAA-P${encodeBase64Int(pathed.length / 4, 2)}${pathed}`),
        /Unexpected genus code/,
      );
    });
  });
});
