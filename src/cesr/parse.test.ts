import assert from "node:assert/strict";
import { basename } from "node:path";
import { ReadableStream } from "node:stream/web";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { nativeEvents } from "../../test_utils/native-events.ts";
import { concat } from "./array-utils.ts";
import { decodeBase64Url, encodeBase64Int } from "./base64.ts";
import type { Message } from "./message.ts";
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

function readAll(input: ParseInput): Promise<Message[]> {
  return Array.fromAsync(parse(input));
}

function groupNames(message: Message): string[] {
  return message.attachments.map((group) => (group.type === "group" ? group.name : group.type));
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

    test("should read attachments cut at any byte", async () => {
      const bytes = encodeUtf8(`${LEGACY}-AAC${SIG0}${SIG1}-GAB${SEAL}${LEGACY}`);
      const expected = await readAll(bytes);

      assert.equal(expected.length, 2);
      assert.equal(expected[0].text, LEGACY);
      assert.deepEqual(groupNames(expected[0]), ["ControllerIdxSigs", "SealSourceCouples"]);
      assert.equal(expected[1].text, LEGACY);
      assert.deepEqual(expected[1].attachments, []);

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
      const expected = await readAll(text);

      assert.equal(expected.length, 1);
      assert.deepEqual(expected[0].encode(), bytes);
      assert.deepEqual(await readAll(bytes), expected);
      assert.deepEqual(await readAll(bytes.buffer), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 50))), expected);
      assert.deepEqual(await readAll(new Response(text).body ?? ""), expected);
    });

    test("should read from an async iterable that is not a stream", async () => {
      const text = `${LEGACY}-AAB${SIG0}`;

      async function* chunks() {
        yield* chunk(encodeUtf8(text), 50);
      }

      assert.deepEqual(await readAll(chunks()), await readAll(text));
    });

    test("should read nothing from an empty stream", async () => {
      assert.deepEqual(await readAll(""), []);
      assert.deepEqual(await readAll(ReadableStream.from([])), []);
      assert.deepEqual(await readAll(ReadableStream.from([new Uint8Array(0)])), []);
    });

    test("should give the complete messages before it throws on malformed attachments", async () => {
      const messages = parse(`${LEGACY}-AAB${SIG0}${LEGACY}-AAB${SIG0}!!!!`);

      assert.deepEqual(groupNames((await messages.next()).value), ["ControllerIdxSigs"]);
      await assert.rejects(messages.next(), /Expected a count code/);
    });

    test("should give the complete messages before it throws on a stream that is cut off", async () => {
      const messages = parse(`${LEGACY}-AAB${SIG0}${LEGACY}-AAB`);

      assert.deepEqual(groupNames((await messages.next()).value), ["ControllerIdxSigs"]);
      await assert.rejects(messages.next(), /Unexpected end of input/);
    });

    test("should throw on a body that is cut off", async () => {
      await assert.rejects(readAll(LEGACY.slice(0, -1)), /Unexpected end of input/);
    });

    test("should throw on attachments before a message", async () => {
      await assert.rejects(readAll(`-AAB${SIG0}${LEGACY}`), /Found attachments before a message/);
      await assert.rejects(readAll(`-AAB${SIG0}`), /Found attachments before a message/);
    });

    test("should throw when a second version string replaces the first", async () => {
      const body = '{"v":"KERI10JSON000023_","v":12345}';

      await assert.rejects(readAll(body), /The message has no version string/);
    });

    test("should give a message as soon as the next one starts", async () => {
      let delivered = 0;
      async function* chunks() {
        for (const text of [LEGACY, LEGACY.slice(0, 1), LEGACY.slice(1)]) {
          delivered++;
          yield encodeUtf8(text);
        }
      }

      await parse(chunks()).next();
      assert.equal(delivered, 2);
    });

    test("should cancel the stream when the reader stops early", async () => {
      let cancelled = false;
      const stream = new ReadableStream<Uint8Array>({
        pull: (controller) => controller.enqueue(encodeUtf8(LEGACY)),
        cancel: () => {
          cancelled = true;
        },
      });

      for await (const message of parse(stream)) {
        assert.equal(message.text, LEGACY);
        break;
      }
      assert.ok(cancelled);
    });

    test("should limit how much it holds of a group", async () => {
      const chunks = [`${LEGACY}-AAE${SIG0}`, SIG0, SIG0].map(encodeUtf8);
      const messages = parse(ReadableStream.from(chunks), { maxBuffer: 200 });
      await assert.rejects(messages.next(), /Unfinished message exceeds 200 bytes/);
    });

    test("should limit how much it holds of a message with many groups", async () => {
      const group = `-AAB${SIG0}`;
      const messages = parse(ReadableStream.from([LEGACY, group, group].map(encodeUtf8)), { maxBuffer: 200 });
      await assert.rejects(messages.next(), /Unfinished message exceeds 200 bytes/);
    });

    test("should not count finished messages towards the limit", async () => {
      const bytes = encodeUtf8(`${LEGACY}-AAB${SIG0}`);
      const stream = ReadableStream.from([bytes, bytes, bytes]);
      const messages = await Array.fromAsync(parse(stream, { maxBuffer: 200 }));
      assert.equal(messages.length, 3);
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
      const [message] = await readAll(`${LEGACY}${V1_SIGS}`);

      assert.deepEqual(groupNames(message), ["ControllerIdxSigs"]);
    });

    test("should throw on a v2 group by default", async () => {
      await assert.rejects(readAll(`${LEGACY}-KAW`), /Unknown group -K/);
    });

    test("should follow genus codes, and leave them out", async () => {
      const [message] = await readAll(`${LEGACY}-_AAACAA${V2_SIGS}-_AAABAA${V1_SIGS}`);

      assert.deepEqual(groupNames(message), ["ControllerIdxSigs", "ControllerIdxSigs"]);
    });

    test("should read v2 groups after a body with genus version 2", async () => {
      const [message] = await readAll(`${SPEC_V2}${V2_SIGS}`);

      assert.deepEqual(groupNames(message), ["ControllerIdxSigs"]);
    });

    test("should read v1 groups after a v2 body with genus version 1", async () => {
      const [message] = await readAll(`${SPEC_V2_GENUS_V1}${V1_SIGS}`);

      assert.deepEqual(groupNames(message), ["ControllerIdxSigs"]);
    });

    test("should go back to the version of the stream for a legacy body", async () => {
      const [, second] = await readAll(`${SPEC_V2}${V2_SIGS}${LEGACY}${V1_SIGS}`);
      const [message] = await readAll(`-_AAACAA${LEGACY}${V2_SIGS}`);

      assert.deepEqual(groupNames(second), ["ControllerIdxSigs"]);
      assert.deepEqual(groupNames(message), ["ControllerIdxSigs"]);
    });

    test("should throw on versions without a table", async () => {
      await assert.rejects(readAll("-_AAADAA"), /No table for genus AAA version 3/);
      await assert.rejects(readAll("-_ABCBAA"), /No table for genus ABC version 1/);
    });

    test("should switch tables inside an attachment group", async () => {
      const nested = `-_AAABAA${V1_SIGS}`;
      const group = `-C${encodeBase64Int(nested.length / 4, 2)}${nested}`;
      const [message] = await readAll(`${SPEC_V2}${group}${V2_SIGS}`);

      assert.deepEqual(groupNames(message), ["AttachmentGroup", "ControllerIdxSigs"]);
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
