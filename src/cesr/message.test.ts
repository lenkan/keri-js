import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import { concat } from "./array-utils.ts";
import { Message } from "./message.ts";
import { parse } from "./parse.ts";
import { encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

async function readMessages(bytes: Uint8Array): Promise<Message[]> {
  const messages: Message[] = [];
  for await (const frame of parse(bytes)) {
    if (frame.type === "body") {
      messages.push(new Message(frame.raw));
    } else {
      const last = messages.pop() as Message;
      messages.push(new Message(last, { attachments: [...last.attachments, frame] }));
    }
  }
  return messages;
}

describe(basename(import.meta.url), () => {
  describe("from a body", () => {
    test("should write the size in the version string", () => {
      const message = new Message({ v: "KERI10JSON000000_", t: "icp" });

      assert.equal(message.text, '{"v":"KERI10JSON000023_","t":"icp"}');
      assert.deepEqual(message.body, { v: "KERI10JSON000023_", t: "icp" });
      assert.equal(message.version.size, message.raw.length);
    });

    test("should write the size in a version 2 string", () => {
      const message = new Message({ v: "KERICAACAAJSONAAAA.", a: 1 });

      assert.equal(message.text, '{"v":"KERICAACAAJSONAAAh.","a":1}');
    });

    test("should replace a size that is wrong", () => {
      const message = new Message({ v: "KERI10JSONffffff_", t: "icp" });

      assert.equal(message.text, '{"v":"KERI10JSON000023_","t":"icp"}');
    });

    test("should count bytes, and not characters", () => {
      const message = new Message({ v: "KERI10JSON000000_", t: "Å" });

      assert.equal(message.text, '{"v":"KERI10JSON000022_","t":"Å"}');
    });

    test("should write the version string first", () => {
      const message = new Message({ t: "icp", v: "KERI10JSON000000_" });

      assert.equal(message.text, '{"v":"KERI10JSON000023_","t":"icp"}');
    });

    test("should not change when the input does", () => {
      const input = { v: VersionString.KERI_LEGACY, a: [{ i: "x" }] };
      const message = new Message(input);

      input.a[0].i = "y";

      assert.equal(message.body.a[0].i, "x");
    });

    test("should throw on an invalid version string", () => {
      assert.throws(() => new Message({ v: "KERI" }), /Invalid version string format/);
    });

    test("should throw on CBOR", () => {
      assert.throws(() => new Message({ v: "KERI10CBOR000000_" }), /Unsupported encoding kind "CBOR"/);
    });

    test("should throw on CESR", () => {
      assert.throws(() => new Message({ v: "KERICAACAACESRAAAA." }), /Unsupported encoding kind "CESR"/);
    });
  });

  describe("from bytes", () => {
    test("should keep the bytes as they are", () => {
      const text = '{"v":"KERI10JSON000025_", "t": "icp"}';

      const message = new Message(encodeUtf8(text));

      assert.equal(message.text, text);
      assert.equal(message.body.t, "icp");
    });

    test("should not change when the input does", () => {
      const bytes = encodeUtf8('{"v":"KERI10JSON000023_","t":"icp"}');
      const message = new Message(bytes);

      bytes.fill(0);

      assert.equal(message.text, '{"v":"KERI10JSON000023_","t":"icp"}');
    });

    test("should throw when the size is not that of the bytes", () => {
      assert.throws(
        () => new Message(encodeUtf8('{"v":"KERI10JSON000024_","t":"icp"}')),
        /Version string KERI10JSON000024_ says 36 bytes, got 35/,
      );
    });

    test("should throw without a version string", () => {
      assert.throws(() => new Message(encodeUtf8('{"t":"icp"}')), /The message has no version string/);
    });

    test("should throw on JSON that is not an object", () => {
      assert.throws(() => new Message(encodeUtf8("null")), /Only messages in JSON are supported/);
    });

    test("should throw on CBOR", () => {
      // {"v": "KERI10CBOR000015_"}
      const bytes = concat([Uint8Array.of(0xa1, 0x61, 0x76, 0x71), encodeUtf8("KERI10CBOR000015_")]);

      assert.throws(() => new Message(bytes), /Only messages in JSON are supported/);
    });

    test("should throw on CESR", () => {
      assert.throws(() => new Message(encodeUtf8("-FAB0OKERICAACAA")), /Only messages in JSON are supported/);
    });
  });

  describe("from a message", () => {
    test("should replace the attachments, and keep the bytes", () => {
      const message = new Message(encodeUtf8('{"v":"KERI10JSON000025_", "t": "icp"}'));

      const other = new Message(message, {
        attachments: [{ type: "group", name: "SealSourceCouples", items: [] }],
      });

      assert.equal(other.raw, message.raw);
      assert.equal(other.body, message.body);
      assert.deepEqual(other.attachments, [{ type: "group", name: "SealSourceCouples", items: [] }]);
      assert.deepEqual(message.attachments, []);
    });

    test("should keep the attachments when none are given", () => {
      const message = new Message(
        { v: VersionString.KERI_LEGACY },
        { attachments: [{ type: "group", name: "SealSourceCouples", items: [] }] },
      );

      assert.deepEqual(new Message(message).attachments, [{ type: "group", name: "SealSourceCouples", items: [] }]);
    });

    test("should remove the attachments when the list is empty", () => {
      const message = new Message(
        { v: VersionString.KERI_LEGACY },
        { attachments: [{ type: "group", name: "SealSourceCouples", items: [] }] },
      );

      assert.deepEqual(new Message(message, { attachments: [] }).attachments, []);
    });
  });

  test("should not let the body be changed", () => {
    const message = new Message({ v: VersionString.KERI_LEGACY, a: [{ i: "x" }] });

    assert.throws(() => {
      message.body.a[0].i = "y";
    }, TypeError);
  });

  describe("encode", () => {
    test("should be only the body without attachments", () => {
      const message = new Message({ v: VersionString.KERI });

      assert.deepEqual(message.encode(), message.raw);
    });

    test("should write the attachments after a version 1 body", async () => {
      const digest = { code: "E", value: new Uint8Array(32).fill(1) } as const;
      const message = new Message(
        { v: VersionString.KERI_LEGACY },
        {
          attachments: [
            { type: "group", name: "SealSourceCouples", items: [{ snu: { code: "0A", value: 5n }, digest }] },
          ],
        },
      );

      const [body, ...attachments] = await Array.fromAsync(parse(message.encode()));

      assert.ok(body.type === "body");
      assert.deepEqual(body.raw, message.raw);
      assert.equal(attachments.length, 1);
      assert.deepEqual(attachments, message.attachments);
    });

    test("should write the attachments after a version 2 body", async () => {
      const digest = { code: "E", value: new Uint8Array(32).fill(1) } as const;
      const message = new Message(
        { v: VersionString.KERI },
        {
          attachments: [
            { type: "group", name: "SealSourceCouples", items: [{ snu: { code: "M", value: 5n }, digest }] },
          ],
        },
      );

      const [body, ...attachments] = await Array.fromAsync(parse(message.encode()));

      assert.ok(body.type === "body");
      assert.deepEqual(body.raw, message.raw);
      assert.equal(attachments.length, 1);
      assert.deepEqual(attachments, message.attachments);
    });

    test("should throw on a version without code tables", () => {
      const { text } = new VersionString({ protocol: "KERI", major: 3, legacy: false });

      assert.throws(() => new Message({ v: text }).encode(), /selects version 3 of the tables/);
    });

    test("should write alice as KERIpy did", async () => {
      const bytes = await readFixture("alice");

      assert.deepEqual(concat((await readMessages(bytes)).map((message) => message.encode())), new Uint8Array(bytes));
    });

    test("should write credential as KERIpy did", async () => {
      const bytes = await readFixture("credential");

      assert.deepEqual(concat((await readMessages(bytes)).map((message) => message.encode())), new Uint8Array(bytes));
    });

    test("should write cesr_20 as KERIpy did", async () => {
      const bytes = await readFixture("cesr_20");

      assert.deepEqual(concat((await readMessages(bytes)).map((message) => message.encode())), new Uint8Array(bytes));
    });
  });
});
