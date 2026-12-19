import assert from "node:assert";
import { readFile } from "node:fs/promises";
import { describe, test } from "node:test";
import { Decoder, decodeBase64Url, digests, Encoder, encodeBase64Url, numbers, v1, v2 } from "keri/cesr";

describe("cesr", () => {
  test("reads the body and the groups of a stream", async () => {
    const items = new Decoder().decode(await readFile(new URL("../fixtures/alice.cesr", import.meta.url)));

    assert.equal(items[0]?.type, "body");
    assert.equal(items.filter((item) => item.type === "body").length, 2);
    assert.ok(items.some((item) => item.type === "group" && item.name === "AttachmentGroup"));
  });

  test("round-trips a value through Encoder and Decoder", () => {
    const encoder = new Encoder({ table: v2, type: numbers, domain: "binary" });
    const decoder = new Decoder({ type: numbers, domain: "binary" });
    assert.deepEqual(decoder.decode(encoder.encode([{ code: "M", value: 5n }])), [{ code: "M", value: 5n }]);
  });

  test("round-trips a digest as text", () => {
    const encoder = new Encoder({ table: v1, type: digests });
    const decoder = new Decoder({ tables: [v1], type: digests });
    const digest = { code: "E", value: new Uint8Array(32) } as const;
    const text = encoder.encode([digest]);

    assert.equal(text.length, 44);
    assert.deepEqual(decoder.decode(text), [digest]);
  });
});

describe("cesr encoding helpers", () => {
  test("round-trips bytes through base64url", () => {
    const raw = Uint8Array.from([0, 1, 2, 250, 251, 252]);

    assert.deepEqual(decodeBase64Url(encodeBase64Url(raw)), raw);
  });
});
