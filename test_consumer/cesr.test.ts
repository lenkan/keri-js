import assert from "node:assert";
import { readFile } from "node:fs/promises";
import { describe, test } from "node:test";
import {
  Decoder,
  decodeBase64Url,
  decodePrimitive,
  digests,
  Encoder,
  encodeBase64Url,
  encodePrimitive,
  Parser,
  v2,
} from "keri/cesr";

describe("cesr", () => {
  test("reads the body and the groups of a stream", async () => {
    const parser = new Parser();
    const items = parser.push(await readFile(new URL("../fixtures/alice.cesr", import.meta.url)));
    parser.end();

    assert.equal(items[0]?.type, "body");
    assert.equal(items.filter((item) => item.type === "body").length, 2);
    assert.ok(items.some((item) => item.type === "group" && item.name === "AttachmentGroup"));
  });

  test("round-trips a group through Encoder and Decoder", () => {
    const digest = { code: "E", value: new Uint8Array(32) } as const;
    const group = {
      type: "group",
      name: "SealSourceCouples",
      items: [{ snu: { code: "M", value: 5n }, digest }],
    } as const;

    const bytes = new Encoder({ table: v2, domain: "binary", genus: false }).encode([group]);
    assert.deepEqual(new Decoder({ table: v2 }).decode(bytes), [group]);
  });

  test("round-trips a digest as text", () => {
    const digest = { code: "E", value: new Uint8Array(32) } as const;
    const text = encodePrimitive(digests, digest);

    assert.equal(text.length, 44);
    assert.deepEqual(decodePrimitive(digests, text), digest);
  });
});

describe("cesr encoding helpers", () => {
  test("round-trips bytes through base64url", () => {
    const raw = Uint8Array.from([0, 1, 2, 250, 251, 252]);

    assert.deepEqual(decodeBase64Url(encodeBase64Url(raw)), raw);
  });
});
