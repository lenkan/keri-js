import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import path from "node:path";
import test, { describe } from "node:test";
import vectors from "../fixtures/cesr_test_vectors.json" with { type: "json" };
import { Decoder, decodeUtf8, Encoder, type Table, v1 } from "../src/cesr/main.ts";

const table: Table = v1;

/** The text vectors hold random bytes, and not all of those are text. */
function isText(code: string, raw: Buffer): boolean {
  if (code.endsWith("B")) {
    return Buffer.from(raw.toString("utf8")).equals(raw);
  }
  const lead = (3 - (raw.length % 3)) % 3;
  const text = Buffer.concat([Buffer.alloc(lead), raw]).toString("base64url");
  return lead === 0 || text.startsWith("A".repeat(lead + 1));
}

describe(path.parse(import.meta.url).base, () => {
  for (const [type, { table: name, format, codes }] of Object.entries(table.types)) {
    const kind = name === "indexed" ? "indexer" : "matter";

    for (const entry of vectors.filter((v) => v.type === kind && codes.includes(v.code))) {
      if (type === "path" && !isText(entry.code, Buffer.from(entry.raw, "hex"))) {
        continue;
      }

      test(`${type} ${entry.name} - ${entry.qb64.substring(0, 10)}`, () => {
        const qb2 = Uint8Array.from(Buffer.from(entry.qb2, "hex"));
        const text = new Decoder({ tables: [table], type }).decode(entry.qb64);
        const binary = new Decoder({ tables: [table], type, domain: "binary" }).decode(qb2);

        assert.equal(text.length, 1);
        assert.deepEqual(binary, text);
        if (format === "bytes") {
          assert.deepEqual(text[0].value, Uint8Array.from(Buffer.from(entry.raw, "hex")));
        }

        assert.equal(decodeUtf8(new Encoder({ table, type }).encode(text)), entry.qb64);
        assert.deepEqual(new Encoder({ table, type, domain: "binary" }).encode(text), qb2);
      });
    }
  }
});
