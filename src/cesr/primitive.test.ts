import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, indexedSig, KEY, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { decodePrimitive, encodePrimitive } from "./primitive.ts";
import { indexedSignatures } from "./tables/indexed-signatures.ts";
import { digests, keys, paths, prefixes, signatures } from "./tables/primitives.ts";

describe(basename(import.meta.url), () => {
  test("should read and write a prefix that is a key", () => {
    const prefix = decodePrimitive(prefixes, AID);
    assert.equal(prefix.code, "D");
    assert.equal(encodePrimitive(prefixes, prefix), AID);
  });

  test("should read and write a prefix that is a digest", () => {
    const prefix = decodePrimitive(prefixes, SAID);
    assert.equal(prefix.code, "E");
    assert.equal(encodePrimitive(prefixes, prefix), SAID);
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
});
