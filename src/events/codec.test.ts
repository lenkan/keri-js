import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, indexedSig, KEY, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { aid, digest, fromHex, indexedSignature, key, path, signature, toHex } from "./codec.ts";

describe(basename(import.meta.url), () => {
  test("should convert between hex and numbers", () => {
    assert.deepEqual(fromHex("a"), { code: "0A", value: 10n });
    assert.equal(toHex(fromHex("0")), "0");
    assert.equal(toHex(fromHex("ffffffffffffffffffff")), "ffffffffffffffffffff");

    for (const text of ["", "A", "0x1", "-1", "1 "]) {
      assert.throws(() => fromHex(text), /Expected a hex number/, text);
    }
  });

  test("should pick the code of a path from its characters", () => {
    assert.equal(path("-e-acdc").code, "4A");
    assert.equal(path("Abc").code, "4B");
    assert.equal(path("a b").code, "4B");
    assert.equal(path("").code, "4B");
  });

  test("should read and write each type", () => {
    assert.equal(aid.encode(aid.decode(AID)), AID);
    assert.equal(key.encode(key.decode(KEY)), KEY);
    assert.equal(digest.encode(digest.decode(SAID)), SAID);
    assert.equal(signature.encode(signature.decode(SIGNATURE)), SIGNATURE);
    assert.equal(indexedSignature.encode(indexedSignature.decode(indexedSig(3))), indexedSig(3));
  });

  test("should only read a value of its own type", () => {
    assert.throws(() => key.decode(SAID), /Expected key, got code E/);
    assert.throws(() => digest.decode(AID), /Expected digest, got code D/);
    assert.throws(() => aid.decode(`${AID}${AID}`), /Expected 44 characters|Expected one/);
    assert.throws(() => aid.decode(""), /Unexpected end of input|Expected one/);
  });

  test("should keep an aid that is a digest or a key", () => {
    assert.equal(aid.decode(SAID).code, "E");
    assert.equal(aid.decode(KEY).code, "B");
  });
});
