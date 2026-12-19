import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { fromHex, path, toHex } from "./codec.ts";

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
});
