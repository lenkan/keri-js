import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { fromHex, path, toHex } from "./codec.ts";

describe(basename(import.meta.url), () => {
  test("should convert between hex and numbers", () => {
    assert.deepEqual(fromHex("a", 1), { code: "0A", value: 10n });
    assert.equal(toHex(fromHex("0", 1)), "0");
    assert.equal(toHex(fromHex("ffffffffffffffffffff", 1)), "ffffffffffffffffffff");

    for (const text of ["", "A", "0x1", "-1", "1 "]) {
      assert.throws(() => fromHex(text, 1), /Expected a hex number/, text);
    }
  });

  test("should use the shortest number in version 2", () => {
    assert.deepEqual(fromHex("ffff", 2), { code: "M", value: 0xffffn });
    assert.deepEqual(fromHex("10000", 2), { code: "R", value: 0x10000n });
    assert.deepEqual(fromHex("10000000000", 2), { code: "N", value: 0x10000000000n });
    assert.throws(() => fromHex("1".padEnd(35, "0"), 2), /too large/);
  });

  test("should pick the code of a path from its characters", () => {
    assert.equal(path("-e-acdc").code, "4A");
    assert.equal(path("Abc").code, "4B");
    assert.equal(path("a b").code, "4B");
    assert.equal(path("").code, "4B");
  });
});
