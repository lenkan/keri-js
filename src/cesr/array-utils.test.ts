import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { concat, prepad } from "./array-utils.ts";

describe(basename(import.meta.url), () => {
  test("should concatenate in order", () => {
    const chunks = [Uint8Array.from([1, 2]), new Uint8Array(0), Uint8Array.from([3])];
    assert.deepEqual(concat(chunks), Uint8Array.from([1, 2, 3]));
  });

  test("should concatenate nothing to nothing", () => {
    assert.deepEqual(concat([]), new Uint8Array(0));
  });

  test("should put zeros first", () => {
    assert.deepEqual(prepad(Uint8Array.from([1, 2, 3]), 2), Uint8Array.from([0, 0, 1, 2, 3]));
    assert.deepEqual(prepad(Uint8Array.from([1, 2, 3]), 0), Uint8Array.from([1, 2, 3]));
  });

  test("should put zeros first when there are as many as there are bytes", () => {
    assert.deepEqual(prepad(Uint8Array.from([1, 2]), 2), Uint8Array.from([0, 0, 1, 2]));
  });
});
