import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { formatLine } from "./format.ts";

describe(basename(import.meta.url), () => {
  describe("formatLine", () => {
    test("should print strings without quotes, separated by a space", () => {
      assert.equal(formatLine(["Events:", 2, undefined, null]), "Events: 2 undefined null");
    });

    test("should print an object as JSON", () => {
      assert.equal(formatLine([{ name: "Alice" }]), '{\n  "name": "Alice"\n}');
    });

    test("should print the entries of a map, and the length of bytes", () => {
      assert.equal(formatLine([new Map([["raw", new Uint8Array(32)]])]), '{\n  "raw": "Uint8Array(32)"\n}');
    });

    test("should print a bigint inside an object", () => {
      assert.equal(formatLine([[1n]]), '[\n  "1"\n]');
    });

    test("should print the message of an error", () => {
      assert.equal(formatLine([new TypeError("Bad key")]), "TypeError: Bad key");
    });

    test("should not fail on an object that refers to itself", () => {
      const value: Record<string, unknown> = {};
      value.self = value;

      assert.equal(formatLine([value]), "[object Object]");
    });
  });
});
