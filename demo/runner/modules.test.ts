import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { describeError, resolveImports } from "./modules.ts";

const urls = new Map([
  ["keri", "blob:keri"],
  ["keri/ipex", "blob:ipex"],
]);

describe(basename(import.meta.url), () => {
  describe("resolveImports", () => {
    test("should resolve an import over several lines", () => {
      assert.equal(resolveImports('import {\n  a,\n} from "keri";', urls), 'import {\n  a,\n} from "blob:keri";');
    });

    test("should tell the entry points apart", () => {
      assert.equal(resolveImports("import { a } from 'keri/ipex';", urls), "import { a } from 'blob:ipex';");
    });

    test("should resolve a dynamic import", () => {
      assert.equal(resolveImports('await import("keri")', urls), 'await import("blob:keri")');
    });

    test("should leave an unknown module as it is", () => {
      assert.equal(resolveImports('import a from "lodash";', urls), 'import a from "lodash";');
    });
  });

  describe("describeError", () => {
    test("should name the module and not its URL", () => {
      const error = new SyntaxError("The module 'blob:keri' has no export named 'a'");

      assert.equal(describeError(error, urls, "blob:code"), "SyntaxError: The module 'keri' has no export named 'a'");
    });

    test("should have the line of the code that called the library", () => {
      const error = new Error("Bad key");
      error.stack = "Error: Bad key\n    at sign (https://example.com/worker.js:1:200)\n    at blob:code:12:4";

      assert.equal(describeError(error, urls, "blob:code"), "Error: Bad key (line 12)");
    });

    test("should describe what is not an error", () => {
      assert.equal(describeError("stop", urls, "blob:code"), "stop");
    });
  });
});
