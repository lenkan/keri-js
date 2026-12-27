import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, test } from "vitest";

const execute = promisify(execFile);

async function runExample(name: string): Promise<string> {
  // `deno` is the condition that resolves `keri` to its source
  const file = fileURLToPath(new URL(name, import.meta.url));
  const { stdout } = await execute(process.execPath, ["--conditions=deno", file]);
  return stdout;
}

/** The browser runs the file as it is, so it cannot have types */
async function readTypes(name: string): Promise<{ source: string; stripped: string }> {
  const source = await readFile(new URL(name, import.meta.url), "utf8");
  return { source, stripped: stripTypeScriptTypes(source) };
}

describe(basename(import.meta.url), () => {
  describe("identifier.ts", () => {
    test("should keep the identifier after a rotation", async () => {
      const output = await runExample("identifier.ts");

      const [, created] = output.match(/^Identifier: (\S+)$/m) ?? [];
      assert.ok(created);
      assert.match(output, new RegExp(`^Verified: ${created}$`, "m"));
      assert.match(output, /^Events: 2$/m);
    });

    test("should be JavaScript", async () => {
      const { source, stripped } = await readTypes("identifier.ts");
      assert.equal(stripped, source);
    });
  });

  describe("witnesses.ts", () => {
    test("should commit while one witness is offline", async () => {
      const output = await runExample("witnesses.ts");

      assert.match(output, /^Receipts: 2\nFailures: 1\nCommitted: E/);
    });

    test("should be JavaScript", async () => {
      const { source, stripped } = await readTypes("witnesses.ts");
      assert.equal(stripped, source);
    });
  });

  describe("credential.ts", () => {
    test("should be issued, and then revoked", async () => {
      const output = await runExample("credential.ts");

      assert.match(output, /Status: issued\nStatus: revoked\n$/);
    });

    test("should be JavaScript", async () => {
      const { source, stripped } = await readTypes("credential.ts");
      assert.equal(stripped, source);
    });
  });

  describe("delegation.ts", () => {
    test("should verify the logs of GLEIF, two of them delegated by the first", async () => {
      const output = await runExample("delegation.ts");

      assert.match(output, /^Identifier: EDP1\S+\nDelegator: none$/m);
      assert.match(output, /^Identifier: EINm\S+\nDelegator: EDP1\S+$/m);
      assert.match(output, /^Identifier: EFcr\S+\nDelegator: EDP1\S+$/m);
    });

    test("should be JavaScript", async () => {
      const { source, stripped } = await readTypes("delegation.ts");
      assert.equal(stripped, source);
    });
  });

  describe("verify.ts", () => {
    test("should verify the credential made by KERIpy", async () => {
      const output = await runExample("verify.ts");

      assert.match(output, /^Credential: E\S+\nStatus: issued$/m);
      assert.doesNotMatch(output, /Problem/);
    });

    test("should be JavaScript", async () => {
      const { source, stripped } = await readTypes("verify.ts");
      assert.equal(stripped, source);
    });
  });
});
