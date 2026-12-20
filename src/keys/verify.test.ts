import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../test_utils/signing.ts";
import { generateKeyPair } from "./keys.ts";
import { verifySignature, verifySignatures } from "./verify.ts";

const payload = new TextEncoder().encode("payload");
const [first, second] = [generateKeyPair(), generateKeyPair()];

describe(basename(import.meta.url), () => {
  describe("verifySignature", () => {
    test("should accept a signature by the key", () => {
      assert.deepEqual(verifySignature(payload, first.publicKey, signRaw(payload, first.privateKey)), { ok: true });
    });

    test("should reject a signature by another key", () => {
      assert.equal(verifySignature(payload, first.publicKey, signRaw(payload, second.privateKey)).ok, false);
    });

    test("should report a signature that is not CESR, rather than throw", () => {
      assert.equal(verifySignature(payload, first.publicKey, "not a signature").ok, false);
    });
  });

  describe("verifySignatures", () => {
    test("should accept signatures by the keys at their index", () => {
      const sigs = [signRaw(payload, first.privateKey, 0), signRaw(payload, second.privateKey, 1)];

      assert.deepEqual(verifySignatures(payload, { keys: [first.publicKey, second.publicKey], sigs }), {
        ok: true,
      });
    });

    test("should reject a signature at the index of another key", () => {
      const sigs = [signRaw(payload, second.privateKey, 0)];

      assert.equal(verifySignatures(payload, { keys: [first.publicKey, second.publicKey], sigs }).ok, false);
    });
  });
});
