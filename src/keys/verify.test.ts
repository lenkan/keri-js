import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../test_utils/signing.ts";
import { generateKeyPair } from "./keys.ts";
import { verifyIndexedSignature, verifySignature } from "./verify.ts";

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

  describe("verifyIndexedSignature", () => {
    const keys = [first.publicKey, second.publicKey];

    test("should accept a signature by the key at its index", () => {
      assert.deepEqual(verifyIndexedSignature(payload, keys, signRaw(payload, second.privateKey, 1)), { ok: true });
    });

    test("should reject a signature at the index of another key", () => {
      assert.equal(verifyIndexedSignature(payload, keys, signRaw(payload, second.privateKey, 0)).ok, false);
    });

    test("should reject a signature with an index that no key has", () => {
      assert.equal(verifyIndexedSignature(payload, keys, signRaw(payload, second.privateKey, 2)).ok, false);
    });

    test("should report a signature that is not CESR, rather than throw", () => {
      assert.equal(verifyIndexedSignature(payload, keys, "not a signature").ok, false);
    });
  });
});
