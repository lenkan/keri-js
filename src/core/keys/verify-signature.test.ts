import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../../test_utils/signing.ts";
import { encodePrimitive, keys as keyCodes } from "../../cesr/main.ts";
import { generateKeyPair } from "./key-pair.ts";
import { verifyIndexedSignature, verifySignature } from "./verify-signature.ts";

const payload = new TextEncoder().encode("payload");
const [first, second] = [generateKeyPair(), generateKeyPair()];

describe(basename(import.meta.url), () => {
  describe("verifySignature", () => {
    test("should accept a signature by the key", () => {
      assert.doesNotThrow(() => verifySignature(payload, first.publicKey, signRaw(payload, first.privateKey)));
    });

    test("should throw on a signature by another key", () => {
      const signature = signRaw(payload, second.privateKey);

      assert.throws(() => verifySignature(payload, first.publicKey, signature), {
        message: `Invalid signature by ${first.publicKey}`,
      });
    });

    test("should throw on a signature that is not CESR", () => {
      assert.throws(() => verifySignature(payload, first.publicKey, "not a signature"));
    });

    test("should throw on a key of an algorithm that is not supported", () => {
      const secp256k1 = encodePrimitive(keyCodes, { code: "1AAB", value: new Uint8Array(33) });

      assert.throws(
        () => verifySignature(payload, secp256k1, signRaw(payload, first.privateKey)),
        /Unsupported key code: 1AAB/,
      );
    });
  });

  describe("verifyIndexedSignature", () => {
    const keys = [first.publicKey, second.publicKey];

    test("should accept a signature by the key at its index", () => {
      assert.doesNotThrow(() => verifyIndexedSignature(payload, keys, signRaw(payload, second.privateKey, 1)));
    });

    test("should throw on a signature at the index of another key", () => {
      const signature = signRaw(payload, second.privateKey, 0);

      assert.throws(() => verifyIndexedSignature(payload, keys, signature), /Invalid signature by/);
    });

    test("should throw on a signature with an index that no key has", () => {
      const signature = signRaw(payload, second.privateKey, 2);

      assert.throws(() => verifyIndexedSignature(payload, keys, signature), /index of the signature is 2/);
    });

    test("should throw on a signature that is not CESR", () => {
      assert.throws(() => verifyIndexedSignature(payload, keys, "not a signature"));
    });
  });
});
