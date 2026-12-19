import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive } from "../cesr/internal.ts";
import { indexedSignatures, signatures } from "../cesr/main.ts";
import { generateKeyPair } from "./keys.ts";
import { ed25519Signer, indexSignatures } from "./signer.ts";
import { verifyThreshold } from "./verify.ts";

describe(basename(import.meta.url), () => {
  const payload = new TextEncoder().encode("test message");

  describe("ed25519Signer", () => {
    test("should expose the public key matching the private key", () => {
      const { publicKey, privateKey } = generateKeyPair();
      assert.equal(ed25519Signer(privateKey).publicKey, publicKey);
    });

    test("should produce a signature that verifies against the key", () => {
      const { publicKey, privateKey } = generateKeyPair();
      const signature = ed25519Signer(privateKey).sign(payload);
      const sigs = indexSignatures([{ publicKey, signature }], [publicKey]);
      const result = verifyThreshold(payload, { keys: [publicKey], sigs, threshold: "1" });
      assert.deepEqual(result.ok, true);
    });

    test("should produce different signatures for different payloads", () => {
      const { privateKey } = generateKeyPair();
      const signer = ed25519Signer(privateKey);
      const other = new TextEncoder().encode("other message");
      assert.notStrictEqual(signer.sign(payload), signer.sign(other));
    });
  });

  describe("indexSignatures", () => {
    const keys = Array.from({ length: 65 }, (_, index) => `key-${index}`);
    const value = new Uint8Array(64).fill(1);

    function index(signature: string, publicKey: string) {
      const [indexed] = indexSignatures([{ publicKey, signature }], keys);
      return decodePrimitive(indexedSignatures, indexed);
    }

    test("should use the index of the key", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      assert.deepEqual(index(signature, "key-0"), { code: "A", value, index: 0, ondex: 0 });
      assert.deepEqual(index(signature, "key-63"), { code: "A", value, index: 63, ondex: 63 });
    });

    test("should use a larger code for an index above 63", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      assert.deepEqual(index(signature, "key-64"), { code: "2A", value, index: 64, ondex: 64 });
    });

    test("should keep the algorithm of the signature", () => {
      const secp256k1 = encodePrimitive(signatures, { code: "0C", value });
      const secp256r1 = encodePrimitive(signatures, { code: "0I", value });
      const ed448 = encodePrimitive(signatures, { code: "1AAE", value: new Uint8Array(114) });

      assert.equal(index(secp256k1, "key-0").code, "C");
      assert.equal(index(secp256k1, "key-64").code, "2C");
      assert.equal(index(secp256r1, "key-0").code, "E");
      assert.equal(index(secp256r1, "key-64").code, "2E");
      assert.equal(index(ed448, "key-0").code, "0B");
      assert.equal(index(ed448, "key-64").code, "3B");
    });

    test("should throw on a key that is not in the list", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      assert.throws(() => index(signature, "other"), /Key other is not one of the signing keys/);
    });
  });

  describe("generateKeyPair", () => {
    test("should sign directly, without a separate signer", () => {
      const key = generateKeyPair();
      assert.equal(key.sign(payload), ed25519Signer(key.privateKey).sign(payload));
    });
  });
});
