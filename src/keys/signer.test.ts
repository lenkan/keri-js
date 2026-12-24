import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../cesr/main.ts";
import { nextKeyDigest } from "./digest.ts";
import { generateKeyPair } from "./keys.ts";
import { ed25519Signer, encodePublicKey, encodeSignature, indexSignatures, type PublicKeyOptions } from "./signer.ts";
import { verifySignatures } from "./verify.ts";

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
      const sigs = indexSignatures([signature], [publicKey]);
      const result = verifySignatures(payload, { keys: [publicKey], sigs });
      assert.deepEqual(result.ok, true);
    });

    test("should produce different signatures for different payloads", () => {
      const { privateKey } = generateKeyPair();
      const signer = ed25519Signer(privateKey);
      const other = new TextEncoder().encode("other message");
      assert.notDeepEqual(signer.sign(payload), signer.sign(other));
    });
  });

  describe("encodePublicKey", () => {
    test("should encode an ArrayBuffer, which WebCrypto gives, like the same bytes", () => {
      const bytes = new Uint8Array(32).fill(1);

      assert.equal(encodePublicKey(bytes.buffer), encodePublicKey(bytes));
    });

    test("should throw on an algorithm that is not supported", () => {
      const options = { algorithm: "P-256" } as unknown as PublicKeyOptions;

      assert.throws(() => encodePublicKey(new Uint8Array(32), options), /P-256/);
    });

    test("should throw on a key of another length", () => {
      assert.throws(() => encodePublicKey(new Uint8Array(65)));
    });
  });

  describe("encodeSignature", () => {
    test("should encode an ArrayBuffer, which WebCrypto gives, like the same bytes", () => {
      const { publicKey } = generateKeyPair();
      const bytes = new Uint8Array(64).fill(1);

      assert.equal(encodeSignature(publicKey, bytes.buffer), encodeSignature(publicKey, bytes));
    });
  });

  describe("indexSignatures", () => {
    const keys = Array.from({ length: 65 }, (_, index) => `key-${index}`);
    const value = new Uint8Array(64).fill(1);

    test("should use the index of the key", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      const [first, last] = indexSignatures(
        [
          { publicKey: "key-0", signature },
          { publicKey: "key-63", signature },
        ],
        keys,
      );

      assert.deepEqual(decodePrimitive(indexedSignatures, first), { code: "A", value, index: 0, ondex: 0 });
      assert.deepEqual(decodePrimitive(indexedSignatures, last), { code: "A", value, index: 63, ondex: 63 });
    });

    test("should use a larger code for an index above 63", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      const [indexed] = indexSignatures([{ publicKey: "key-64", signature }], keys);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "2A", value, index: 64, ondex: 64 });
    });

    test("should name where the key sits in the prior next keys", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      const priorNext = [nextKeyDigest("key-1"), nextKeyDigest("key-0")];
      const [indexed] = indexSignatures([{ publicKey: "key-0", signature }], keys, priorNext);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "2A", value, index: 0, ondex: 1 });
    });

    test("should use the small code when the key sits at the same place in the prior next keys", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      const priorNext = [nextKeyDigest("key-0")];
      const [indexed] = indexSignatures([{ publicKey: "key-0", signature }], keys, priorNext);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "A", value, index: 0, ondex: 0 });
    });

    test("should sign for the current keys only when the key is not in the prior next keys", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      const [indexed] = indexSignatures([{ publicKey: "key-0", signature }], keys, [nextKeyDigest("key-1")]);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "B", value, index: 0 });
    });

    test("should keep the algorithm of a secp256k1 signature", () => {
      const signature = encodePrimitive(signatures, { code: "0C", value });
      const [small, large] = indexSignatures(
        [
          { publicKey: "key-0", signature },
          { publicKey: "key-64", signature },
        ],
        keys,
      );

      assert.equal(decodePrimitive(indexedSignatures, small).code, "C");
      assert.equal(decodePrimitive(indexedSignatures, large).code, "2C");
    });

    test("should keep the algorithm of a secp256r1 signature", () => {
      const signature = encodePrimitive(signatures, { code: "0I", value });
      const [small, large] = indexSignatures(
        [
          { publicKey: "key-0", signature },
          { publicKey: "key-64", signature },
        ],
        keys,
      );

      assert.equal(decodePrimitive(indexedSignatures, small).code, "E");
      assert.equal(decodePrimitive(indexedSignatures, large).code, "2E");
    });

    test("should keep the algorithm of an ed448 signature", () => {
      const signature = encodePrimitive(signatures, { code: "1AAE", value: new Uint8Array(114) });
      const [small, large] = indexSignatures(
        [
          { publicKey: "key-0", signature },
          { publicKey: "key-64", signature },
        ],
        keys,
      );

      assert.equal(decodePrimitive(indexedSignatures, small).code, "0A");
      assert.equal(decodePrimitive(indexedSignatures, large).code, "3A");
    });

    test("should throw on a key that is not in the list", () => {
      const signature = encodePrimitive(signatures, { code: "0B", value });
      assert.throws(
        () => indexSignatures([{ publicKey: "other", signature }], keys),
        /Key other is not one of the signing keys/,
      );
    });
  });

  describe("generateKeyPair", () => {
    test("should sign directly, without a separate signer", () => {
      const key = generateKeyPair();
      assert.deepEqual(key.sign(payload), ed25519Signer(key.privateKey).sign(payload));
    });
  });
});
