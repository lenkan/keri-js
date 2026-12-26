import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../../cesr/main.ts";
import { digest } from "./digest.ts";
import { generateKeyPair } from "./key-pair.ts";
import {
  ed25519Signer,
  encodePublicKey,
  encodeSignature,
  indexSignature,
  type PublicKeyOptions,
  type Signer,
  signWith,
} from "./signer.ts";
import { verifySignature } from "./verify-signature.ts";

describe(basename(import.meta.url), () => {
  const payload = new TextEncoder().encode("test message");

  describe("ed25519Signer", () => {
    test("should expose the public key matching the private key", () => {
      const { publicKey, privateKey } = generateKeyPair();
      assert.equal(ed25519Signer(privateKey).publicKey, publicKey);
    });

    test("should produce a signature that verifies against the key", () => {
      const { publicKey, privateKey } = generateKeyPair();
      const { signature } = ed25519Signer(privateKey).sign(payload);
      assert.doesNotThrow(() => verifySignature(payload, publicKey, signature));
    });

    test("should produce different signatures for different payloads", () => {
      const { privateKey } = generateKeyPair();
      const signer = ed25519Signer(privateKey);
      const other = new TextEncoder().encode("other message");
      assert.notDeepEqual(signer.sign(payload), signer.sign(other));
    });
  });

  describe("signWith", () => {
    test("should give the signature of a signer", () => {
      const key = generateKeyPair();
      assert.deepEqual(signWith(key, payload), key.sign(payload));
    });

    test("should encode a signature that is plain bytes", () => {
      const key = generateKeyPair();
      const { publicKey, signature } = key.sign(payload);
      const { value } = decodePrimitive(signatures, signature);
      assert.deepEqual(signWith({ publicKey, signature: value }, payload), { publicKey, signature });
    });

    test("should throw on a signature of something else", () => {
      const signature = generateKeyPair().sign(new TextEncoder().encode("other message"));
      assert.throws(() => signWith(signature, payload), /Invalid signature by/);
    });

    test("should throw on what an async signer gives before it is awaited", () => {
      const key = generateKeyPair();
      const signer = { publicKey: key.publicKey, sign: async () => key.sign(payload) } as unknown as Signer;
      assert.throws(() => signWith(signer, payload), /has to be awaited/);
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

  describe("indexSignature", () => {
    const keys = Array.from({ length: 65 }, (_, index) => `key-${index}`);
    const value = new Uint8Array(64).fill(1);
    const signature = encodePrimitive(signatures, { code: "0B", value });

    test("should use the index of the key", () => {
      const first = indexSignature({ publicKey: "key-0", signature }, keys);
      const last = indexSignature({ publicKey: "key-63", signature }, keys);

      assert.deepEqual(decodePrimitive(indexedSignatures, first), { code: "A", value, index: 0, ondex: 0 });
      assert.deepEqual(decodePrimitive(indexedSignatures, last), { code: "A", value, index: 63, ondex: 63 });
    });

    test("should use a larger code for an index above 63", () => {
      const indexed = indexSignature({ publicKey: "key-64", signature }, keys);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "2A", value, index: 64, ondex: 64 });
    });

    test("should name where the key sits in the prior next keys", () => {
      const priorNext = [digest("key-1"), digest("key-0")];
      const indexed = indexSignature({ publicKey: "key-0", signature }, keys, priorNext);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "2A", value, index: 0, ondex: 1 });
    });

    test("should use the small code when the key sits at the same place in the prior next keys", () => {
      const indexed = indexSignature({ publicKey: "key-0", signature }, keys, [digest("key-0")]);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "A", value, index: 0, ondex: 0 });
    });

    test("should sign for the current keys only when the key is not in the prior next keys", () => {
      const indexed = indexSignature({ publicKey: "key-0", signature }, keys, [digest("key-1")]);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "B", value, index: 0 });
    });

    test("should use a larger code for an index above 63 and a key that is not in the prior next keys", () => {
      const indexed = indexSignature({ publicKey: "key-64", signature }, keys, [digest("key-1")]);

      assert.deepEqual(decodePrimitive(indexedSignatures, indexed), { code: "2B", value, index: 64 });
    });

    test("should throw on a signature of an algorithm that is not supported", () => {
      const secp256k1 = encodePrimitive(signatures, { code: "0C", value });

      assert.throws(() => indexSignature({ publicKey: "key-0", signature: secp256k1 }, keys), /Unsupported .* 0C/);
    });

    test("should throw on a key that is not in the list", () => {
      assert.throws(
        () => indexSignature({ publicKey: "other", signature }, keys),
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
