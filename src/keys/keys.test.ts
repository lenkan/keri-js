import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encodePrimitive } from "../cesr/internal.ts";
import { digests, keys } from "../cesr/main.ts";
import { generateKeyPair, isTransferable } from "./keys.ts";

describe(basename(import.meta.url), () => {
  test("should return a key pair with privateKey, publicKey, and publicKeyDigest", () => {
    const pair = generateKeyPair();
    assert.ok(pair.privateKey instanceof Uint8Array);
    assert.equal(pair.privateKey.length, 32);
    assert.equal(typeof pair.publicKey, "string");
    assert.equal(typeof pair.publicKeyDigest, "string");
  });

  test("should return a transferable public key (D prefix) by default", () => {
    const pair = generateKeyPair();
    assert.equal(pair.publicKey[0], "D");
    assert.equal(pair.publicKey.length, 44);
  });

  test("should return a non-transferable public key (B prefix) when nonTransferable is true", () => {
    const pair = generateKeyPair({ nonTransferable: true });
    assert.equal(pair.publicKey[0], "B");
    assert.equal(pair.publicKey.length, 44);
  });

  test("should return a deterministic key pair for the same seed", () => {
    const a = generateKeyPair({ insecureSeed: "test-seed" });
    const b = generateKeyPair({ insecureSeed: "test-seed" });
    assert.equal(a.publicKey, b.publicKey);
    assert.deepEqual(a.privateKey, b.privateKey);
    assert.equal(a.publicKeyDigest, b.publicKeyDigest);
  });

  test("should return different key pairs for different seeds", () => {
    const a = generateKeyPair({ insecureSeed: "seed-a" });
    const b = generateKeyPair({ insecureSeed: "seed-b" });
    assert.notEqual(a.publicKey, b.publicKey);
  });

  test("should return different key pairs on each call without a seed", () => {
    const a = generateKeyPair();
    const b = generateKeyPair();
    assert.notEqual(a.publicKey, b.publicKey);
  });

  test("should have a 44-character blake3_256 CESR publicKeyDigest (E prefix)", () => {
    const pair = generateKeyPair({ insecureSeed: "digest-test" });
    assert.equal(pair.publicKeyDigest[0], "E");
    assert.equal(pair.publicKeyDigest.length, 44);
  });

  test("should recognise every non-transferable key code", () => {
    const raw = new Uint8Array(32);
    const ecdsa = new Uint8Array(33);
    const ed448 = new Uint8Array(57);

    assert.equal(isTransferable(encodePrimitive(keys, { code: "B", value: raw })), false);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAA", value: ecdsa })), false);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAI", value: ecdsa })), false);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAC", value: ed448 })), false);

    assert.equal(isTransferable(encodePrimitive(keys, { code: "D", value: raw })), true);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAB", value: ecdsa })), true);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAJ", value: ecdsa })), true);
    assert.equal(isTransferable(encodePrimitive(keys, { code: "1AAD", value: ed448 })), true);
    assert.equal(isTransferable(encodePrimitive(digests, { code: "E", value: raw })), true);
  });

  test("should combine seed and nonTransferable", () => {
    const a = generateKeyPair({ insecureSeed: "my-seed", nonTransferable: true });
    const b = generateKeyPair({ insecureSeed: "my-seed", nonTransferable: true });
    assert.equal(a.publicKey[0], "B");
    assert.equal(a.publicKey, b.publicKey);
  });
});
