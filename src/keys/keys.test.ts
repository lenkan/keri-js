import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encodeText, Matter } from "../cesr/main.ts";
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
    const { Ed25519N, ECDSA_256k1N, ECDSA_256r1N, Ed448N, Ed25519, ECDSA_256r1 } = Matter.Code;

    function key(code: string, size: number): string {
      return encodeText(Matter.from(code, new Uint8Array(size)));
    }

    assert.equal(isTransferable(key(Ed25519N, 32)), false);
    assert.equal(isTransferable(key(ECDSA_256k1N, 33)), false);
    assert.equal(isTransferable(key(ECDSA_256r1N, 33)), false);
    assert.equal(isTransferable(key(Ed448N, 57)), false);
    assert.equal(isTransferable(key(Ed25519, 32)), true);
    assert.equal(isTransferable(key(ECDSA_256r1, 33)), true);
  });

  test("should combine seed and nonTransferable", () => {
    const a = generateKeyPair({ insecureSeed: "my-seed", nonTransferable: true });
    const b = generateKeyPair({ insecureSeed: "my-seed", nonTransferable: true });
    assert.equal(a.publicKey[0], "B");
    assert.equal(a.publicKey, b.publicKey);
  });
});
