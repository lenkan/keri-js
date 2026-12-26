import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, digests } from "../../cesr/main.ts";
import { type DigestCode, digest, digestCode, digestWith, indexOfCommitment } from "./digest.ts";
import { generateKeyPair } from "./key-pair.ts";

/** Of "abc", which the specification of each algorithm has the digest of */
function hash(code: DigestCode): string {
  const { value } = decodePrimitive(digests, digestWith(code, "abc"));
  return Buffer.from(value).toString("hex");
}

describe(basename(import.meta.url), () => {
  describe("digestWith", () => {
    test("should hash with BLAKE3-256", () => {
      assert.equal(hash("E"), "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
    });

    test("should hash with BLAKE2b-256", () => {
      assert.equal(hash("F"), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    });

    test("should hash with BLAKE2s-256", () => {
      assert.equal(hash("G"), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    });

    test("should hash with SHA3-256", () => {
      assert.equal(hash("H"), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    });

    test("should hash with SHA2-256", () => {
      assert.equal(hash("I"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    });

    test("should hash with BLAKE3-512, which continues BLAKE3-256", () => {
      assert.equal(
        hash("0D"),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d851fb250ae7393f5d02813b65d521a0d492d9ba09cf7ce7f4cffd900f23374bf0b",
      );
    });

    test("should hash with BLAKE2b-512", () => {
      assert.equal(
        hash("0E"),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
      );
    });

    test("should hash with SHA3-512", () => {
      assert.equal(
        hash("0F"),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
      );
    });

    test("should hash with SHA2-512", () => {
      assert.equal(
        hash("0G"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
      );
    });
  });

  describe("digestCode", () => {
    test("should give the algorithm of a digest", () => {
      assert.equal(digestCode(digestWith("0G", "abc")), "0G");
    });

    test("should give BLAKE3-256 for something that is not a digest", () => {
      assert.equal(digestCode(undefined), "E");
      assert.equal(digestCode(generateKeyPair().publicKey), "E");
    });
  });

  describe("indexOfCommitment", () => {
    test("should find a key among digests that each have their own algorithm", () => {
      const [first, second] = [generateKeyPair().publicKey, generateKeyPair().publicKey];

      assert.equal(indexOfCommitment([digest(first), digestWith("H", second)], second), 1);
    });

    test("should give -1 for a key that is not committed to", () => {
      assert.equal(indexOfCommitment([digest("abc")], generateKeyPair().publicKey), -1);
    });
  });
});
