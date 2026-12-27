import assert from "node:assert/strict";
import { test } from "node:test";
import { digest, encode, encodePublicKey, generateKeyPair, Identifier, verify } from "keri";

test("creates, rotates and verifies an identifier from a ReadableStream", async () => {
  const [key, next] = [generateKeyPair(), generateKeyPair()];
  const created = Identifier.from(
    Identifier.incept({
      keys: [key.publicKey],
      next: [next.publicKeyDigest],
    }).sign(key),
  );

  const alice = Identifier.from(
    created
      .rotate({
        keys: [next.publicKey],
        next: [],
      })
      .sign(next),
  );

  const stream = new Blob([Uint8Array.from(encode([created, alice]))]).stream();
  const { identifiers, problems } = await verify(stream);

  assert.deepEqual(problems, []);
  assert.deepEqual(identifiers.get(alice.id)?.state, alice.state);
});

test("signs with a key that WebCrypto holds", async () => {
  const key = await crypto.subtle.generateKey("Ed25519", false, ["sign"]);
  // Deno types this as a key or a pair of them
  assert.ok("privateKey" in key);
  const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));
  const inception = Identifier.incept({ keys: [publicKey], next: [digest(generateKeyPair().publicKey)] });
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key.privateKey, inception.raw));

  const alice = Identifier.from(inception.sign({ publicKey, signature }));

  assert.deepEqual(alice.state.keys, [publicKey]);
});
