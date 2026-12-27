import { digest, encode, encodePublicKey, generateKeyPair, Identifier, verify } from "keri";
import { Controller, MemoryKeystore } from "keri/controller";
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";
import { expect, test } from "vitest";

test("creates, rotates and verifies an identifier from a ReadableStream", async () => {
  const [key, next] = [generateKeyPair(), generateKeyPair()];
  const created = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
  const alice = Identifier.from(created.rotate({ keys: [next.publicKey], next: [] }).sign(next));

  const { identifiers, problems } = await verify(new Blob([Uint8Array.from(encode([alice]))]).stream());

  expect(problems).toEqual([]);
  expect(identifiers.get(alice.id)?.state).toEqual(alice.state);
});

test("signs with a key that WebCrypto does not export", async () => {
  const key = await crypto.subtle.generateKey("Ed25519", false, ["sign"]);
  const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));
  const inception = Identifier.incept({ keys: [publicKey], next: [digest(generateKeyPair().publicKey)] });
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key.privateKey, inception.raw));

  const alice = Identifier.from(inception.sign({ publicKey, signature }));

  expect(alice.state.keys).toEqual([publicKey]);
});

test("gets a receipt from a witness", async () => {
  const witness = new Witness({
    privateKey: generateKeyPair().privateKey,
    url: "https://wan.example.com",
    store: new MemoryStore(),
  });
  const controller = new Controller({ keystore: new MemoryKeystore(), store: new MemoryStore(), fetch: witness.fetch });

  await controller.introduce(witness.oobi as string);
  const { id } = await controller.incept({ witnesses: [witness.id] });
  const { event } = await controller.receipt(id);

  expect(event.complete).toBe(true);
});
