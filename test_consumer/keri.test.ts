import assert from "node:assert/strict";
import { describe, test } from "node:test";
import * as surface from "keri";
import {
  digest,
  ed25519Signer,
  encode,
  encodeAttachments,
  encodePublicKey,
  generateKeyPair,
  Identifier,
  incept,
  parse,
  propose,
  verify,
} from "keri";

describe("keri", () => {
  test("adopts a private key held elsewhere", () => {
    const key = generateKeyPair();
    const adopted = ed25519Signer(key.privateKey);
    const payload = new TextEncoder().encode("payload");

    assert.equal(adopted.publicKey, key.publicKey);
    assert.deepEqual(adopted.sign(payload), key.sign(payload));
  });

  test("signs with a key that WebCrypto holds", async () => {
    const key = (await crypto.subtle.generateKey("Ed25519", false, ["sign"])) as CryptoKeyPair;
    const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));

    const inception = incept({ keys: [publicKey], next: [digest(generateKeyPair().publicKey)] });
    const signature = await crypto.subtle.sign("Ed25519", key.privateKey, inception.raw);
    const alice = Identifier.from(inception.sign({ publicKey, signature }));

    assert.equal(alice.state.keys[0], publicKey);
  });

  test("writes a log that parses back, and verifies", async () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const alice = Identifier.from(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));

    const stream = encode(alice.messages);
    const [read, ...rest] = await Array.fromAsync(parse(stream));

    assert.equal(rest.length, 0);
    assert.ok(read.kind === "key-event");
    assert.deepEqual(Identifier.from(propose(read)).state, alice.state);
    assert.ok(encodeAttachments(read).startsWith("-V"));

    const result = await verify([stream]);
    assert.deepEqual(result.problems, []);
    assert.deepEqual([...result.identifiers.keys()], [alice.id]);
  });

  // Anything added here ships to consumers forever. Infrastructure — witness, mailbox, controller,
  // transports, storage — does not belong here, so a new name showing up must be deliberate.
  //
  // The byte layer lives at `keri/cesr`, and nothing here needs it: messages are read and written with
  // `parse` and `encode`.
  test("exports exactly the toolbox surface", () => {
    assert.deepEqual(Object.keys(surface).sort(), [
      "Identifier",
      "Issuance",
      "Registry",
      "SignedMessage",
      "createReceipt",
      "createRegistry",
      "digest",
      "ed25519Signer",
      "encode",
      "encodeAttachments",
      "encodePublicKey",
      "generateKeyPair",
      "incept",
      "issue",
      "parse",
      "propose",
      "verify",
      "verifyMessage",
    ]);
  });

  test("makes the arguments of an IPEX exchange in keri/ipex", async () => {
    assert.deepEqual(Object.keys(await import("keri/ipex")).sort(), ["admit", "grant", "readAdmit", "readGrant"]);
  });

  test("has each side of a witness in its own entry point, and the storage in a third", async () => {
    assert.deepEqual(Object.keys(await import("keri/controller")).sort(), [
      "Controller",
      "MemoryKeystore",
      "createReceiptor",
      "createRequest",
      "readMailbox",
    ]);
    assert.deepEqual(Object.keys(await import("keri/store")), ["MemoryStore"]);
    assert.deepEqual(Object.keys(await import("keri/witness")).sort(), ["Witness", "WitnessError"]);
  });

  // The folders of `src/core` are internal: `keri` is all of them
  test("exposes no per-protocol entry points", async () => {
    for (const subpath of [
      "keri/core",
      "keri/keys",
      "keri/messages",
      "keri/identifiers",
      "keri/credentials",
      "keri/encoding",
      "keri/sqlite-storage",
    ]) {
      await assert.rejects(() => import(subpath), `${subpath} must not resolve`);
    }
  });
});
