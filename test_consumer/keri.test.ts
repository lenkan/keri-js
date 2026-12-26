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
    const log = Identifier.from(inception.sign({ publicKey, signature }));

    assert.equal(log.state.keys[0], publicKey);
  });

  test("writes a log that parses back, and verifies", async () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const log = Identifier.from(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));

    const stream = encode(log.messages);
    const [read, ...rest] = await Array.fromAsync(parse(stream));

    assert.equal(rest.length, 0);
    assert.ok(read.kind === "key-event");
    assert.deepEqual(Identifier.from(propose(read)).state, log.state);
    assert.ok(encodeAttachments(read).startsWith("-V"));

    const result = await verify([stream]);
    assert.deepEqual(result.problems, []);
    assert.deepEqual([...result.identifiers.keys()], [log.id]);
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
      "createCredential",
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

  // No per-protocol subpath: it would hand out `incept` with the namespace stripped off, the one
  // thing the grouping exists to prevent. `keri/witness` is not one — it publishes an application
  // over the primitives, not a slice of them.
  test("exposes no per-protocol entry points", async () => {
    for (const subpath of [
      "keri/key-events",
      "keri/logs",
      "keri/registries",
      "keri/routed-events",
      "keri/credentials",
      "keri/encoding",
      "keri/sqlite-storage",
    ]) {
      await assert.rejects(() => import(subpath), `${subpath} must not resolve`);
    }
  });
});
