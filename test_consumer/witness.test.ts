import assert from "node:assert";
import { describe, test } from "node:test";
import { encodeAttachments, generateKeyPair, KeyEvent, parse, sign } from "keri";
import { Decoder, signatures } from "keri/cesr";
import { MemoryStore, Witness } from "keri/witness";

describe("keri/witness", () => {
  test("receipts a key event over its own fetch handler", async () => {
    const witness = new Witness({
      privateKey: generateKeyPair().privateKey,
      url: "http://localhost:5631",
      store: new MemoryStore(),
    });

    const current = generateKeyPair();
    const next = generateKeyPair();
    const icp = sign(
      KeyEvent.incept({
        signingKeys: [current.publicKey],
        nextKeyDigests: [next.publicKeyDigest],
        backers: [witness.aid],
      }),
      { signers: [current] },
    );

    const response = await witness.fetch(
      new Request("http://localhost:5631/receipts", {
        method: "POST",
        body: new TextDecoder().decode(icp.raw),
        headers: {
          "CESR-ATTACHMENT": encodeAttachments(icp),
        },
      }),
    );

    assert.strictEqual(response.status, 200);

    const [receipt] = await Array.fromAsync(parse(response.body ?? new Uint8Array()));
    assert.ok(receipt.kind === "receipt");
    assert.strictEqual(receipt.body.d, icp.body.d);

    const [couple] = receipt.couples;
    assert.strictEqual(couple.publicKey, witness.aid);
    const [signature] = new Decoder({ type: signatures }).decode(couple.signature);
    assert.strictEqual(signature.value.length, 64);
  });

  test("serves the receipted identifier back as an OOBI", async () => {
    const witness = new Witness({
      privateKey: generateKeyPair().privateKey,
      url: "http://localhost:5631",
      store: new MemoryStore(),
    });

    const current = generateKeyPair();
    const next = generateKeyPair();
    const icp = sign(
      KeyEvent.incept({
        signingKeys: [current.publicKey],
        nextKeyDigests: [next.publicKeyDigest],
        backers: [witness.aid],
      }),
      { signers: [current] },
    );

    await witness.fetch(
      new Request("http://localhost:5631/receipts", {
        method: "POST",
        body: new TextDecoder().decode(icp.raw),
        headers: {
          "CESR-ATTACHMENT": encodeAttachments(icp),
        },
      }),
    );

    const response = await witness.fetch(new Request(`http://localhost:5631/oobi/${icp.body.i}`));
    assert.strictEqual(response.status, 200);
    assert.strictEqual(response.headers.get("Keri-Aid"), icp.body.i);

    const [stored] = await Array.fromAsync(parse(response.body ?? new Uint8Array()));
    assert.ok(stored.kind === "key-event");
    assert.strictEqual(stored.body.i, icp.body.i);
    assert.strictEqual(stored.witnessSignatures.length, 1);
  });
});
