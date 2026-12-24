import assert from "node:assert";
import { describe, test } from "node:test";
import { encodeAttachments, generateKeyPair, incept, type PendingEvent, parse } from "keri";
import { MemoryStore, Witness } from "keri/witness";

function createWitness(): Witness {
  return new Witness({
    privateKey: generateKeyPair().privateKey,
    url: "http://localhost:5631",
    store: new MemoryStore(),
  });
}

function signedInception(witness: Witness): PendingEvent {
  const current = generateKeyPair();
  const next = generateKeyPair();
  const inception = incept({
    keys: [current.publicKey],
    next: [next.publicKeyDigest],
    witnesses: [witness.identifier],
  });
  return inception.addSignature(current.sign(inception.raw));
}

function requestReceipt(witness: Witness, event: PendingEvent): Promise<Response> {
  return witness.fetch(
    new Request("http://localhost:5631/receipts", {
      method: "POST",
      body: new TextDecoder().decode(event.raw),
      headers: { "CESR-ATTACHMENT": encodeAttachments(event.message) },
    }),
  );
}

describe("keri/witness", () => {
  test("receipts a key event over its own fetch handler, so that it can be committed", async () => {
    const witness = createWitness();
    const inception = signedInception(witness);
    assert.deepEqual(inception.missing.receipts, [witness.identifier]);

    const response = await requestReceipt(witness, inception);
    assert.strictEqual(response.status, 200);

    const [receipt] = await Array.fromAsync(parse(response.body ?? new Uint8Array()));
    assert.ok(receipt.kind === "receipt");

    const log = inception.addReceipt(receipt).commit();
    assert.deepEqual(log.state.witnesses, [witness.identifier]);
  });

  test("serves the receipted identifier back as an OOBI", async () => {
    const witness = createWitness();
    const inception = signedInception(witness);
    await requestReceipt(witness, inception);

    const response = await witness.fetch(new Request(`http://localhost:5631/oobi/${inception.identifier}`));
    assert.strictEqual(response.status, 200);
    assert.strictEqual(response.headers.get("Keri-Aid"), inception.identifier);

    const [stored] = await Array.fromAsync(parse(response.body ?? new Uint8Array()));
    assert.ok(stored.kind === "key-event");
    assert.strictEqual(stored.body.i, inception.identifier);
    assert.strictEqual(stored.witnessSignatures.length, 1);
  });
});
