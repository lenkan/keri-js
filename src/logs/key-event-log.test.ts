import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../cesr/main.ts";
import { createInteraction, KeyEventLog as LegacyKeyEventLog, incept as legacyIncept } from "../key-events/internal.ts";
import { generateKeyPair } from "../keys/main.ts";
import { createReceipt, incept, type KeyEventLog, type PendingEvent, propose } from "./main.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function signedInception(version: 1 | 2 = 1): PendingEvent {
  const inception = incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] });
  return inception.addSignature(first.sign(inception.raw));
}

function witnessedInception(): PendingEvent {
  const inception = incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.addSignature(first.sign(inception.raw));
}

function forge(signature: string): string {
  const { code, value } = decodePrimitive(signatures, signature);
  return encodePrimitive(signatures, { code, value: value.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) });
}

describe(basename(import.meta.url), () => {
  describe("incept", () => {
    test("should make the same bytes as the message constructor", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const legacy = legacyIncept({ signingKeys: [first.publicKey], nextKeyDigests: [second.publicKeyDigest] });

      assert.deepEqual(inception.raw, legacy.raw);
    });

    test("should make a log that the existing log accepts", () => {
      const alice = signedInception().commit();
      const interaction = alice.interact({ anchors: [] });
      const messages = interaction.addSignature(first.sign(interaction.raw)).commit().messages;

      assert.equal(LegacyKeyEventLog.from(messages).state.lastEvent.s, "1");
    });

    test("should be missing the signature until it is added", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.equal(inception.complete, false);
      assert.deepEqual(inception.missing, { signatures: [first.publicKey], receipts: [], anchor: null });
    });

    test("should write a count in words, and in hex in the body", () => {
      const keys = Array.from({ length: 10 }, () => generateKeyPair().publicKey);
      const inception = incept({ keys, threshold: 10, next: [] });

      assert.equal(inception.state.threshold, 10);
      assert.equal(JSON.parse(new TextDecoder().decode(inception.raw)).kt, "a");
    });
  });

  describe("addSignature", () => {
    test("should accept the plain bytes of a signature", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const { signature } = first.sign(inception.raw);

      const signed = inception.addSignature({
        publicKey: first.publicKey,
        signature: decodePrimitive(signatures, signature as string).value,
      });

      assert.equal(signed.complete, true);
    });

    test("should throw on a forged signature", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const signature = forge(first.sign(inception.raw).signature);

      assert.throws(() => inception.addSignature({ publicKey: first.publicKey, signature }), /Invalid signature/);
    });

    test("should throw on a key that is not a signing key of the event", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => inception.addSignature(third.sign(inception.raw)), /is not a signing key/);
    });

    test("should keep one signature for each key", () => {
      const inception = signedInception();

      assert.equal(inception.addSignature(first.sign(inception.raw)).message.signatures.length, 1);
    });
  });

  describe("addReceipt", () => {
    test("should name the witnesses that can still receipt", () => {
      const inception = witnessedInception();

      assert.deepEqual(inception.addReceipt(createReceipt(inception, w2.sign(inception.raw))).missing.receipts, [
        w1.publicKey,
      ]);
    });

    test("should throw on a forged receipt", () => {
      const inception = witnessedInception();
      const signature = forge(w1.sign(inception.raw).signature);
      const forged = { ...createReceipt(inception, w1.sign(inception.raw)), witnessSignatures: [] };

      assert.throws(
        () => inception.addReceipt({ ...forged, couples: [{ publicKey: w1.publicKey, signature }] }),
        /Invalid receipt/,
      );
    });

    test("should throw on a receipt from someone who is not a witness", () => {
      const inception = witnessedInception();
      const outsider = generateKeyPair({ nonTransferable: true });

      assert.throws(
        () => inception.addReceipt(createReceipt(inception, outsider.sign(inception.raw))),
        /is not a witness/,
      );
    });

    test("should throw on a witness signature with the index of another witness", () => {
      const inception = witnessedInception();
      const [signature] = createReceipt(inception, w1.sign(inception.raw)).witnessSignatures;
      const { code, value } = decodePrimitive(indexedSignatures, signature);
      const moved = encodePrimitive(indexedSignatures, { code, value, index: 1, ondex: 1 });
      const receipt = { ...createReceipt(inception, w1.sign(inception.raw)), witnessSignatures: [moved] };

      assert.throws(() => inception.addReceipt(receipt), /Invalid signature by witness/);
    });

    test("should throw on a receipt of an event that is not in the log", () => {
      const inception = witnessedInception();
      const other = signedInception();
      const outsider = generateKeyPair({ nonTransferable: true });

      assert.throws(
        () => inception.addReceipt(createReceipt(other, outsider.sign(other.raw))),
        /which is not in this log/,
      );
    });
  });

  describe("commit", () => {
    test("should throw while a signature is missing", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => inception.commit(), /needs a signature/);
    });

    test("should throw while a receipt is missing", () => {
      const inception = witnessedInception();

      assert.throws(
        () => inception.addReceipt(createReceipt(inception, w1.sign(inception.raw))).commit(),
        /needs a receipt/,
      );
    });

    test("should throw while an event before this one is missing something", () => {
      const inception = witnessedInception();
      const receipts = [w1, w2].map((witness) => createReceipt(inception, witness.sign(inception.raw)));
      const alice = inception.addReceipt(...receipts).commit();
      const interaction = alice.interact({ anchors: [] });
      const signed = interaction.addSignature(first.sign(interaction.raw));
      const witnessed = signed.addReceipt(
        ...[w1, w2].map((witness) => createReceipt(signed, witness.sign(signed.raw))),
      );

      const unreceipted = propose({ ...inception.message, witnessSignatures: [] });
      const loaded = propose(witnessed.message, unreceipted);

      assert.deepEqual(loaded.missing.receipts, []);
      assert.equal(loaded.complete, false);
      assert.throws(() => loaded.commit(), /needs a receipt/);
    });
  });

  describe("propose", () => {
    test("should keep the signatures that the message has", () => {
      const inception = signedInception();

      assert.equal(propose(inception.message).complete, true);
    });

    test("should throw on a message with a forged signature", () => {
      const inception = signedInception();
      const [signature] = inception.message.signatures;
      const { code, value, index } = decodePrimitive(indexedSignatures, signature);
      const forged = encodePrimitive(indexedSignatures, {
        code,
        value: value.map((byte, at) => (at === 0 ? byte ^ 1 : byte)),
        index,
        ondex: index,
      });

      assert.throws(() => propose({ ...inception.message, signatures: [forged] }), /Invalid signature/);
    });

    test("should throw on an event that does not follow the log", () => {
      const alice = signedInception().commit();
      const bob = incept({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      const interaction = bob.addSignature(second.sign(bob.raw)).commit().interact({ anchors: [] });

      assert.throws(() => propose(interaction.message, alice), /belongs to/);
    });

    test("should throw on an event in another version than the log", () => {
      const alice = signedInception(2).commit();
      const interaction = createInteraction(1, LegacyKeyEventLog.from(alice.messages).state, {});

      assert.throws(() => propose(interaction, alice), /The log is in version 2/);
    });

    test("should throw on a rotation to a key that was not committed to", () => {
      const alice = signedInception().commit();

      assert.throws(() => alice.rotate({ keys: [third.publicKey], next: [] }), /was not committed to/);
    });

    test("should throw on an interaction without the log it follows", () => {
      const alice = signedInception().commit();
      const interaction = alice.interact({ anchors: [] });

      assert.throws(() => propose(interaction.message), /needs the log that it follows/);
    });

    test("should accept an event that the log has already, with the signatures of both", () => {
      const keys = [first, second, third];
      const inception = incept({ keys: keys.map((key) => key.publicKey), threshold: 2, next: [] });
      const group = inception.addSignature(first.sign(inception.raw)).addSignature(second.sign(inception.raw)).commit();
      const copy = inception.addSignature(third.sign(inception.raw));

      assert.equal(propose(copy.message, group).message.signatures.length, 3);
    });

    test("should throw on a log that keri did not make", () => {
      const alice = signedInception().commit();
      const interaction = alice.interact({ anchors: [] });
      const fake = { ...alice, state: alice.state } as KeyEventLog;

      assert.throws(() => propose(interaction.message, fake), /Not a log or pending event made by keri/);
    });
  });

  describe("rotate", () => {
    test("should keep the witness threshold when the witnesses are unchanged", () => {
      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      });
      const signed = inception.addSignature(first.sign(inception.raw));
      const alice = signed.addReceipt(createReceipt(signed, w1.sign(signed.raw))).commit();

      assert.equal(alice.rotate({ keys: [second.publicKey], next: [] }).state.witnessThreshold, 1);
    });

    test("should continue in the version of the log", () => {
      const alice = signedInception(2).commit();

      assert.equal(alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).state.version, 2);
    });
  });

  describe("addAnchor", () => {
    test("should throw when the delegator has not anchored the event", () => {
      const company = signedInception().commit();
      const inception = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.identifier,
      });

      assert.throws(() => inception.addAnchor(company), /has not anchored/);
    });

    test("should throw on an event that is not delegated", () => {
      const company = signedInception().commit();

      assert.throws(() => signedInception().addAnchor(company), /Nothing here needs an anchor/);
    });

    test("should throw on a delegator that is still pending", () => {
      const company = signedInception();
      const inception = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.identifier,
      });

      assert.throws(() => inception.addAnchor(company as unknown as KeyEventLog), /Not a committed log/);
    });
  });
});
