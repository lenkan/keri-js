import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../../cesr/main.ts";
import { generateKeyPair, indexSignature, type Signer, signWith } from "../keys/main.ts";
import {
  createInteraction,
  createRotation,
  encode,
  type KeyEventMessage,
  keyEventMessage,
  type Seal,
} from "../messages/main.ts";
import { Identifier } from "./identifier.ts";
import { createReceipt, type KeyEvent, propose } from "./key-event.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function signedInception(version: 1 | 2 = 1): KeyEvent {
  return Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first);
}

function witnessedInception(): KeyEvent {
  const inception = Identifier.incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.sign(first);
}

function delegatedInception(delegator: string): KeyEvent {
  return Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator });
}

function forge(signature: string): string {
  const { code, value } = decodePrimitive(signatures, signature);
  return encodePrimitive(signatures, { code, value: value.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) });
}

describe(basename(import.meta.url), () => {
  describe("missing", () => {
    test("should have the signature until it is added", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.equal(inception.complete, false);
      assert.deepEqual(inception.missing, { signatures: [first.publicKey], receipts: [], anchor: null });
    });

    test("should be about this event, and `complete` about the ones before it too", () => {
      const interaction = Identifier.from(signedInception()).interact([]).sign(first);
      const unsigned = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const event = propose(interaction.message, unsigned);

      assert.deepEqual(event.missing.signatures, []);
      assert.equal(event.complete, false);
      assert.equal(event.events.find(({ complete }) => !complete)?.said, unsigned.said);
    });
  });

  describe("sign", () => {
    test("should change the event, and give it back", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const signed = inception.sign(first);

      assert.equal(signed, inception);
      assert.equal(inception.complete, true);
      assert.deepEqual(inception.signatures, [first.publicKey]);
    });

    test("should sign with one signer after another", () => {
      const alice = Identifier.from(
        Identifier.incept({ keys: [first.publicKey, second.publicKey], next: [] })
          .sign(first)
          .sign(second),
      );

      assert.equal(alice.messages[0].signatures.length, 2);
    });

    test("should throw on a signer that is async", () => {
      const signer = { publicKey: first.publicKey, sign: async (payload: Uint8Array) => first.sign(payload) };
      const inception = Identifier.incept({ keys: [first.publicKey], next: [] });

      assert.throws(() => inception.sign(signer as unknown as Signer), /format bytes/);
    });

    test("should accept the plain bytes of a signature", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      inception.sign({ publicKey: first.publicKey, signature: first.sign(inception.raw) });

      assert.equal(inception.complete, true);
    });

    test("should throw on a forged signature, and change nothing", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const signature = first.sign(inception.raw).map((byte, index) => (index === 0 ? byte ^ 1 : byte));

      assert.throws(() => inception.sign({ publicKey: first.publicKey, signature }), /Invalid signature/);
      assert.deepEqual(inception.signatures, []);
    });

    test("should throw on a key that is not a signing key of the event", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => inception.sign(third), /is not a signing key/);
    });

    test("should keep one signature for each key", () => {
      const inception = signedInception();

      assert.equal(inception.sign(first).message.signatures.length, 1);
    });
  });

  describe("attach", () => {
    test("should change the event, which names the witnesses that can still receipt", () => {
      const inception = witnessedInception();

      const attached = inception.attach(createReceipt(inception, w2));

      assert.equal(attached, inception);
      assert.deepEqual(inception.receipts, [w2.publicKey]);
      assert.deepEqual(inception.missing.receipts, [w1.publicKey]);
    });

    test("should change nothing when it throws, also when an earlier message was fine", () => {
      const inception = witnessedInception();
      const outsider = generateKeyPair({ nonTransferable: true });

      assert.throws(
        () => inception.attach(createReceipt(inception, w1), createReceipt(inception, outsider)),
        /is not a witness/,
      );
      assert.deepEqual(inception.receipts, []);
    });

    test("should throw on a forged receipt", () => {
      const inception = witnessedInception();
      const signature = forge(signWith(w1, inception.raw).signature);
      const forged = createReceipt(inception, w1);

      assert.throws(
        () => inception.attach({ ...forged, nonTransferableSignatures: [{ publicKey: w1.publicKey, signature }] }),
        /Invalid signature by/,
      );
    });

    test("should throw on a witness signature with the index of another witness", () => {
      const inception = witnessedInception();
      const [signature] = createReceipt(inception, w1).nonTransferableSignatures;
      // The signature of w1, at the index of w2
      const moved = indexSignature(signature, [w2.publicKey, w1.publicKey]);
      const receipt = {
        ...createReceipt(inception, w1),
        nonTransferableSignatures: [],
        witnessSignatures: [moved],
      };

      assert.throws(() => inception.attach(receipt), /Invalid signature by/);
    });

    test("should throw on a receipt of an event that is not in the log", () => {
      const inception = witnessedInception();
      const other = signedInception();
      const outsider = generateKeyPair({ nonTransferable: true });

      assert.throws(() => inception.attach(createReceipt(other, outsider)), /which is not in this log/);
    });

    test("should throw on a message that is not a receipt or a key event", () => {
      const inception = witnessedInception();
      const reply = Identifier.from(signedInception()).reply({ route: "/x", data: {} });

      assert.throws(() => inception.attach(reply.message), /A reply message is not a receipt or a key event/);
    });

    test("should say that it got bytes", () => {
      const inception = witnessedInception();
      const bytes = encode([inception.message]);

      assert.throws(
        () => inception.attach(bytes as never),
        /Expected a message, such as one from parse\(\), and got bytes/,
      );
    });

    test("should throw on a whole stream with an event that is not in the log", () => {
      const inception = witnessedInception();
      const other = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest] });

      assert.throws(() => inception.attach(...inception.messages, ...other.messages), /is not in this log/);
    });
  });

  describe("anchor", () => {
    test("should change the event, and give it back", () => {
      const company = Identifier.from(signedInception());
      const inception = delegatedInception(company.id).sign(second);
      company.commit(company.interact([inception]).sign(first));

      const anchored = inception.anchor(company);

      assert.equal(anchored, inception);
      assert.equal(inception.complete, true);
    });

    test("should throw when the delegator does not delegate", () => {
      const company = Identifier.from(
        Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest], doNotDelegate: true }).sign(first),
      );
      const inception = delegatedInception(company.id);
      company.commit(company.interact([inception]).sign(first));

      assert.throws(() => inception.anchor(company), /does not delegate/);
    });

    test("should throw when the delegator has not anchored the event", () => {
      const company = Identifier.from(signedInception());

      assert.throws(() => delegatedInception(company.id).anchor(company), /has not anchored/);
    });

    test("should throw when someone else than the delegator has anchored the event", () => {
      const company = Identifier.from(signedInception());
      const inception = delegatedInception(company.id);
      const impostor = Identifier.from(
        Identifier.incept({ keys: [third.publicKey], next: [first.publicKeyDigest] }).sign(third),
      );
      impostor.commit(impostor.interact([inception]).sign(third));

      assert.throws(() => inception.anchor(impostor), /has not anchored/);
    });

    test("should throw on an event that is not delegated", () => {
      const company = Identifier.from(signedInception());

      assert.throws(() => signedInception().anchor(company), /Nothing here needs an anchor/);
    });

    test("should throw on a delegator that is still an event", () => {
      const company = signedInception();
      const inception = delegatedInception(company.id);

      assert.throws(() => inception.anchor(company as unknown as Identifier), /Not an identifier made by keri/);
    });
  });

  describe("events", () => {
    test("should tell what each event is missing", () => {
      const inception = witnessedInception();
      const receipts = [createReceipt(inception, w1), createReceipt(inception, w2)];
      const receipted = Identifier.from(propose(inception.message).attach(...receipts));
      const interaction = receipted.interact([]);
      inception.attach(receipts[1]);

      const { events } = propose(interaction.message, inception);

      assert.deepEqual(events[0].receipts, [w2.publicKey]);
      assert.deepEqual(events[0].missing, { signatures: [], receipts: [w1.publicKey], anchor: null });
      assert.deepEqual(events[1].signatures, []);
      assert.deepEqual(events[1].missing.signatures, [first.publicKey]);
    });

    test("should each have the log up to that event", () => {
      const alice = Identifier.from(signedInception());
      alice.commit(alice.interact([]).sign(first));

      const [inception, interaction] = alice.events;

      assert.equal(inception.messages.length, 1);
      assert.equal(interaction.messages.length, 2);
    });
  });

  describe("propose", () => {
    test("should ask for the message of an event that it got", () => {
      assert.throws(() => propose(signedInception() as never), /got an event, so pass its `message`/);
    });

    test("should keep the signatures that the message has", () => {
      const inception = signedInception();

      assert.equal(propose(inception.message).complete, true);
    });

    test("should not change the event that it follows", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      propose(inception.message, inception).sign(first);

      assert.equal(inception.complete, false);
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

    test("should throw on a message that is not a key event", () => {
      const receipt = createReceipt(witnessedInception(), w1);

      assert.throws(() => propose(receipt as unknown as KeyEventMessage), /A receipt message is not a key event/);
    });

    test("should throw on an event that does not follow the log", () => {
      const alice = Identifier.from(signedInception());
      const bob = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      const interaction = Identifier.from(bob.sign(second)).interact([]);

      assert.throws(() => propose(interaction.message, alice), /belongs to/);
    });

    test("should throw on an event in another version than the log", () => {
      const alice = Identifier.from(signedInception(2));
      const interaction = createInteraction({ ...alice.state, version: 1 }, []);

      assert.throws(() => propose(interaction, alice), /The log is in version 2/);
    });

    test("should throw on an interaction in a log that is establishment only", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        establishmentOnly: true,
      });
      const alice = Identifier.from(inception.sign(first));

      assert.throws(() => propose(createInteraction(alice.state, []), alice), /establishment only/);
    });

    test("should throw on a rotation signature that names another prior next key", () => {
      const [a, b] = [generateKeyPair(), generateKeyPair()];
      const inception = Identifier.incept({ keys: [first.publicKey], next: [a.publicKeyDigest, b.publicKeyDigest] });
      const alice = Identifier.from(inception.sign(first));
      const rotation = alice.rotate({ keys: [b.publicKey, a.publicKey], next: [] });
      // Indexed as KERIpy does by default, with the ondex the same as the index
      const keys = [b.publicKey, a.publicKey];
      const signatures = [b, a].map((key) => indexSignature(signWith(key, rotation.raw), keys));

      assert.throws(() => propose({ ...rotation.message, signatures }, alice), /prior next key/);
    });

    test("should throw on a rotation that removes someone who is not a witness", () => {
      const alice = Identifier.from(signedInception());
      const prior = { ...alice.state, witnesses: [w1.publicKey] };
      const rotation = createRotation(prior, { keys: [second.publicKey], next: [], witnesses: [] });

      assert.throws(() => propose(rotation, alice), /not a witness/);
    });

    test("should throw on a rotation that adds a witness it has already", () => {
      const inception = witnessedInception();
      const alice = Identifier.from(inception.attach(createReceipt(inception, w1), createReceipt(inception, w2)));
      const prior = { ...alice.state, witnesses: [] };
      const rotation = createRotation(prior, { keys: [second.publicKey], next: [], witnesses: [w1.publicKey] });

      assert.throws(() => propose(rotation, alice), /is a witness already/);
    });

    test("should throw on an interaction without the log it follows", () => {
      const interaction = Identifier.from(signedInception()).interact([]);

      assert.throws(() => propose(interaction.message), /needs the log that it follows/);
    });

    test("should throw on a rotation without its log, also when it adds a witness", () => {
      const rotation = Identifier.from(signedInception()).rotate({
        keys: [second.publicKey],
        next: [],
        witnesses: [w1.publicKey, w2.publicKey],
      });

      assert.throws(() => propose(rotation.message), /needs the log that it follows/);
    });

    test("should accept an event that the log has already, with the signatures of both", () => {
      const keys = [first, second, third].map(({ publicKey }) => publicKey);
      const inception = Identifier.incept({ keys, threshold: 2, next: [] });
      const copy = propose(inception.message).sign(third);
      const group = Identifier.from(inception.sign(first).sign(second));

      assert.equal(propose(copy.message, group).message.signatures.length, 3);
    });

    test("should throw on an inception that claims the identifier of someone else", () => {
      const alice = Identifier.from(signedInception());
      const bob = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      const claimed = keyEventMessage({ ...bob.message.body, i: alice.id });

      assert.throws(() => propose(claimed));
    });

    test("should throw on an identifier that keri did not make", () => {
      const alice = Identifier.from(signedInception());
      const fake = { ...alice, state: alice.state } as Identifier;

      assert.throws(() => propose(alice.interact([]).message, fake), /Not an identifier made by keri/);
    });
  });

  test("should give what it anchors, and the seal of itself", () => {
    const anchors: Seal[] = [{ kind: "digest", digest: first.publicKeyDigest }];
    const alice = Identifier.from(signedInception());

    const interaction = alice.interact(anchors);

    assert.deepEqual(interaction.anchors, anchors);
    assert.deepEqual(interaction.seal, { kind: "event", id: alice.id, sequence: 1, digest: interaction.said });
  });
});
