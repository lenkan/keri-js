import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../cesr/main.ts";
import { keyEventMessage } from "../events/main.ts";
import { createInteraction, createRotation } from "../key-events/main.ts";
import { generateKeyPair, indexSignatures } from "../keys/main.ts";
import { createReceipt, incept, type KeyEventLog, type PendingEvent, propose, type Seal } from "./main.ts";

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

function establishmentOnly(): KeyEventLog {
  const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest], establishmentOnly: true });
  return inception.addSignature(first.sign(inception.raw)).commit();
}

function forge(signature: string): string {
  const { code, value } = decodePrimitive(signatures, signature);
  return encodePrimitive(signatures, { code, value: value.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) });
}

describe(basename(import.meta.url), () => {
  describe("state", () => {
    test("should not let the keys of a log be reordered", () => {
      const inception = incept({ keys: [first.publicKey, second.publicKey], next: [third.publicKeyDigest] });
      const log = inception.addSignature(first.sign(inception.raw)).addSignature(second.sign(inception.raw)).commit();

      assert.throws(() => (log.state.keys as string[]).reverse(), TypeError);
    });

    test("should not let the state of a pending event be changed", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => {
        (inception.state as unknown as { keys: string[] }).keys = [];
      }, TypeError);
    });

    test("should not let the witnesses of a log be added to", () => {
      const log = signedInception().commit();

      assert.throws(() => (log.state.witnesses as string[]).push(w1.publicKey), TypeError);
    });

    test("should not let the weights of a threshold be changed", () => {
      const inception = incept({
        keys: [first.publicKey, second.publicKey],
        threshold: ["1/2", "1/2"],
        next: [third.publicKeyDigest],
      });

      assert.throws(() => (inception.state.threshold as string[]).fill("1"), TypeError);
    });
  });

  describe("incept", () => {
    test("should default the witness threshold to all of three witnesses", () => {
      const witnesses = [w1, w2, generateKeyPair({ nonTransferable: true })].map(({ publicKey }) => publicKey);

      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest], witnesses });

      assert.equal(inception.state.witnessThreshold, 3);
    });

    test("should default the witness threshold to three of four witnesses", () => {
      const witnesses = Array.from({ length: 4 }, () => generateKeyPair({ nonTransferable: true }).publicKey);

      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest], witnesses });

      assert.equal(inception.state.witnessThreshold, 3);
    });

    test("should make a key that is not transferable its own identifier", () => {
      const key = generateKeyPair({ nonTransferable: true });

      const inception = incept({ keys: [key.publicKey], next: [] });

      assert.equal(inception.identifier, key.publicKey);
    });

    test("should write the traits", () => {
      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        establishmentOnly: true,
        doNotDelegate: true,
      });

      const { body } = inception.message;
      assert.ok(body.t === "icp");
      assert.deepEqual(body.c, ["EO", "DND"]);
      assert.equal(inception.state.establishmentOnly, true);
      assert.equal(inception.state.doNotDelegate, true);
    });

    test("should write no traits when none are asked for", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const { body } = inception.message;
      assert.ok(body.t === "icp");
      assert.deepEqual(body.c, []);
      assert.equal(inception.state.establishmentOnly, false);
      assert.equal(inception.state.doNotDelegate, false);
    });

    test("should be missing the signature until it is added", () => {
      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.equal(inception.complete, false);
      assert.deepEqual(inception.missing, {
        event: inception.seal.digest,
        signatures: [first.publicKey],
        receipts: [],
        anchor: null,
      });
    });

    test("should describe the first event that is incomplete, and name it", () => {
      const alice = signedInception().commit();
      const interaction = alice.interact({ anchors: [] });
      const signed = interaction.addSignature(first.sign(interaction.raw));
      const unsigned = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const pending = propose(signed.message, unsigned);

      assert.equal(pending.missing.event, unsigned.seal.digest);
      assert.deepEqual(pending.missing.signatures, [first.publicKey]);
      assert.throws(() => pending.commit(), /needs a signature/);
    });

    test("should throw on a threshold greater than the number of keys", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey], threshold: 2, next: [second.publicKeyDigest] }),
        /Invalid signing threshold/,
      );
    });

    test("should throw on weights that cannot be met", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey, second.publicKey], threshold: ["1/4", "1/4"], next: [] }),
        /Invalid signing threshold/,
      );
    });

    test("should throw on a next threshold greater than the number of next keys", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey], next: [second.publicKeyDigest], nextThreshold: 2 }),
        /Invalid next threshold/,
      );
    });

    test("should throw on groups of weights, which are not supported", () => {
      assert.throws(() => incept({ keys: [first.publicKey], threshold: [["1"]], next: [] }), /groups of weights/);
    });

    test("should take whole weights", () => {
      const inception = incept({ keys: [first.publicKey, second.publicKey], threshold: ["1", "0"], next: [] });

      assert.deepEqual(inception.addSignature(first.sign(inception.raw)).missing.signatures, []);
    });

    test("should throw on a key that is listed twice", () => {
      assert.throws(() => incept({ keys: [first.publicKey, first.publicKey], threshold: 2, next: [] }), /listed twice/);
    });

    test("should throw on a witness that is listed twice", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey, w1.publicKey] }),
        /listed twice/,
      );
    });

    test("should throw on a witness threshold greater than the number of witnesses", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey], witnessThreshold: 2 }),
        /Invalid witness threshold/,
      );
    });

    test("should throw on a witness threshold of zero with witnesses", () => {
      assert.throws(
        () => incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey], witnessThreshold: 0 }),
        /Invalid witness threshold/,
      );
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
      const forged = createReceipt(inception, w1.sign(inception.raw));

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
      const [couple] = createReceipt(inception, w1.sign(inception.raw)).couples;
      // The signature of w1, at the index of w2
      const [moved] = indexSignatures([couple], [w2.publicKey, w1.publicKey]);
      const receipt = { ...createReceipt(inception, w1.sign(inception.raw)), couples: [], witnessSignatures: [moved] };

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

      assert.equal(loaded.missing.event, inception.seal.digest);
      assert.deepEqual(loaded.missing.receipts, [w1.publicKey, w2.publicKey]);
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
      const prior = { identifier: alice.identifier, sequence: 0, digest: alice.messages[0].body.d, backers: [] };
      const interaction = createInteraction(1, prior, []);

      assert.throws(() => propose(interaction, alice), /The log is in version 2/);
    });

    test("should throw on an interaction in a log that is establishment only", () => {
      const log = establishmentOnly();
      const prior = { identifier: log.identifier, sequence: 0, digest: log.messages[0].body.d, backers: [] };

      assert.throws(() => propose(createInteraction(1, prior, []), log), /establishment only/);
    });

    test("should throw on a rotation to a key that was not committed to", () => {
      const alice = signedInception().commit();

      assert.throws(() => alice.rotate({ keys: [third.publicKey], next: [] }), /was not committed to/);
    });

    test("should throw on a rotation signature that names another prior next key", () => {
      const [a, b] = [generateKeyPair(), generateKeyPair()];
      const inception = incept({ keys: [first.publicKey], next: [a.publicKeyDigest, b.publicKeyDigest] });
      const alice = inception.addSignature(first.sign(inception.raw)).commit();
      const rotation = alice.rotate({ keys: [b.publicKey, a.publicKey], next: [] });
      // Indexed as KERIpy does by default, with the ondex the same as the index
      const signatures = indexSignatures([b.sign(rotation.raw), a.sign(rotation.raw)], [b.publicKey, a.publicKey]);

      assert.throws(() => propose({ ...rotation.message, signatures }, alice), /prior next key/);
    });

    test("should throw on a rotation that removes someone who is not a witness", () => {
      const alice = signedInception().commit();
      const prior = { identifier: alice.identifier, sequence: 0, digest: alice.state.digest, backers: [] };
      const rotation = createRotation(1, prior, {
        signingKeys: [second.publicKey],
        nextKeyDigests: [],
        removeBackers: [w1.publicKey],
      });

      assert.throws(() => propose(rotation, alice), /not a witness/);
    });

    test("should throw on a rotation that adds a witness it has already", () => {
      const inception = witnessedInception();
      const alice = inception
        .addReceipt(createReceipt(inception, w1.sign(inception.raw)), createReceipt(inception, w2.sign(inception.raw)))
        .commit();
      const prior = {
        identifier: alice.identifier,
        sequence: 0,
        digest: alice.state.digest,
        backers: alice.state.witnesses,
      };
      const rotation = createRotation(1, prior, {
        signingKeys: [second.publicKey],
        nextKeyDigests: [],
        addBackers: [w1.publicKey],
        backerThreshold: 2,
      });

      assert.throws(() => propose(rotation, alice), /is a witness already/);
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

    test("should throw on an inception that claims the identifier of someone else", () => {
      const alice = signedInception().commit();
      const bob = incept({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      const claimed = keyEventMessage({ ...bob.message.body, i: alice.identifier });

      assert.throws(() => propose(claimed));
    });

    test("should throw on a log that keri did not make", () => {
      const alice = signedInception().commit();
      const interaction = alice.interact({ anchors: [] });
      const fake = { ...alice, state: alice.state } as KeyEventLog;

      assert.throws(() => propose(interaction.message, fake), /Not a log or pending event made by keri/);
    });
  });

  describe("rotate", () => {
    test("should throw on a signature by the key that it replaces", () => {
      const rotation = signedInception()
        .commit()
        .rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });

      assert.throws(() => rotation.addSignature(first.sign(rotation.raw)), /not a signing key/);
    });

    test("should take receipts from the witnesses that it makes, and not from the ones it removes", () => {
      const inception = witnessedInception();
      const alice = inception
        .addReceipt(createReceipt(inception, w1.sign(inception.raw)), createReceipt(inception, w2.sign(inception.raw)))
        .commit();
      const rotation = alice.rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        witnesses: [w2.publicKey],
      });

      assert.deepEqual(rotation.addReceipt(createReceipt(rotation, w2.sign(rotation.raw))).missing.receipts, []);
      assert.throws(() => rotation.addReceipt(createReceipt(rotation, w1.sign(rotation.raw))), /not a witness/);
    });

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

    test("should need the prior next threshold when the new threshold is met", () => {
      const group = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const inception = incept({
        keys: [first.publicKey],
        next: group.map((key) => key.publicKeyDigest),
        nextThreshold: 2,
      });
      const alice = inception.addSignature(first.sign(inception.raw)).commit();
      const rotation = alice.rotate({ keys: group.map((key) => key.publicKey), threshold: 1, next: [] });

      const once = rotation.addSignature(group[0].sign(rotation.raw));
      const twice = once.addSignature(group[1].sign(rotation.raw));

      assert.deepEqual(once.missing.signatures, [group[1].publicKey, group[2].publicKey]);
      assert.throws(() => once.commit(), /needs a signature/);
      assert.deepEqual(twice.missing.signatures, []);
    });

    test("should throw on new keys that cannot meet the prior next threshold", () => {
      const group = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const inception = incept({
        keys: [first.publicKey],
        next: group.map((key) => key.publicKeyDigest),
        nextThreshold: 2,
      });
      const alice = inception.addSignature(first.sign(inception.raw)).commit();

      assert.throws(
        () => alice.rotate({ keys: [group[0].publicKey], threshold: 1, next: [] }),
        /cannot meet the prior next threshold/,
      );
    });

    test("should name where each key sits in the prior next keys", () => {
      const [a, b] = [generateKeyPair(), generateKeyPair()];
      const inception = incept({ keys: [first.publicKey], next: [a.publicKeyDigest, b.publicKeyDigest] });
      const alice = inception.addSignature(first.sign(inception.raw)).commit();
      const rotation = alice.rotate({ keys: [b.publicKey, a.publicKey], next: [] });

      const rotated = rotation.addSignature(b.sign(rotation.raw)).addSignature(a.sign(rotation.raw)).commit();
      const [byB, byA] = rotated.messages[1].signatures.map((signature) =>
        decodePrimitive(indexedSignatures, signature),
      );

      assert.deepEqual([byB.index, byB.ondex], [0, 1]);
      assert.deepEqual([byA.index, byA.ondex], [1, 0]);
    });

    test("should continue in the version of the log", () => {
      const alice = signedInception(2).commit();

      assert.equal(alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).state.version, 2);
    });
  });

  describe("interact", () => {
    test("should give back each kind of seal", () => {
      const alice = signedInception().commit();
      const anchors: Seal[] = [
        alice.interact({ anchors: [] }).seal,
        { kind: "digest", digest: alice.identifier },
        { kind: "unknown", data: { rd: alice.identifier } },
        { kind: "unknown", data: { d: alice.identifier, msg: "hello" } },
      ];

      assert.deepEqual(alice.interact({ anchors }).anchors, anchors);
    });

    test("should not change when an unknown seal that it gave is changed", () => {
      const interaction = signedInception()
        .commit()
        .interact({ anchors: [{ kind: "unknown", data: { msg: "hello" } }] });

      const [seal] = interaction.anchors;
      assert.ok(seal.kind === "unknown");
      seal.data.msg = "changed";

      assert.deepEqual(interaction.anchors, [{ kind: "unknown", data: { msg: "hello" } }]);
    });

    test("should throw on something that is not a seal", () => {
      const seal = { digest: "E" } as unknown as Seal;

      assert.throws(
        () =>
          signedInception()
            .commit()
            .interact({ anchors: [seal] }),
        TypeError,
      );
    });

    test("should throw on a log that is establishment only", () => {
      assert.throws(() => establishmentOnly().interact({ anchors: [] }), /establishment only/);
    });
  });

  describe("addAnchor", () => {
    test("should throw when the delegator does not delegate", () => {
      const delegator = incept({ keys: [first.publicKey], next: [second.publicKeyDigest], doNotDelegate: true });
      const company = delegator.addSignature(first.sign(delegator.raw)).commit();
      const inception = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.identifier,
      });
      const anchoring = company.interact({ anchors: [inception.seal] });
      const anchored = anchoring.addSignature(first.sign(anchoring.raw)).commit();

      assert.throws(() => inception.addAnchor(anchored), /does not delegate/);
    });

    test("should throw when the delegator has not anchored the event", () => {
      const company = signedInception().commit();
      const inception = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.identifier,
      });

      assert.throws(() => inception.addAnchor(company), /has not anchored/);
    });

    test("should throw when someone else than the delegator has anchored the event", () => {
      const company = signedInception().commit();
      const inception = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.identifier,
      });
      const other = incept({ keys: [third.publicKey], next: [first.publicKeyDigest] });
      const anchoring = other
        .addSignature(third.sign(other.raw))
        .commit()
        .interact({ anchors: [inception.seal] });
      const impostor = anchoring.addSignature(third.sign(anchoring.raw)).commit();

      assert.throws(() => inception.addAnchor(impostor), /has not anchored/);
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
