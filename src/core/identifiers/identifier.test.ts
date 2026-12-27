import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, encodePrimitive, indexedSignatures, signatures } from "../../cesr/main.ts";
import { generateKeyPair, indexSignature, type Signer, signWith } from "../keys/main.ts";
import { encode, type KeyEventMessage, keyEventMessage } from "../messages/main.ts";
import { createReceipt, Identifier, type PendingEvent, propose } from "./identifier.ts";
import { createInteraction, createRotation } from "./key-event.ts";
import type { Seal } from "./seal.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function signedInception(version: 1 | 2 = 1): PendingEvent {
  return Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first);
}

function witnessedInception(): PendingEvent {
  const inception = Identifier.incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.sign(first);
}

function establishmentOnly(): Identifier {
  const inception = Identifier.incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    establishmentOnly: true,
  });
  return Identifier.from(inception.sign(first));
}

function forge(signature: string): string {
  const { code, value } = decodePrimitive(signatures, signature);
  return encodePrimitive(signatures, { code, value: value.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) });
}

describe(basename(import.meta.url), () => {
  describe("state", () => {
    test("should not let the keys of a log be reordered", () => {
      const inception = Identifier.incept({ keys: [first.publicKey, second.publicKey], next: [third.publicKeyDigest] });
      const alice = Identifier.from(inception.sign(first).sign(second));

      assert.throws(() => (alice.state.keys as string[]).reverse(), TypeError);
    });

    test("should not let the state of a pending event be changed", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => {
        (inception.state as unknown as { keys: string[] }).keys = [];
      }, TypeError);
    });

    test("should not let the witnesses of a log be added to", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => (alice.state.witnesses as string[]).push(w1.publicKey), TypeError);
    });

    test("should not let the weights of a threshold be changed", () => {
      const inception = Identifier.incept({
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

      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest], witnesses });

      assert.equal(inception.state.witnessThreshold, 3);
    });

    test("should default the witness threshold to three of four witnesses", () => {
      const witnesses = Array.from({ length: 4 }, () => generateKeyPair({ nonTransferable: true }).publicKey);

      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest], witnesses });

      assert.equal(inception.state.witnessThreshold, 3);
    });

    test("should make a key that is not transferable its own identifier", () => {
      const key = generateKeyPair({ nonTransferable: true });

      const inception = Identifier.incept({ keys: [key.publicKey], next: [] });

      assert.equal(inception.id, key.publicKey);
    });

    test("should write the traits", () => {
      const inception = Identifier.incept({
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
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const { body } = inception.message;
      assert.ok(body.t === "icp");
      assert.deepEqual(body.c, []);
      assert.equal(inception.state.establishmentOnly, false);
      assert.equal(inception.state.doNotDelegate, false);
    });

    test("should be missing the signature until it is added", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.equal(inception.complete, false);
      assert.deepEqual(inception.missing, {
        event: inception.seal.digest,
        signatures: [first.publicKey],
        receipts: [],
        anchor: null,
      });
    });

    test("should describe the first event that is incomplete, and name it", () => {
      const alice = Identifier.from(signedInception());
      const interaction = alice.interact([]);
      const signed = interaction.sign(first);
      const unsigned = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const pending = propose(signed.message, unsigned);

      assert.equal(pending.missing.event, unsigned.seal.digest);
      assert.deepEqual(pending.missing.signatures, [first.publicKey]);
      assert.throws(() => Identifier.from(pending), /needs a signature/);
    });

    test("should throw on a threshold greater than the number of keys", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], threshold: 2, next: [second.publicKeyDigest] }),
        /Invalid signing threshold/,
      );
    });

    test("should throw on weights that cannot be met", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey, second.publicKey], threshold: ["1/4", "1/4"], next: [] }),
        /Invalid signing threshold/,
      );
    });

    test("should throw on a next threshold greater than the number of next keys", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest], nextThreshold: 2 }),
        /Invalid next threshold/,
      );
    });

    test("should throw on groups of weights, which are not supported", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], threshold: [["1"]], next: [] }),
        /groups of weights/,
      );
    });

    test("should take whole weights", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey, second.publicKey],
        threshold: ["1", "0"],
        next: [],
      });

      assert.deepEqual(inception.sign(first).missing.signatures, []);
    });

    test("should throw on a key that is listed twice", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey, first.publicKey], threshold: 2, next: [] }),
        /listed twice/,
      );
    });

    test("should throw on a witness that is listed twice", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey, w1.publicKey] }),
        /listed twice/,
      );
    });

    test("should throw on a witness threshold greater than the number of witnesses", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey], witnessThreshold: 2 }),
        /Invalid witness threshold/,
      );
    });

    test("should throw on a witness threshold of zero with witnesses", () => {
      assert.throws(
        () => Identifier.incept({ keys: [first.publicKey], next: [], witnesses: [w1.publicKey], witnessThreshold: 0 }),
        /Invalid witness threshold/,
      );
    });

    test("should write a count in words, and in hex in the body", () => {
      const keys = Array.from({ length: 10 }, () => generateKeyPair().publicKey);
      const inception = Identifier.incept({ keys, threshold: 10, next: [] });

      assert.equal(inception.state.threshold, 10);
      assert.equal(JSON.parse(new TextDecoder().decode(inception.raw)).kt, "a");
    });
  });

  describe("sign", () => {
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
      const signature = first.sign(inception.raw);

      const signed = inception.sign({ publicKey: first.publicKey, signature });

      assert.equal(signed.complete, true);
    });

    test("should throw on a forged signature", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const signature = first.sign(inception.raw).map((byte, index) => (index === 0 ? byte ^ 1 : byte));

      assert.throws(() => inception.sign({ publicKey: first.publicKey, signature }), /Invalid signature/);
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
    test("should name the witnesses that can still receipt", () => {
      const inception = witnessedInception();

      assert.deepEqual(inception.attach(createReceipt(inception, w2)).missing.receipts, [w1.publicKey]);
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

    test("should throw on a receipt from someone who is not a witness", () => {
      const inception = witnessedInception();
      const outsider = generateKeyPair({ nonTransferable: true });

      assert.throws(() => inception.attach(createReceipt(inception, outsider)), /is not a witness/);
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

    test("should add a receipt that arrives after the commit", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      });
      const signed = inception.sign(first).attach(createReceipt(inception, w1));
      const alice = Identifier.from(signed);

      alice.commit(signed.attach(createReceipt(inception, w2)));

      assert.equal(alice.messages[0].witnessSignatures.length, 2);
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

  describe("commit", () => {
    function interaction(alice: Identifier, anchors: readonly Seal[] = []): PendingEvent {
      return alice.interact(anchors).sign(first);
    }

    test("should add the next event to the log", () => {
      const alice = Identifier.from(signedInception());

      alice.commit(interaction(alice));

      assert.equal(alice.state.sequence, 1);
    });

    test("should change nothing when an event is committed again", () => {
      const alice = Identifier.from(signedInception());
      const event = interaction(alice);
      alice.commit(event);
      const messages = alice.messages;

      alice.commit(event);

      assert.deepEqual(alice.messages, messages);
    });

    test("should add late evidence to an earlier event, and keep the later ones", () => {
      const inception = witnessedInception();
      const signed = inception.attach(createReceipt(inception, w1), createReceipt(inception, w2));
      const alice = Identifier.from(signed);
      const event = interaction(alice);
      alice.commit(event.attach(createReceipt(event, w1), createReceipt(event, w2)));

      alice.commit(signed);

      assert.equal(alice.state.sequence, 1);
      assert.equal(alice.messages[1].witnessSignatures.length, 2);
    });

    test("should accept an event that was made on a copy of the log, and keep its own receipts", () => {
      const inception = witnessedInception();
      const one = Identifier.from(inception.attach(createReceipt(inception, w1), createReceipt(inception, w2)));
      const copy = Identifier.from(propose(one.messages[0]));
      const event = interaction(copy);

      one.commit(event.attach(createReceipt(event, w1), createReceipt(event, w2)));

      assert.equal(one.state.sequence, 1);
    });

    test("should throw on another event with the same sequence number, and change nothing", () => {
      const alice = Identifier.from(signedInception());
      const other = interaction(alice, [{ kind: "digest", digest: alice.state.digest }]);
      alice.commit(interaction(alice));
      const messages = alice.messages;

      assert.throws(() => alice.commit(other), /disagrees with/);
      assert.deepEqual(alice.messages, messages);
    });

    test("should throw on an event that lacks a signature, and change nothing", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => alice.commit(alice.interact([])), /needs a signature/);
      assert.equal(alice.state.sequence, 0);
    });

    test("should throw on an event of another log", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => alice.commit(signedInception(2)), /disagrees with/);
    });

    test("should throw on an object that keri did not make", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => alice.commit({ ...interaction(alice) }), /Not a pending event made by keri/);
    });
  });

  describe("from", () => {
    test("should not look for an anchor in what is committed to the delegator later", () => {
      const company = Identifier.from(signedInception());
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const inception = dip.sign(second);
      company.commit(company.interact([inception.seal]).sign(first));
      const team = Identifier.from(inception.anchor(company));
      const next = generateKeyPair();
      const rotation = team.rotate({ keys: [third.publicKey], next: [next.publicKeyDigest] }).sign(third);

      company.commit(company.interact([rotation.seal]).sign(first));

      assert.equal(propose(rotation.message, team).missing.anchor, company.id);
    });

    test("should throw while a signature is missing", () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => Identifier.from(inception), /needs a signature/);
    });

    test("should throw while a receipt is missing", () => {
      const inception = witnessedInception();

      assert.throws(() => Identifier.from(inception.attach(createReceipt(inception, w1))), /needs a receipt/);
    });

    test("should throw while an event before this one is missing something", () => {
      const inception = witnessedInception();
      const alice = Identifier.from(
        inception.attach(createReceipt(inception, w1)).attach(createReceipt(inception, w2)),
      );
      const interaction = alice.interact([]);
      const signed = interaction.sign(first);
      const witnessed = signed.attach(createReceipt(signed, w1)).attach(createReceipt(signed, w2));

      const unreceipted = propose({ ...inception.message, witnessSignatures: [] });
      const loaded = propose(witnessed.message, unreceipted);

      assert.equal(loaded.missing.event, inception.seal.digest);
      assert.deepEqual(loaded.missing.receipts, [w1.publicKey, w2.publicKey]);
      assert.equal(loaded.complete, false);
      assert.throws(() => Identifier.from(loaded), /needs a receipt/);
    });
  });

  describe("events", () => {
    test("should tell what happened in a log", () => {
      const inception = signedInception();
      const anchors: Seal[] = [{ kind: "digest", digest: first.publicKeyDigest }];
      const interaction = Identifier.from(inception).interact(anchors).sign(first);
      const rotation = Identifier.from(interaction)
        .rotate({ keys: [second.publicKey], next: [] })
        .sign(second);

      const { events } = Identifier.from(rotation);

      assert.deepEqual(
        events.map(({ type, sequence, digest }) => ({ type, sequence, digest })),
        [
          { type: "inception", sequence: 0, digest: inception.seal.digest },
          { type: "interaction", sequence: 1, digest: interaction.seal.digest },
          { type: "rotation", sequence: 2, digest: rotation.seal.digest },
        ],
      );
      assert.deepEqual(events[1].anchors, anchors);
      assert.deepEqual(events[1].state.keys, [first.publicKey]);
      assert.deepEqual(events[2].state.keys, [second.publicKey]);
      assert.deepEqual(events[2].signatures, [second.publicKey]);
    });

    test("should tell what each event is missing, and not only the first", () => {
      const inception = witnessedInception();
      const unreceipted = inception.attach(createReceipt(inception, w2));
      const receipted = Identifier.from(unreceipted.attach(createReceipt(inception, w1)));
      const interaction = receipted.interact([]);

      const { events } = propose(interaction.message, unreceipted);

      assert.deepEqual(events[0].receipts, [w2.publicKey]);
      assert.deepEqual(events[0].missing, { signatures: [], receipts: [w1.publicKey], anchor: null });
      assert.deepEqual(events[1].signatures, []);
      assert.deepEqual(events[1].missing.signatures, [first.publicKey]);
    });
  });

  describe("propose", () => {
    test("should ask for the message of a pending event that it got", () => {
      assert.throws(() => propose(signedInception() as never), /got a pending event, so pass its `message`/);
    });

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
      const alice = establishmentOnly();

      assert.throws(() => propose(createInteraction(alice.state, []), alice), /establishment only/);
    });

    test("should throw on a rotation to only a key that was not committed to", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => alice.rotate({ keys: [third.publicKey], next: [] }), /cannot meet the prior next threshold/);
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
      const alice = Identifier.from(
        inception.attach(createReceipt(inception, w1)).attach(createReceipt(inception, w2)),
      );
      const prior = { ...alice.state, witnesses: [] };
      const rotation = createRotation(prior, { keys: [second.publicKey], next: [], witnesses: [w1.publicKey] });

      assert.throws(() => propose(rotation, alice), /is a witness already/);
    });

    test("should throw on an interaction without the log it follows", () => {
      const alice = Identifier.from(signedInception());
      const interaction = alice.interact([]);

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
      const keys = [first, second, third];
      const inception = Identifier.incept({ keys: keys.map((key) => key.publicKey), threshold: 2, next: [] });
      const group = Identifier.from(inception.sign(first).sign(second));
      const copy = inception.sign(third);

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
      const interaction = alice.interact([]);
      const fake = { ...alice, state: alice.state } as Identifier;

      assert.throws(() => propose(interaction.message, fake), /Not an identifier or pending event made by keri/);
    });
  });

  describe("rotate", () => {
    test("should throw on a signature by the key that it replaces", () => {
      const rotation = Identifier.from(signedInception()).rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
      });

      assert.throws(() => rotation.sign(first), /not a signing key/);
    });

    test("should take receipts from the witnesses that it makes, and not from the ones it removes", () => {
      const inception = witnessedInception();
      const alice = Identifier.from(
        inception.attach(createReceipt(inception, w1)).attach(createReceipt(inception, w2)),
      );
      const rotation = alice.rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        witnesses: [w2.publicKey],
      });

      assert.deepEqual(rotation.attach(createReceipt(rotation, w2)).missing.receipts, []);
      assert.throws(() => rotation.attach(createReceipt(rotation, w1)), /not a witness/);
    });

    test("should keep the witness threshold when the witnesses are unchanged", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      });
      const signed = inception.sign(first);
      const alice = Identifier.from(signed.attach(createReceipt(signed, w1)));

      assert.equal(alice.rotate({ keys: [second.publicKey], next: [] }).state.witnessThreshold, 1);
    });

    test("should need the prior next threshold when the new threshold is met", () => {
      const group = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: group.map((key) => key.publicKeyDigest),
        nextThreshold: 2,
      });
      const alice = Identifier.from(inception.sign(first));
      const rotation = alice.rotate({ keys: group.map((key) => key.publicKey), threshold: 1, next: [] });

      const once = rotation.sign(group[0]);
      const twice = once.sign(group[1]);

      assert.deepEqual(once.missing.signatures, [group[1].publicKey, group[2].publicKey]);
      assert.throws(() => Identifier.from(once), /needs a signature/);
      assert.deepEqual(twice.missing.signatures, []);
    });

    test("should throw on new keys that cannot meet the prior next threshold", () => {
      const group = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: group.map((key) => key.publicKeyDigest),
        nextThreshold: 2,
      });
      const alice = Identifier.from(inception.sign(first));

      assert.throws(
        () => alice.rotate({ keys: [group[0].publicKey], threshold: 1, next: [] }),
        /cannot meet the prior next threshold/,
      );
    });

    test("should add a new key when the keys that were committed to have signed", () => {
      const alice = Identifier.from(signedInception());
      const rotation = alice.rotate({ keys: [third.publicKey, second.publicKey], threshold: 1, next: [] });

      const rotated = Identifier.from(rotation.sign(second));

      assert.deepEqual(rotated.state.keys, [third.publicKey, second.publicKey]);
    });

    test("should not be complete with only the new key, when that meets the new threshold", () => {
      const alice = Identifier.from(signedInception());
      const rotation = alice.rotate({ keys: [third.publicKey, second.publicKey], threshold: 1, next: [] });

      const signed = rotation.sign(third);

      assert.deepEqual(signed.missing.signatures, [second.publicKey]);
      assert.throws(() => Identifier.from(signed), /needs a signature/);
    });

    test("should need the new key when the new threshold does", () => {
      const alice = Identifier.from(signedInception());
      const rotation = alice.rotate({ keys: [third.publicKey, second.publicKey], threshold: 2, next: [] });

      assert.deepEqual(rotation.sign(second).missing.signatures, [third.publicKey]);
      assert.equal(rotation.sign(second).sign(third).complete, true);
    });

    test("should throw on a new key next to too few that were committed to", () => {
      const [a, b] = [generateKeyPair(), generateKeyPair()];
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [a.publicKeyDigest, b.publicKeyDigest],
        nextThreshold: 2,
      });
      const alice = Identifier.from(inception.sign(first));

      assert.throws(
        () => alice.rotate({ keys: [a.publicKey, third.publicKey], next: [] }),
        /cannot meet the prior next threshold/,
      );
    });

    test("should name where each key sits in the prior next keys", () => {
      const [a, b] = [generateKeyPair(), generateKeyPair()];
      const inception = Identifier.incept({ keys: [first.publicKey], next: [a.publicKeyDigest, b.publicKeyDigest] });
      const alice = Identifier.from(inception.sign(first));
      const rotation = alice.rotate({ keys: [b.publicKey, a.publicKey], next: [] });

      const rotated = Identifier.from(rotation.sign(b).sign(a));
      const [byB, byA] = rotated.messages[1].signatures.map((signature) =>
        decodePrimitive(indexedSignatures, signature),
      );

      assert.deepEqual([byB.index, byB.ondex], [0, 1]);
      assert.deepEqual([byA.index, byA.ondex], [1, 0]);
    });

    test("should continue in the version of the log", () => {
      const alice = Identifier.from(signedInception(2));

      assert.equal(alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).state.version, 2);
    });
  });

  describe("interact", () => {
    test("should give back each kind of seal", () => {
      const alice = Identifier.from(signedInception());
      const anchors: Seal[] = [
        alice.interact([]).seal,
        { kind: "digest", digest: alice.id },
        { kind: "unknown", data: { rd: alice.id } },
        { kind: "unknown", data: { d: alice.id, msg: "hello" } },
      ];

      assert.deepEqual(alice.interact(anchors).anchors, anchors);
    });

    test("should not change when an unknown seal that it gave is changed", () => {
      const interaction = Identifier.from(signedInception()).interact([{ kind: "unknown", data: { msg: "hello" } }]);

      const [seal] = interaction.anchors;
      assert.ok(seal.kind === "unknown");
      seal.data.msg = "changed";

      assert.deepEqual(interaction.anchors, [{ kind: "unknown", data: { msg: "hello" } }]);
    });

    test("should throw on something that is not a seal", () => {
      const seal = { digest: "E" } as unknown as Seal;

      assert.throws(() => Identifier.from(signedInception()).interact([seal]), TypeError);
    });

    test("should throw on a log that is establishment only", () => {
      assert.throws(() => establishmentOnly().interact([]), /establishment only/);
    });
  });

  describe("anchor", () => {
    test("should throw when the delegator does not delegate", () => {
      const delegator = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        doNotDelegate: true,
      });
      const company = Identifier.from(delegator.sign(first));
      const inception = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      });
      const anchoring = company.interact([inception.seal]);
      const anchored = Identifier.from(anchoring.sign(first));

      assert.throws(() => inception.anchor(anchored), /does not delegate/);
    });

    test("should throw when the delegator has not anchored the event", () => {
      const company = Identifier.from(signedInception());
      const inception = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      });

      assert.throws(() => inception.anchor(company), /has not anchored/);
    });

    test("should throw when someone else than the delegator has anchored the event", () => {
      const company = Identifier.from(signedInception());
      const inception = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      });
      const other = Identifier.incept({ keys: [third.publicKey], next: [first.publicKeyDigest] });
      const anchoring = Identifier.from(other.sign(third)).interact([inception.seal]);
      const impostor = Identifier.from(anchoring.sign(third));

      assert.throws(() => inception.anchor(impostor), /has not anchored/);
    });

    test("should throw on an event that is not delegated", () => {
      const company = Identifier.from(signedInception());

      assert.throws(() => signedInception().anchor(company), /Nothing here needs an anchor/);
    });

    test("should throw on a delegator that is still pending", () => {
      const company = signedInception();
      const inception = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      });

      assert.throws(() => inception.anchor(company as unknown as Identifier), /Not an identifier made by keri/);
    });
  });

  describe("version 2", () => {
    test("should be anchored by its delegator at inception and rotation", async () => {
      let company = Identifier.from(signedInception(2));
      const inception = Identifier.incept({
        version: 2,
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      }).sign(second);
      company = Identifier.from(company.interact([inception.seal]).sign(first));
      const team = Identifier.from(inception.anchor(company));
      const rotation = team.rotate({ keys: [third.publicKey], next: [first.publicKeyDigest] }).sign(third);
      company = Identifier.from(company.interact([rotation.seal]).sign(first));

      const rotated = Identifier.from(rotation.anchor(company));

      assert.equal(rotated.state.delegator, company.id);
      assert.equal(rotated.state.sequence, 1);
      assert.equal(rotated.state.version, 2);
    });

    test("should take the third of 2-of-3 signatures after the log has moved on", () => {
      const inception = Identifier.incept({
        version: 2,
        keys: [first.publicKey, second.publicKey, third.publicKey],
        threshold: 2,
        next: [first.publicKeyDigest, second.publicKeyDigest, third.publicKeyDigest],
        nextThreshold: 2,
      });
      const group = Identifier.from(inception.sign(first).sign(second));
      group.commit(group.interact([]).sign(first).sign(second));

      group.commit(propose(inception.sign(third).message, group));

      assert.equal(group.messages[0].signatures.length, 3);
      assert.equal(group.state.sequence, 1);
    });

    test("should replace a witness in a rotation", () => {
      const w3 = generateKeyPair({ nonTransferable: true });
      const inception = Identifier.incept({
        version: 2,
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 2,
      }).sign(first);
      const alice = Identifier.from(
        inception.attach(createReceipt(inception, w1)).attach(createReceipt(inception, w2)),
      );
      const rotation = alice
        .rotate({ keys: [second.publicKey], next: [third.publicKeyDigest], witnesses: [w2.publicKey, w3.publicKey] })
        .sign(second);

      const rotated = Identifier.from(rotation.attach(createReceipt(rotation, w2)).attach(createReceipt(rotation, w3)));

      assert.deepEqual(rotated.state.witnesses, [w2.publicKey, w3.publicKey]);
    });
  });
});
