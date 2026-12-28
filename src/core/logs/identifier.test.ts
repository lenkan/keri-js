import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, indexedSignatures } from "../../cesr/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import type { Seal } from "../messages/main.ts";
import { Identifier } from "./identifier.ts";
import { createReceipt, type KeyEvent, propose } from "./key-event.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function signedInception(version: 1 | 2 = 1): KeyEvent {
  return Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first);
}

function witnessedInception(version: 1 | 2 = 1): KeyEvent {
  const inception = Identifier.incept({
    version,
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.sign(first);
}

function receipted(event: KeyEvent): KeyEvent {
  return event.attach(createReceipt(event, w1), createReceipt(event, w2));
}

describe(basename(import.meta.url), () => {
  describe("state", () => {
    test("should not let the keys of a log be reordered", () => {
      const inception = Identifier.incept({ keys: [first.publicKey, second.publicKey], next: [third.publicKeyDigest] });
      const alice = Identifier.from(inception.sign(first).sign(second));

      assert.throws(() => (alice.state.keys as string[]).reverse(), TypeError);
    });

    test("should not let the state of an event be changed", () => {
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

  describe("commit", () => {
    function interaction(alice: Identifier, anchors: readonly Seal[] = []): KeyEvent {
      return alice.interact(anchors).sign(first);
    }

    test("should add the next event to the log", () => {
      const alice = Identifier.from(signedInception());

      alice.commit(interaction(alice));

      assert.equal(alice.state.sequence, 1);
    });

    test("should give nothing for an event that has no registry or credential", () => {
      const alice = Identifier.from(signedInception());

      const result: unknown = alice.commit(interaction(alice));

      assert.equal(result, undefined);
    });

    test("should change nothing when an event is committed again", () => {
      const alice = Identifier.from(signedInception());
      const event = interaction(alice);
      alice.commit(event);
      const messages = alice.messages;

      alice.commit(event);

      assert.deepEqual(alice.messages, messages);
    });

    test("should add a receipt that arrives late, to an event of the log", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      }).sign(first);
      const alice = Identifier.from(inception.attach(createReceipt(inception, w1)));

      alice.commit(alice.events[0].attach(createReceipt(inception, w2)));

      assert.equal(alice.messages[0].witnessSignatures.length, 2);
    });

    test("should add late evidence to an earlier event, and keep the later ones", () => {
      const inception = receipted(witnessedInception());
      const alice = Identifier.from(inception);
      alice.commit(receipted(interaction(alice)));

      alice.commit(inception);

      assert.equal(alice.state.sequence, 1);
      assert.equal(alice.messages[1].witnessSignatures.length, 2);
    });

    test("should accept an event that was made on a copy of the log, and keep its own receipts", () => {
      const one = Identifier.from(receipted(witnessedInception()));
      const copy = Identifier.from(propose(one.messages[0]));

      one.commit(receipted(interaction(copy)));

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

      assert.throws(() => alice.commit({ ...interaction(alice) } as KeyEvent), /Not a key event made by keri/);
    });
  });

  describe("from", () => {
    test("should not see what is added to the event later", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      }).sign(first);
      const alice = Identifier.from(inception.attach(createReceipt(inception, w1)));

      inception.attach(createReceipt(inception, w2));

      assert.equal(alice.messages[0].witnessSignatures.length, 1);
    });

    test("should not look for an anchor in what is committed to the delegator later", () => {
      const company = Identifier.from(signedInception());
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      company.commit(company.interact([dip.sign(second)]).sign(first));
      const team = Identifier.from(dip.anchor(company));
      const next = generateKeyPair();
      const rotation = team.rotate({ keys: [third.publicKey], next: [next.publicKeyDigest] }).sign(third);

      company.commit(company.interact([rotation]).sign(first));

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
      const unreceipted = witnessedInception();
      const alice = Identifier.from(receipted(propose(unreceipted.message)));
      const interaction = receipted(alice.interact([]).sign(first));

      const loaded = propose(interaction.message, unreceipted);

      assert.equal(loaded.complete, false);
      assert.throws(() => Identifier.from(loaded), /needs a receipt/);
    });
  });

  describe("events", () => {
    test("should tell what happened in a log", () => {
      const anchors: Seal[] = [{ kind: "digest", digest: first.publicKeyDigest }];
      const inception = signedInception();
      const alice = Identifier.from(inception);
      const interaction = alice.interact(anchors).sign(first);
      alice.commit(interaction);
      const rotation = alice.rotate({ keys: [second.publicKey], next: [] }).sign(second);
      alice.commit(rotation);

      const { events } = alice;

      assert.deepEqual(
        events.map(({ type, sequence, said }) => ({ type, sequence, said })),
        [
          { type: "inception", sequence: 0, said: inception.said },
          { type: "interaction", sequence: 1, said: interaction.said },
          { type: "rotation", sequence: 2, said: rotation.said },
        ],
      );
      assert.deepEqual(events[1].anchors, anchors);
      assert.deepEqual(events[1].state.keys, [first.publicKey]);
      assert.deepEqual(events[2].state.keys, [second.publicKey]);
      assert.deepEqual(events[2].signatures, [second.publicKey]);
    });

    test("should not change the log when something is added to one of them", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey],
        witnessThreshold: 1,
      }).sign(first);
      const alice = Identifier.from(inception.attach(createReceipt(inception, w1)));

      alice.events[0].attach(createReceipt(inception, w2));

      assert.deepEqual(alice.events[0].receipts, [w1.publicKey]);
    });
  });

  describe("rotate", () => {
    test("should throw on only a key that was not committed to", () => {
      const alice = Identifier.from(signedInception());

      assert.throws(() => alice.rotate({ keys: [third.publicKey], next: [] }), /cannot meet the prior next threshold/);
    });

    test("should throw on a signature by the key that it replaces", () => {
      const rotation = Identifier.from(signedInception()).rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
      });

      assert.throws(() => rotation.sign(first), /not a signing key/);
    });

    test("should take receipts from the witnesses that it makes, and not from the ones it removes", () => {
      const alice = Identifier.from(receipted(witnessedInception()));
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
      }).sign(first);
      const alice = Identifier.from(inception.attach(createReceipt(inception, w1)));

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

      rotation.sign(group[0]);
      assert.deepEqual(rotation.missing.signatures, [group[1].publicKey, group[2].publicKey]);
      assert.throws(() => Identifier.from(rotation), /needs a signature/);

      rotation.sign(group[1]);
      assert.deepEqual(rotation.missing.signatures, []);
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

      alice.commit(rotation.sign(second));

      assert.deepEqual(alice.state.keys, [third.publicKey, second.publicKey]);
    });

    test("should not be complete with only the new key, when that meets the new threshold", () => {
      const alice = Identifier.from(signedInception());
      const rotation = alice.rotate({ keys: [third.publicKey, second.publicKey], threshold: 1, next: [] });

      rotation.sign(third);

      assert.deepEqual(rotation.missing.signatures, [second.publicKey]);
      assert.throws(() => alice.commit(rotation), /needs a signature/);
    });

    test("should need the new key when the new threshold does", () => {
      const alice = Identifier.from(signedInception());
      const rotation = alice.rotate({ keys: [third.publicKey, second.publicKey], threshold: 2, next: [] });

      assert.deepEqual(rotation.sign(second).missing.signatures, [third.publicKey]);
      assert.equal(rotation.sign(third).complete, true);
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

      alice.commit(
        alice
          .rotate({ keys: [b.publicKey, a.publicKey], next: [] })
          .sign(b)
          .sign(a),
      );

      const [byB, byA] = alice.messages[1].signatures.map((signature) => decodePrimitive(indexedSignatures, signature));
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
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        establishmentOnly: true,
      });
      const alice = Identifier.from(inception.sign(first));

      assert.throws(() => alice.interact([]), /establishment only/);
    });
  });

  describe("version 2", () => {
    test("should be anchored by its delegator at inception and rotation", () => {
      const company = Identifier.from(signedInception(2));
      const inception = Identifier.incept({
        version: 2,
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      }).sign(second);
      company.commit(company.interact([inception]).sign(first));
      const team = Identifier.from(inception.anchor(company));
      const rotation = team.rotate({ keys: [third.publicKey], next: [first.publicKeyDigest] }).sign(third);
      company.commit(company.interact([rotation]).sign(first));

      team.commit(rotation.anchor(company));

      assert.equal(team.state.delegator, company.id);
      assert.equal(team.state.sequence, 1);
      assert.equal(team.state.version, 2);
    });

    test("should take the third of 2-of-3 signatures after the log has moved on", () => {
      const inception = Identifier.incept({
        version: 2,
        keys: [first.publicKey, second.publicKey, third.publicKey],
        threshold: 2,
        next: [first.publicKeyDigest, second.publicKeyDigest, third.publicKeyDigest],
        nextThreshold: 2,
      });
      const late = propose(inception.message).sign(third);
      const group = Identifier.from(inception.sign(first).sign(second));
      group.commit(group.interact([]).sign(first).sign(second));

      group.commit(group.events[0].attach(late.message));

      assert.equal(group.messages[0].signatures.length, 3);
      assert.equal(group.state.sequence, 1);
    });

    test("should replace a witness in a rotation", () => {
      const w3 = generateKeyPair({ nonTransferable: true });
      const alice = Identifier.from(receipted(witnessedInception(2)));
      const rotation = alice
        .rotate({ keys: [second.publicKey], next: [third.publicKeyDigest], witnesses: [w2.publicKey, w3.publicKey] })
        .sign(second);

      alice.commit(rotation.attach(createReceipt(rotation, w2), createReceipt(rotation, w3)));

      assert.deepEqual(alice.state.witnesses, [w2.publicKey, w3.publicKey]);
    });
  });
});
