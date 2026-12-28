import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../../test_utils/signing.ts";
import { generateKeyPair, signWith } from "../keys/main.ts";
import { Identifier, propose, SignedMessage } from "./main.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const witness = generateKeyPair({ nonTransferable: true });
const timestamp = new Date("2026-12-20T12:00:00.000Z");

function createIdentifier(version: 1 | 2 = 1): Identifier {
  return Identifier.from(
    Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first),
  );
}

/** Both keys have to sign */
function createGroup(): Identifier {
  return Identifier.from(
    Identifier.incept({ keys: [first.publicKey, second.publicKey], next: [third.publicKeyDigest] })
      .sign(first)
      .sign(second),
  );
}

function createWitness(): Identifier {
  return Identifier.from(Identifier.incept({ version: 2, keys: [witness.publicKey], next: [] }).sign(witness));
}

describe(basename(import.meta.url), () => {
  describe("reply", () => {
    test("should be signed by the current keys, and read back in words", () => {
      const alice = createIdentifier();
      const pending = alice.reply({ route: "/end/role/add", data: { cid: alice.id }, timestamp });

      assert.deepEqual(pending.missing.signatures, [first.publicKey]);

      const signed = SignedMessage.from(pending.sign(first));
      assert.equal(signed.kind, "reply");
      assert.equal(signed.sender, alice.id);
      assert.equal(signed.route, "/end/role/add");
      assert.deepEqual(signed.data, { cid: alice.id });
      assert.deepEqual(signed.timestamp, timestamp);
    });

    test("should be signed by a non-transferable identifier", () => {
      const me = createWitness();
      const pending = me.reply({ route: "/loc/scheme", data: { eid: me.id }, timestamp });

      assert.deepEqual(pending.missing.signatures, [me.id]);

      const signed = SignedMessage.from(pending.sign(witness));
      assert.deepEqual(signed.message.nonTransferableSignatures, [signWith(witness, pending.raw)]);
      assert.deepEqual(signed.message.endorsements, []);
    });

    test("should throw on a commit without a signature", () => {
      const alice = createIdentifier();

      assert.throws(() => SignedMessage.from(alice.reply({ route: "/end/role/add", data: {} })), /needs a signature/);
    });

    test("should throw on a key that is not one of the identifier", () => {
      const alice = createIdentifier();
      const pending = alice.reply({ route: "/end/role/add", data: {} });

      assert.throws(() => pending.sign(third), /is not a signing key/);
    });

    test("should throw on a whole number as a key in what is to be signed", () => {
      const alice = createIdentifier();
      const body = { "2024": 1 };

      assert.throws(() => alice.reply({ route: "/r", data: body }), /data has the key "2024"/);
      assert.throws(() => alice.query({ route: "r", query: body }), /query has the key "2024"/);
      assert.throws(() => alice.exchange({ route: "/r", data: body }), /data has the key "2024"/);
      assert.throws(() => alice.exchange({ route: "/r", query: body }), /query has the key "2024"/);
    });
  });

  describe("exchange", () => {
    test("should name the recipient and the exchange it answers", () => {
      const alice = createIdentifier();
      const pending = alice.exchange({
        route: "/challenge/response",
        recipient: third.publicKey,
        prior: second.publicKeyDigest,
        data: { words: ["one"] },
      });
      const signed = SignedMessage.from(pending.sign(first));

      assert.equal(signed.kind, "exchange");
      assert.equal(signed.recipient, third.publicKey);
      assert.equal(signed.prior, second.publicKeyDigest);
      assert.deepEqual(signed.data, { words: ["one"] });
    });

    test("should be made in version 2 for a log in version 2", () => {
      const alice = createIdentifier(2);
      const pending = alice.exchange({ route: "/challenge/response", data: {} });

      assert.match(new TextDecoder().decode(pending.raw), /"v":"KERICAACAAJSONAA/);
    });
  });

  describe("attach", () => {
    test("should add the signature of another key to a copy of the same message", () => {
      const pending = createGroup().exchange({ route: "/r" });
      const signed = pending.sign(first);

      assert.deepEqual(signed.missing.signatures, [second.publicKey]);

      const merged = SignedMessage.from(signed.attach(pending.sign(second).message));
      assert.equal(merged.message.endorsements[0].signatures.length, 2);
    });

    test("should add the signature of a non-transferable identifier", () => {
      const pending = createWitness().reply({ route: "/loc/scheme", data: {} });

      const merged = SignedMessage.from(pending.attach(pending.sign(witness).message));

      assert.deepEqual(merged.message.nonTransferableSignatures, [signWith(witness, pending.raw)]);
    });

    test("should leave out the signatures of others", () => {
      const pending = createIdentifier().exchange({ route: "/r" });
      const other = createGroup().exchange({ route: "/r" }).sign(first).message;
      const message = {
        ...pending.sign(first).message,
        nonTransferableSignatures: [signWith(witness, pending.raw)],
      };
      const signed = { ...message, endorsements: [...message.endorsements, ...other.endorsements] };

      const merged = SignedMessage.from(pending.attach(signed));

      assert.equal(merged.message.endorsements.length, 1);
      assert.deepEqual(merged.message.nonTransferableSignatures, []);
    });

    test("should ask for the message of a pending message that it got", () => {
      const pending = createIdentifier().exchange({ route: "/r" });

      assert.throws(() => pending.attach(pending.sign(first) as never), /got a pending event, so pass its `message`/);
    });

    test("should throw on another message", () => {
      const alice = createIdentifier();
      const other = alice.exchange({ route: "/other" }).sign(first);

      assert.throws(() => alice.exchange({ route: "/r" }).attach(other.message), /copy is of another message/);
    });

    test("should throw on a signature that names another establishment event", () => {
      const before = createIdentifier();
      const after = Identifier.from(
        before.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).sign(second),
      );
      const args = { route: "/r", timestamp };
      const signed = before.exchange(args).sign(first);

      assert.throws(() => after.exchange(args).attach(signed.message), /latest establishment is/);
    });

    test("should throw on a signature by another key", () => {
      const pending = createIdentifier().exchange({ route: "/r" });
      const signed = pending.sign(first).message;
      const [endorsement] = signed.endorsements;
      const signatures = [signRaw(pending.raw, third.privateKey, 0)];

      assert.throws(
        () => pending.attach({ ...signed, endorsements: [{ ...endorsement, signatures }] }),
        /Invalid signature by/,
      );
    });
  });

  test("should be readable by someone who only has the log as messages", () => {
    const alice = createIdentifier();
    const [inception] = alice.messages;
    const copy = Identifier.from(propose(inception));
    const message = alice.exchange({ route: "/r", timestamp }).sign(first).message;

    assert.equal(SignedMessage.from(copy.exchange({ route: "/r", timestamp }).attach(message)).sender, alice.id);
  });
});
