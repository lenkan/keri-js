import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../../test_utils/signing.ts";
import { generateKeyPair, signWith } from "../keys/main.ts";
import { encode, encodeEvent, exchangeMessage, parse, type RoutedMessage } from "../messages/main.ts";
import { createReceipt, Identifier, propose, verifyMessage } from "./main.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const witness = generateKeyPair({ nonTransferable: true });
const timestamp = new Date("2026-12-20T12:00:00.000Z");

function createIdentifier(version: 1 | 2 = 1): Identifier {
  return Identifier.from(
    Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first),
  );
}

function createOther(): Identifier {
  return Identifier.from(Identifier.incept({ keys: [third.publicKey], next: [second.publicKeyDigest] }).sign(third));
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

async function read(stream: Uint8Array): Promise<RoutedMessage> {
  const [message] = await Array.fromAsync(parse(stream));
  assert.ok(message.kind === "query" || message.kind === "reply" || message.kind === "exchange");
  return message;
}

describe(basename(import.meta.url), () => {
  describe("reply", () => {
    test("should be signed by the current keys, and read back in words", () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { cid: alice.id }, timestamp });

      assert.deepEqual(reply.missing.signatures, [first.publicKey]);

      reply.sign(first);
      assert.equal(reply.complete, true);
      assert.equal(reply.kind, "reply");
      assert.equal(reply.sender, alice.id);
      assert.equal(reply.route, "/end/role/add");
      assert.deepEqual(reply.data, { cid: alice.id });
      assert.deepEqual(reply.timestamp, timestamp);
    });

    test("should be signed by a non-transferable identifier", () => {
      const me = createWitness();
      const reply = me.reply({ route: "/loc/scheme", data: { eid: me.id }, timestamp });

      assert.deepEqual(reply.missing.signatures, [me.id]);

      reply.sign(witness);
      assert.deepEqual(reply.message.nonTransferableSignatures, [signWith(witness, reply.raw)]);
      assert.deepEqual(reply.message.endorsements, []);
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
      const exchange = createIdentifier().exchange({
        route: "/challenge/response",
        recipient: third.publicKey,
        prior: second.publicKeyDigest,
        data: { words: ["one"] },
      });

      assert.equal(exchange.kind, "exchange");
      assert.equal(exchange.recipient, third.publicKey);
      assert.equal(exchange.prior, second.publicKeyDigest);
      assert.deepEqual(exchange.data, { words: ["one"] });
    });

    test("should be made in version 2 for a log in version 2", () => {
      const exchange = createIdentifier(2).exchange({ route: "/challenge/response", data: {} });

      assert.match(new TextDecoder().decode(exchange.raw), /"v":"KERICAACAAJSONAA/);
    });
  });

  describe("messages", () => {
    test("should throw while it is not signed, so that it cannot be encoded", () => {
      const reply = createIdentifier().reply({ route: "/end/role/add", data: {} });

      assert.throws(() => encode([reply]), /needs a signature/);
    });

    test("should throw while too few keys have signed, and `message` gives it to the others", () => {
      const exchange = createGroup().exchange({ route: "/r" }).sign(first);

      assert.throws(() => exchange.messages, /needs a signature/);
      assert.equal(exchange.message.endorsements[0].signatures.length, 1);
    });
  });

  describe("sign", () => {
    test("should change the message, and give it back", () => {
      const exchange = createIdentifier().exchange({ route: "/r" });

      const signed = exchange.sign(first);

      assert.equal(signed, exchange);
      assert.equal(exchange.complete, true);
    });

    test("should throw on a key that is not one of the identifier", () => {
      const reply = createIdentifier().reply({ route: "/end/role/add", data: {} });

      assert.throws(() => reply.sign(third), /is not a signing key/);
      assert.deepEqual(reply.message.endorsements, []);
    });
  });

  describe("attach", () => {
    test("should add the signature of another key to a copy of the same message", () => {
      const args = { route: "/r", timestamp };
      const mine = createGroup().exchange(args).sign(first);
      const theirs = createGroup().exchange(args).sign(second);
      assert.deepEqual(mine.missing.signatures, [second.publicKey]);

      mine.attach(theirs.message);

      assert.equal(mine.complete, true);
      assert.equal(mine.message.endorsements[0].signatures.length, 2);
    });

    test("should add the signature of a non-transferable identifier", () => {
      const args = { route: "/loc/scheme", data: {}, timestamp };
      const signed = createWitness().reply(args).sign(witness);

      const reply = createWitness().reply(args).attach(signed.message);

      assert.deepEqual(reply.message.nonTransferableSignatures, [signWith(witness, reply.raw)]);
    });

    test("should leave out the signatures of others", () => {
      const args = { route: "/r", timestamp };
      const exchange = createIdentifier().exchange(args);
      const other = createGroup().exchange(args).sign(first).message;
      const signed = createIdentifier().exchange(args).sign(first).message;
      const message = {
        ...signed,
        endorsements: [...signed.endorsements, ...other.endorsements],
        nonTransferableSignatures: [signWith(witness, exchange.raw)],
      };

      exchange.attach(message);

      assert.equal(exchange.message.endorsements.length, 1);
      assert.deepEqual(exchange.message.nonTransferableSignatures, []);
    });

    test("should ask for the message of an event that it got", () => {
      const exchange = createIdentifier().exchange({ route: "/r" }).sign(first);

      assert.throws(() => exchange.attach(exchange as never), /got an event, so pass its `message`/);
    });

    test("should change nothing when it throws, also when an earlier message was fine", () => {
      const args = { route: "/r", timestamp };
      const signed = createIdentifier().exchange(args).sign(first);
      const other = createIdentifier().exchange({ route: "/other" }).sign(first);
      const exchange = createIdentifier().exchange(args);

      assert.throws(() => exchange.attach(signed.message, other.message), /copy is of another message/);
      assert.deepEqual(exchange.missing.signatures, [first.publicKey]);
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
      const exchange = createIdentifier().exchange({ route: "/r" }).sign(first);
      const [endorsement] = exchange.message.endorsements;
      const signatures = [signRaw(exchange.raw, third.privateKey, 0)];

      assert.throws(
        () => exchange.attach({ ...exchange.message, endorsements: [{ ...endorsement, signatures }] }),
        /Invalid signature by/,
      );
    });
  });

  test("should be readable by someone who only has the log as messages", () => {
    const alice = createIdentifier();
    const copy = Identifier.from(propose(alice.messages[0]));
    const { message } = alice.exchange({ route: "/r", timestamp }).sign(first);

    assert.equal(copy.exchange({ route: "/r", timestamp }).attach(message).complete, true);
  });

  describe("verifyMessage", () => {
    test("should verify a reply that has been written and read", async () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { cid: alice.id } }).sign(first);

      const verified = verifyMessage(await read(encode([reply])), alice);

      assert.equal(verified.said, reply.said);
      assert.equal(verified.sender, alice.id);
    });

    test("should verify a query in version 2", async () => {
      const alice = createIdentifier(2);
      const query = alice.query({ route: "mbx", query: { topics: { "/receipt": 0 } } }).sign(first);

      assert.deepEqual(verifyMessage(await read(encode([query])), alice).query, { topics: { "/receipt": 0 } });
    });

    test("should verify a reply by a non-transferable identifier", async () => {
      const me = Identifier.from(Identifier.incept({ keys: [witness.publicKey], next: [] }).sign(witness));
      const reply = me.reply({ route: "/loc/scheme", data: {} }).sign(witness);

      assert.equal(verifyMessage(await read(encode([reply])), me).sender, witness.publicKey);
    });

    test("should throw on a forged signature by a non-transferable identifier", () => {
      const me = Identifier.from(Identifier.incept({ keys: [witness.publicKey], next: [] }).sign(witness));
      const { message } = me.reply({ route: "/loc/scheme", data: {} });
      const forged = { publicKey: witness.publicKey, signature: signRaw(message.raw, third.privateKey) };

      assert.throws(
        () => verifyMessage({ ...message, nonTransferableSignatures: [forged] }, me),
        /Invalid signature by/,
      );
    });

    test("should throw on a message without a signature by the sender", () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: {} });

      assert.throws(() => verifyMessage(reply.message, alice), /not signed by enough keys/);
    });

    test("should throw on a message signed by someone else", () => {
      const reply = createOther().reply({ route: "/end/role/add", data: {} }).sign(third);

      assert.throws(() => verifyMessage(reply.message, createIdentifier()), /not signed by enough keys/);
    });

    test("should throw on an exchange from another sender", () => {
      const exchange = createOther().exchange({ route: "/challenge/response", data: {} });

      assert.throws(() => verifyMessage(exchange.message, createIdentifier()), /is from/);
    });

    test("should throw on a message that is not a query, a reply or an exchange", () => {
      const alice = createIdentifier();
      const [inception] = alice.messages;

      assert.throws(() => verifyMessage(inception as unknown as RoutedMessage, alice), /A key-event message is not/);
    });

    test("should verify a message signed before a rotation, and say that its keys are not current", async () => {
      const alice = createIdentifier();
      const exchange = alice.exchange({ route: "/ipex/grant", data: {} }).sign(first);
      alice.commit(alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).sign(second));

      const verified = verifyMessage(await read(encode([exchange])), alice);

      assert.equal(verified.current, false);
      assert.deepEqual(verified.establishment, {
        kind: "event",
        id: alice.id,
        sequence: 0,
        digest: alice.id,
      });
    });

    test("should say that the keys of a message are current when they are the latest", async () => {
      const alice = createIdentifier();
      const exchange = alice.exchange({ route: "/ipex/grant", data: {} }).sign(first);

      assert.equal(verifyMessage(await read(encode([exchange])), alice).current, true);
    });

    test("should throw on a message that names an event that is not in the log", () => {
      const alice = createIdentifier();
      const { message } = alice.exchange({ route: "/ipex/grant", data: {} }).sign(first);
      const [endorsement] = message.endorsements;
      const elsewhere = { ...endorsement, establishment: { sequence: 1, digest: alice.id } };

      assert.throws(
        () => verifyMessage({ ...message, endorsements: [elsewhere] }, alice),
        /not an establishment event/,
      );
    });

    test("should give the body that is signed, and not what a copy says", () => {
      const alice = createIdentifier();
      const { message } = alice.reply({ route: "/r", data: { role: "guest" } }).sign(first);
      const changed = { ...message, body: { ...message.body, a: { role: "admin" } } } as RoutedMessage;

      const verified = verifyMessage(changed, alice);

      assert.deepEqual(verified.data, { role: "guest" });
      assert.deepEqual(verified.message.body, message.body);
    });

    test("should give the embedded bodies that are signed, and not what a copy says", () => {
      const alice = createIdentifier();
      const [evt] = alice.messages;
      const { message } = alice.exchange({ route: "/fwd", embeds: { evt } }).sign(first);
      const changed = { ...message, embeds: { evt: { ...evt, body: { ...evt.body, s: "9" } } } } as RoutedMessage;

      assert.deepEqual(verifyMessage(changed, alice).embeds.evt.body, evt.body);
    });

    test("should throw on an embedded message other than the one that is signed", () => {
      const alice = createIdentifier();
      const [evt] = alice.messages;
      const [other] = createOther().messages;
      const { message } = alice.exchange({ route: "/fwd", embeds: { evt } }).sign(first);

      assert.throws(
        () => verifyMessage({ ...message, embeds: { evt: other } } as RoutedMessage, alice),
        /The embedded evt is not the one that is signed/,
      );
    });

    test("should throw on an exchange whose embedded messages have the wrong SAID", () => {
      const alice = createIdentifier();
      const { body } = alice.exchange({ route: "/fwd", embeds: { evt: alice.messages[0] } }).message;
      assert.ok("e" in body);
      const wrong = encodeEvent({ ...body, d: "", e: { ...body.e, d: alice.id } });

      assert.throws(
        () => verifyMessage(exchangeMessage(wrong, { evt: alice.messages[0] }), alice),
        /SAID of the embedded/,
      );
    });

    test("should throw on a sender whose inception is not signed", () => {
      const alice = createIdentifier();
      const unsigned = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const reply = alice.reply({ route: "/end/role/add", data: {} }).sign(first);

      assert.equal(unsigned.id, alice.id);
      assert.throws(() => verifyMessage(reply.message, unsigned), /not signed/);
    });

    test("should verify a message from a sender that lacks only its receipts", () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [witness.publicKey],
      }).sign(first);
      const unwitnessed = propose(inception.message);
      const alice = Identifier.from(inception.attach(createReceipt(inception, witness)));
      const reply = alice.reply({ route: "/end/role/add", data: {} }).sign(first);

      assert.equal(unwitnessed.complete, false);
      assert.equal(verifyMessage(reply.message, unwitnessed).sender, alice.id);
    });
  });
});
