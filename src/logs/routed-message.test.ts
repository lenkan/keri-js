import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encode, encodeEvent, parse, type RoutedMessage, routedMessage } from "../events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { createReceipt, incept, type KeyEventLog, verifyMessage } from "./main.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const timestamp = new Date("2026-12-20T12:00:00.000Z");

function createLog(version: 1 | 2 = 1): KeyEventLog {
  const inception = incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] });
  return inception.addSignature(first.sign(inception.raw)).commit();
}

async function read(stream: Uint8Array): Promise<RoutedMessage> {
  const [message] = await Array.fromAsync(parse(stream));
  assert.ok(message.kind === "query" || message.kind === "reply" || message.kind === "exchange");
  return message;
}

describe(basename(import.meta.url), () => {
  describe("reply", () => {
    test("should be signed by the current keys, and read back in words", () => {
      const alice = createLog();
      const pending = alice.reply({ route: "/end/role/add", data: { cid: alice.identifier }, timestamp });

      assert.deepEqual(pending.missing.signatures, [first.publicKey]);

      const signed = pending.addSignature(first.sign(pending.raw)).commit();
      assert.equal(signed.kind, "reply");
      assert.equal(signed.sender, alice.identifier);
      assert.equal(signed.route, "/end/role/add");
      assert.deepEqual(signed.data, { cid: alice.identifier });
      assert.deepEqual(signed.timestamp, timestamp);
    });

    test("should be signed with a couple by a non-transferable identifier", () => {
      const witness = generateKeyPair({ nonTransferable: true });
      const inception = incept({ version: 2, keys: [witness.publicKey], next: [] });
      const me = inception.addSignature(witness.sign(inception.raw)).commit();
      const pending = me.reply({ route: "/loc/scheme", data: { eid: me.identifier }, timestamp });

      const signed = pending.addSignature(witness.sign(pending.raw)).commit();

      assert.deepEqual(signed.message.couples, [witness.sign(pending.raw)]);
      assert.deepEqual(signed.message.endorsements, []);
    });

    test("should throw on a commit without a signature", () => {
      const alice = createLog();

      assert.throws(() => alice.reply({ route: "/end/role/add", data: {} }).commit(), /needs a signature/);
    });

    test("should throw on a key that is not one of the identifier", () => {
      const alice = createLog();
      const pending = alice.reply({ route: "/end/role/add", data: {} });

      assert.throws(() => pending.addSignature(third.sign(pending.raw)), /is not a signing key/);
    });
  });

  describe("exchange", () => {
    test("should name the recipient and the exchange it answers", () => {
      const alice = createLog();
      const pending = alice.exchange({
        route: "/challenge/response",
        recipient: third.publicKey,
        prior: second.publicKeyDigest,
        data: { words: ["one"] },
      });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      assert.equal(signed.kind, "exchange");
      assert.equal(signed.recipient, third.publicKey);
      assert.equal(signed.prior, second.publicKeyDigest);
      assert.deepEqual(signed.data, { words: ["one"] });
    });

    test("should be made in version 2 for a log in version 2", () => {
      const alice = createLog(2);
      const pending = alice.exchange({ route: "/challenge/response", data: {} });

      assert.match(new TextDecoder().decode(pending.raw), /"v":"KERICAACAAJSONAA/);
    });
  });

  describe("verifyMessage", () => {
    test("should verify a reply that has been written and read", async () => {
      const alice = createLog();
      const pending = alice.reply({ route: "/end/role/add", data: { cid: alice.identifier } });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      const verified = verifyMessage(await read(encode(signed.messages)), alice);

      assert.equal(verified.said, signed.said);
      assert.equal(verified.sender, alice.identifier);
    });

    test("should verify a query in version 2", async () => {
      const alice = createLog(2);
      const pending = alice.query({ route: "mbx", query: { topics: { "/receipt": 0 } } });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      assert.deepEqual(verifyMessage(await read(encode(signed.messages)), alice).query, { topics: { "/receipt": 0 } });
    });

    test("should throw on a message without a signature by the sender", async () => {
      const alice = createLog();
      const pending = alice.reply({ route: "/end/role/add", data: {} });

      assert.throws(() => verifyMessage(pending.message, alice), /not signed by enough keys/);
    });

    test("should throw on a message signed by someone else", async () => {
      const alice = createLog();
      const bobInception = incept({ keys: [third.publicKey], next: [second.publicKeyDigest] });
      const bob = bobInception.addSignature(third.sign(bobInception.raw)).commit();
      const pending = bob.reply({ route: "/end/role/add", data: {} });
      const signed = pending.addSignature(third.sign(pending.raw)).commit();

      assert.throws(() => verifyMessage(signed.message, alice), /not signed by enough keys/);
    });

    test("should verify a message signed before a rotation, and say that its keys are not current", async () => {
      let alice = createLog();
      const pending = alice.exchange({ route: "/ipex/grant", data: {} });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      alice = rotation.addSignature(second.sign(rotation.raw)).commit();
      const verified = verifyMessage(await read(encode(signed.messages)), alice);

      assert.equal(verified.current, false);
      assert.deepEqual(verified.establishment, {
        kind: "event",
        identifier: alice.identifier,
        sequence: 0,
        digest: alice.identifier,
      });
    });

    test("should say that the keys of a message are current when they are the latest", async () => {
      const alice = createLog();
      const pending = alice.exchange({ route: "/ipex/grant", data: {} });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      assert.equal(verifyMessage(await read(encode(signed.messages)), alice).current, true);
    });

    test("should throw on a message that names an event that is not in the log", async () => {
      const alice = createLog();
      const pending = alice.exchange({ route: "/ipex/grant", data: {} });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();
      const [endorsement] = signed.message.endorsements;
      const elsewhere = { ...endorsement, establishment: { s: "1", d: alice.identifier } };

      assert.throws(
        () => verifyMessage({ ...signed.message, endorsements: [elsewhere] }, alice),
        /not an establishment event/,
      );
    });

    test("should throw on an exchange whose embedded messages have the wrong SAID", () => {
      const alice = createLog();
      const { body } = alice.exchange({ route: "/fwd", embeds: { evt: alice.messages[0] } }).message;
      assert.ok("e" in body);
      const wrong = encodeEvent({ ...body, d: "", e: { ...body.e, d: alice.identifier } });

      assert.throws(
        () => verifyMessage(routedMessage(wrong, { evt: alice.messages[0] }), alice),
        /SAID of the embedded/,
      );
    });

    test("should throw on a whole number as a key in what is to be signed", () => {
      const alice = createLog();
      const body = { "2024": 1 };

      assert.throws(() => alice.reply({ route: "/r", data: body }), /data has the key "2024"/);
      assert.throws(() => alice.query({ route: "r", query: body }), /query has the key "2024"/);
      assert.throws(() => alice.exchange({ route: "/r", data: body }), /data has the key "2024"/);
      assert.throws(() => alice.exchange({ route: "/r", query: body }), /query has the key "2024"/);
    });

    test("should throw on a sender whose inception is not signed", () => {
      const alice = createLog();
      const unsigned = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      const pending = alice.reply({ route: "/end/role/add", data: {} });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      assert.equal(unsigned.identifier, alice.identifier);
      assert.throws(() => verifyMessage(signed.message, unsigned), /not signed/);
    });

    test("should verify a message from a sender that lacks only its receipts", () => {
      const witness = generateKeyPair({ nonTransferable: true });
      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [witness.publicKey],
      });
      const unwitnessed = inception.addSignature(first.sign(inception.raw));
      const alice = unwitnessed.addReceipt(createReceipt(unwitnessed, witness.sign(unwitnessed.raw))).commit();
      const pending = alice.reply({ route: "/end/role/add", data: {} });
      const signed = pending.addSignature(first.sign(pending.raw)).commit();

      assert.equal(unwitnessed.complete, false);
      assert.equal(verifyMessage(signed.message, unwitnessed).sender, alice.identifier);
    });

    test("should throw on an exchange from another sender", async () => {
      const alice = createLog();
      const bobInception = incept({ keys: [third.publicKey], next: [second.publicKeyDigest] });
      const bob = bobInception.addSignature(third.sign(bobInception.raw)).commit();
      const pending = bob.exchange({ route: "/challenge/response", data: {} });

      assert.throws(() => verifyMessage(pending.message, alice), /is from/);
    });
  });
});
