import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signRaw } from "../../../test_utils/signing.ts";
import { Message } from "../../cesr/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { encode, parse, type RoutedMessage, saidifyBody } from "../messages/main.ts";
import { createReceipt, Identifier, SignedMessage, verifyMessage } from "./main.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const witness = generateKeyPair({ nonTransferable: true });

function createIdentifier(version: 1 | 2 = 1): Identifier {
  return Identifier.from(
    Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }).sign(first),
  );
}

function createOther(): Identifier {
  return Identifier.from(Identifier.incept({ keys: [third.publicKey], next: [second.publicKeyDigest] }).sign(third));
}

async function read(stream: Uint8Array): Promise<RoutedMessage> {
  const [message] = await Array.fromAsync(parse(stream));
  assert.ok(message.kind === "query" || message.kind === "reply" || message.kind === "exchange");
  return message;
}

describe(basename(import.meta.url), () => {
  test("should verify a reply that has been written and read", async () => {
    const alice = createIdentifier();
    const pending = alice.reply({ route: "/end/role/add", data: { cid: alice.id } });
    const signed = SignedMessage.from(pending.sign(first));

    const verified = verifyMessage(await read(encode(signed.messages)), alice);

    assert.equal(verified.said, signed.said);
    assert.equal(verified.sender, alice.id);
  });

  test("should verify a query in version 2", async () => {
    const alice = createIdentifier(2);
    const pending = alice.query({ route: "mbx", query: { topics: { "/receipt": 0 } } });
    const signed = SignedMessage.from(pending.sign(first));

    assert.deepEqual(verifyMessage(await read(encode(signed.messages)), alice).query, { topics: { "/receipt": 0 } });
  });

  test("should verify a reply by a non-transferable identifier", async () => {
    const me = Identifier.from(Identifier.incept({ keys: [witness.publicKey], next: [] }).sign(witness));
    const signed = SignedMessage.from(me.reply({ route: "/loc/scheme", data: {} }).sign(witness));

    assert.equal(verifyMessage(await read(encode(signed.messages)), me).sender, witness.publicKey);
  });

  test("should throw on a forged signature by a non-transferable identifier", () => {
    const me = Identifier.from(Identifier.incept({ keys: [witness.publicKey], next: [] }).sign(witness));
    const { message } = me.reply({ route: "/loc/scheme", data: {} });
    const forged = { publicKey: witness.publicKey, signature: signRaw(message.raw, third.privateKey) };

    assert.throws(() => verifyMessage({ ...message, nonTransferableSignatures: [forged] }, me), /Invalid signature by/);
  });

  test("should throw on a message without a signature by the sender", () => {
    const alice = createIdentifier();
    const pending = alice.reply({ route: "/end/role/add", data: {} });

    assert.throws(() => verifyMessage(pending.message, alice), /not signed by enough keys/);
  });

  test("should throw on a message signed by someone else", () => {
    const signed = SignedMessage.from(createOther().reply({ route: "/end/role/add", data: {} }).sign(third));

    assert.throws(() => verifyMessage(signed.message, createIdentifier()), /not signed by enough keys/);
  });

  test("should throw on an exchange from another sender", () => {
    const pending = createOther().exchange({ route: "/challenge/response", data: {} });

    assert.throws(() => verifyMessage(pending.message, createIdentifier()), /is from/);
  });

  test("should throw on a message that is not a query, a reply or an exchange", () => {
    const alice = createIdentifier();
    const [inception] = alice.messages;

    assert.throws(() => verifyMessage(inception as unknown as RoutedMessage, alice), /A key-event message is not/);
  });

  test("should verify a message signed before a rotation, and say that its keys are not current", async () => {
    let alice = createIdentifier();
    const signed = SignedMessage.from(alice.exchange({ route: "/ipex/grant", data: {} }).sign(first));

    const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
    alice = Identifier.from(rotation.sign(second));
    const verified = verifyMessage(await read(encode(signed.messages)), alice);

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
    const signed = SignedMessage.from(alice.exchange({ route: "/ipex/grant", data: {} }).sign(first));

    assert.equal(verifyMessage(await read(encode(signed.messages)), alice).current, true);
  });

  test("should throw on a message that names an event that is not in the log", () => {
    const alice = createIdentifier();
    const signed = SignedMessage.from(alice.exchange({ route: "/ipex/grant", data: {} }).sign(first));
    const [endorsement] = signed.message.endorsements;
    const elsewhere = { ...endorsement, establishment: { sequence: 1, digest: alice.id } };

    assert.throws(
      () => verifyMessage({ ...signed.message, endorsements: [elsewhere] }, alice),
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
    const { message } = alice.exchange({ route: "/fwd", embeds: { evt: alice.messages[0] } });
    assert.ok(message.kind === "exchange" && "e" in message.body);
    const body = saidifyBody({ ...message.body, d: "", e: { ...message.body.e, d: alice.id } });

    assert.throws(() => verifyMessage({ ...message, body, raw: new Message(body).raw }, alice), /SAID of the embedded/);
  });

  test("should throw on a sender whose inception is not signed", () => {
    const alice = createIdentifier();
    const unsigned = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
    const signed = SignedMessage.from(alice.reply({ route: "/end/role/add", data: {} }).sign(first));

    assert.equal(unsigned.id, alice.id);
    assert.throws(() => verifyMessage(signed.message, unsigned), /not signed/);
  });

  test("should verify a message from a sender that lacks only its receipts", () => {
    const inception = Identifier.incept({
      keys: [first.publicKey],
      next: [second.publicKeyDigest],
      witnesses: [witness.publicKey],
    });
    const unwitnessed = inception.sign(first);
    const alice = Identifier.from(unwitnessed.attach(createReceipt(unwitnessed, witness)));
    const signed = SignedMessage.from(alice.reply({ route: "/end/role/add", data: {} }).sign(first));

    assert.equal(unwitnessed.complete, false);
    assert.equal(verifyMessage(signed.message, unwitnessed).sender, alice.id);
  });
});
