// Programs 1-4 of docs/plan/keri-api, in both versions. Loading is done with `propose` until there is a
// `verify` that returns logs.

import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { encode, type KeyEventMessage, parse, type ReceiptMessage } from "../events/main.ts";
import { digest, generateKeyPair, type KeyPair } from "../keys/main.ts";
import { createReceipt, incept, type KeyEventLog, type PendingEvent, propose } from "./main.ts";

const contract = new TextEncoder().encode("contract");

async function keyEvents(stream: Uint8Array): Promise<KeyEventMessage[]> {
  const messages = await Array.fromAsync(parse(stream));
  return messages.filter((message) => message.kind === "key-event");
}

/** Every event in the stream, proposed in order */
async function load(stream: Uint8Array): Promise<PendingEvent> {
  const [first, ...rest] = await keyEvents(stream);
  return rest.reduce((log, message) => propose(message, log), propose(first));
}

/** What a witness sends back for the last event */
function receiptFrom(witness: KeyPair, event: PendingEvent): ReceiptMessage {
  return createReceipt(event, witness.sign(event.raw));
}

describe(basename(import.meta.url), () => {
  describe("one key", () => {
    test("should create, interact, rotate, store and load in version 1", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

      const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
      let alice = inception.addSignature(first.sign(inception.raw)).commit();

      const interaction = alice.interact({ anchors: [{ digest: digest(contract) }] });
      alice = interaction.addSignature(first.sign(interaction.raw)).commit();

      const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      alice = rotation.addSignature(second.sign(rotation.raw)).commit();

      const loaded = (await load(encode(alice.messages))).commit();
      assert.deepEqual(loaded.state, alice.state);
      assert.deepEqual(alice.state, {
        identifier: inception.identifier,
        version: 1,
        sequence: 2,
        keys: [second.publicKey],
        threshold: 1,
        next: [third.publicKeyDigest],
        nextThreshold: 1,
        witnesses: [],
        witnessThreshold: 0,
        delegator: null,
      });
    });

    test("should create, interact, rotate, store and load in version 2", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

      const inception = incept({ version: 2, keys: [first.publicKey], next: [second.publicKeyDigest] });
      let alice = inception.addSignature(first.sign(inception.raw)).commit();

      const interaction = alice.interact({ anchors: [{ digest: digest(contract) }] });
      alice = interaction.addSignature(first.sign(interaction.raw)).commit();

      const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      alice = rotation.addSignature(second.sign(rotation.raw)).commit();

      const loaded = (await load(encode(alice.messages))).commit();
      assert.deepEqual(loaded.state, alice.state);
      assert.equal(alice.state.version, 2);
      assert.equal(alice.state.sequence, 2);
      assert.deepEqual(interaction.anchors, [{ digest: digest(contract) }]);
    });
  });

  describe("three witnesses", () => {
    test("should commit with two receipts, take the third later, and continue after a restart in version 1", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const [w1, w2, w3, w4] = Array.from({ length: 4 }, () => generateKeyPair({ nonTransferable: true }));

      let inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey, w3.publicKey],
        witnessThreshold: 2,
      });
      inception = inception.addSignature(first.sign(inception.raw));
      inception = inception.addReceipt(receiptFrom(w1, inception));
      assert.deepEqual(inception.missing.receipts, [w2.publicKey, w3.publicKey]);
      inception = inception.addReceipt(receiptFrom(w2, inception));
      assert.deepEqual(inception.missing.receipts, []);

      let alice = inception.commit();
      alice = alice.addReceipt(receiptFrom(w3, inception));
      assert.equal(alice.messages[0].witnessSignatures.length, 3);

      let rotation = alice.rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        witnesses: [w2.publicKey, w3.publicKey, w4.publicKey],
        witnessThreshold: 2,
      });
      rotation = rotation.addSignature(second.sign(rotation.raw));

      const loaded = await load(encode(rotation.messages));
      assert.deepEqual(loaded.missing.receipts, [w2.publicKey, w3.publicKey, w4.publicKey]);

      alice = loaded.addReceipt(receiptFrom(w2, loaded), receiptFrom(w3, loaded), receiptFrom(w4, loaded)).commit();
      assert.deepEqual(alice.state.witnesses, [w2.publicKey, w3.publicKey, w4.publicKey]);
    });

    test("should commit with two receipts, take the third later, and continue after a restart in version 2", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      const [w1, w2, w3, w4] = Array.from({ length: 4 }, () => generateKeyPair({ nonTransferable: true }));

      let inception = incept({
        version: 2,
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        witnesses: [w1.publicKey, w2.publicKey, w3.publicKey],
        witnessThreshold: 2,
      });
      inception = inception.addSignature(first.sign(inception.raw));
      inception = inception.addReceipt(receiptFrom(w1, inception));
      inception = inception.addReceipt(receiptFrom(w2, inception));

      let alice = inception.commit();
      alice = alice.addReceipt(receiptFrom(w3, inception));

      let rotation = alice.rotate({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        witnesses: [w2.publicKey, w3.publicKey, w4.publicKey],
        witnessThreshold: 2,
      });
      rotation = rotation.addSignature(second.sign(rotation.raw));

      const loaded = await load(encode(rotation.messages));
      alice = loaded.addReceipt(receiptFrom(w2, loaded), receiptFrom(w3, loaded), receiptFrom(w4, loaded)).commit();
      assert.equal(alice.state.version, 2);
      assert.deepEqual(alice.state.witnesses, [w2.publicKey, w3.publicKey, w4.publicKey]);
    });
  });

  describe("2-of-3 signers on different machines", () => {
    const [laptop, server, phone] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
    const nexts = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

    /** The server, with its key in a KMS that gives plain bytes */
    async function approve(proposal: Uint8Array, log: KeyEventLog | null): Promise<Uint8Array> {
      const [message] = await keyEvents(proposal);
      const pending = propose(message, log);
      const signature = ed25519.sign(pending.raw, server.privateKey);
      return encode([pending.addSignature({ publicKey: server.publicKey, signature }).message]);
    }

    async function sign(key: KeyPair, proposal: Uint8Array, log: KeyEventLog | null): Promise<Uint8Array> {
      const [message] = await keyEvents(proposal);
      const pending = propose(message, log);
      return encode([pending.addSignature(key.sign(pending.raw)).message]);
    }

    test("should commit with two signatures, and take the third after the log has moved on in version 1", async () => {
      let inception = incept({
        keys: [laptop.publicKey, server.publicKey, phone.publicKey],
        threshold: 2,
        next: nexts.map((next) => next.publicKeyDigest),
        nextThreshold: 2,
      });
      inception = inception.addSignature(laptop.sign(inception.raw));
      assert.deepEqual(inception.missing.signatures, [server.publicKey, phone.publicKey]);

      const fromPhone = await sign(phone, encode([inception.message]), null);
      const [fromServer] = await keyEvents(await approve(encode([inception.message]), null));
      let group = inception.merge(fromServer).commit();

      const interaction = group.interact({ anchors: [{ digest: digest(contract) }] });
      const signed = interaction.addSignature(laptop.sign(interaction.raw));
      const [approved] = await keyEvents(await approve(encode([signed.message]), group));
      group = signed.merge(approved).commit();

      const [late] = await keyEvents(fromPhone);
      group = group.merge(late);

      assert.equal(group.messages[0].signatures.length, 3);
      assert.equal(group.messages[1].signatures.length, 2);
      assert.equal(group.state.threshold, 2);
    });

    test("should commit with two signatures, and take the third after the log has moved on in version 2", async () => {
      let inception = incept({
        version: 2,
        keys: [laptop.publicKey, server.publicKey, phone.publicKey],
        threshold: 2,
        next: nexts.map((next) => next.publicKeyDigest),
        nextThreshold: 2,
      });
      inception = inception.addSignature(laptop.sign(inception.raw));

      const fromPhone = await sign(phone, encode([inception.message]), null);
      const [fromServer] = await keyEvents(await approve(encode([inception.message]), null));
      let group = inception.merge(fromServer).commit();

      const interaction = group.interact({ anchors: [{ digest: digest(contract) }] });
      const signed = interaction.addSignature(laptop.sign(interaction.raw));
      const [approved] = await keyEvents(await approve(encode([signed.message]), group));
      group = signed.merge(approved).commit();

      const [late] = await keyEvents(fromPhone);
      group = group.merge(late);

      assert.equal(group.messages[0].signatures.length, 3);
      assert.equal(group.state.version, 2);
    });
  });

  describe("a delegated identifier", () => {
    const companyKeys = [generateKeyPair(), generateKeyPair()];

    function createCompany(version: 1 | 2): KeyEventLog {
      const inception = incept({ version, keys: [companyKeys[0].publicKey], next: [companyKeys[1].publicKeyDigest] });
      return inception.addSignature(companyKeys[0].sign(inception.raw)).commit();
    }

    /** The company anchors the event, and gives its log back */
    function approve(company: KeyEventLog, event: PendingEvent): KeyEventLog {
      const approval = company.interact({ anchors: [event.seal] });
      return approval.addSignature(companyKeys[0].sign(approval.raw)).commit();
    }

    test("should be anchored by its delegator at inception and rotation in version 1", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      let company = createCompany(1);

      let inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        delegator: company.identifier,
      });
      inception = inception.addSignature(first.sign(inception.raw));
      assert.equal(inception.missing.anchor, company.identifier);

      company = approve(company, inception);
      let team = inception.addAnchor(company).commit();

      let rotation = team.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      rotation = rotation.addSignature(second.sign(rotation.raw));
      assert.equal(rotation.missing.anchor, company.identifier);

      company = approve(company, rotation);
      team = rotation.addAnchor(company).commit();

      assert.equal(team.delegator, company);
      assert.equal(team.state.delegator, company.identifier);
      assert.deepEqual(
        team.messages.map((message) => message.sourceSeals),
        [[{ s: "1", d: company.messages[1].body.d }], [{ s: "2", d: company.messages[2].body.d }]],
      );
    });

    test("should be anchored by its delegator at inception and rotation in version 2", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      let company = createCompany(2);

      let inception = incept({
        version: 2,
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        delegator: company.identifier,
      });
      inception = inception.addSignature(first.sign(inception.raw));

      company = approve(company, inception);
      let team = inception.addAnchor(company).commit();

      let rotation = team.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      rotation = rotation.addSignature(second.sign(rotation.raw));

      company = approve(company, rotation);
      team = rotation.addAnchor(company).commit();

      const [dip, drt] = await keyEvents(encode(team.messages));
      const reloaded = propose(drt, propose(dip).addAnchor(company)).commit();
      assert.deepEqual(reloaded.state, team.state);
      assert.equal(team.state.version, 2);
    });
  });
});
