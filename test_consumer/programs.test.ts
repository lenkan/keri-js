// Programs 1-4 of docs/plan/keri-api, in both versions.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  createReceipt,
  digest,
  encode,
  generateKeyPair,
  incept,
  type KeyEventLog,
  type KeyEventMessage,
  type KeyPair,
  type PendingEvent,
  parse,
  propose,
  verify,
} from "keri";

const contract = new TextEncoder().encode("contract");

async function keyEvents(stream: Uint8Array): Promise<KeyEventMessage[]> {
  const messages = await Array.fromAsync(parse(stream));
  return messages.filter((message) => message.kind === "key-event");
}

describe("programs", () => {
  describe("one key", () => {
    test("should create, interact, rotate, store and load in version 1", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

      let alice = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] })
        .sign(first)
        .commit();
      alice = alice
        .interact({ anchors: [{ kind: "digest", digest: digest(contract) }] })
        .sign(first)
        .commit();
      const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
      alice = rotation.sign(second).commit();

      const { logs } = await verify([encode([alice])]);
      const loaded = logs.get(alice.identifier);
      assert.ok(loaded);
      assert.deepEqual(loaded.state, alice.state);
      assert.deepEqual(alice.state, {
        identifier: rotation.identifier,
        version: 1,
        sequence: 2,
        digest: rotation.seal.digest,
        keys: [second.publicKey],
        threshold: 1,
        next: [third.publicKeyDigest],
        nextThreshold: 1,
        witnesses: [],
        witnessThreshold: 0,
        delegator: null,
        establishmentOnly: false,
        doNotDelegate: false,
      });
    });

    test("should create, interact, rotate, store and load in version 2", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

      let alice = incept({ version: 2, keys: [first.publicKey], next: [second.publicKeyDigest] })
        .sign(first)
        .commit();
      const interaction = alice.interact({ anchors: [{ kind: "digest", digest: digest(contract) }] });
      alice = interaction.sign(first).commit();
      alice = alice
        .rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] })
        .sign(second)
        .commit();

      const { logs } = await verify([encode([alice])]);
      const loaded = logs.get(alice.identifier);
      assert.ok(loaded);
      assert.deepEqual(loaded.state, alice.state);
      assert.equal(alice.state.version, 2);
      assert.equal(alice.state.sequence, 2);
      assert.deepEqual(interaction.anchors, [{ kind: "digest", digest: digest(contract) }]);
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
      }).sign(first);
      inception = inception.addReceipt(createReceipt(inception, w1));
      assert.deepEqual(inception.missing.receipts, [w2.publicKey, w3.publicKey]);
      inception = inception.addReceipt(createReceipt(inception, w2));
      assert.deepEqual(inception.missing.receipts, []);

      let alice = inception.commit();
      alice = alice.addReceipt(createReceipt(inception, w3));
      assert.equal(alice.messages[0].witnessSignatures.length, 3);

      const rotation = alice
        .rotate({
          keys: [second.publicKey],
          next: [third.publicKeyDigest],
          witnesses: [w2.publicKey, w3.publicKey, w4.publicKey],
          witnessThreshold: 2,
        })
        .sign(second);

      const { pending } = await verify([encode([rotation])]);
      const loaded = pending.get(rotation.identifier);
      assert.ok(loaded);
      assert.deepEqual(loaded.missing.receipts, [w2.publicKey, w3.publicKey, w4.publicKey]);

      alice = loaded
        .addReceipt(createReceipt(loaded, w2))
        .addReceipt(createReceipt(loaded, w3))
        .addReceipt(createReceipt(loaded, w4))
        .commit();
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
      }).sign(first);
      inception = inception.addReceipt(createReceipt(inception, w1));
      inception = inception.addReceipt(createReceipt(inception, w2));

      let alice = inception.commit();
      alice = alice.addReceipt(createReceipt(inception, w3));

      const rotation = alice
        .rotate({
          keys: [second.publicKey],
          next: [third.publicKeyDigest],
          witnesses: [w2.publicKey, w3.publicKey, w4.publicKey],
          witnessThreshold: 2,
        })
        .sign(second);

      const { pending } = await verify([encode([rotation])]);
      const loaded = pending.get(rotation.identifier);
      assert.ok(loaded);
      alice = loaded
        .addReceipt(createReceipt(loaded, w2))
        .addReceipt(createReceipt(loaded, w3))
        .addReceipt(createReceipt(loaded, w4))
        .commit();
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
      return encode([pending.sign({ publicKey: server.publicKey, signature }).message]);
    }

    async function sign(key: KeyPair, proposal: Uint8Array, log: KeyEventLog | null): Promise<Uint8Array> {
      const [message] = await keyEvents(proposal);
      return encode([propose(message, log).sign(key).message]);
    }

    test("should commit with two signatures, and take the third after the log has moved on in version 1", async () => {
      const inception = incept({
        keys: [laptop.publicKey, server.publicKey, phone.publicKey],
        threshold: 2,
        next: nexts.map((next) => next.publicKeyDigest),
        nextThreshold: 2,
      }).sign(laptop);
      assert.deepEqual(inception.missing.signatures, [server.publicKey, phone.publicKey]);

      const fromPhone = await sign(phone, encode([inception.message]), null);
      const [fromServer] = await keyEvents(await approve(encode([inception.message]), null));
      let group = inception.merge(fromServer).commit();

      const signed = group.interact({ anchors: [{ kind: "digest", digest: digest(contract) }] }).sign(laptop);
      const [approved] = await keyEvents(await approve(encode([signed.message]), group));
      group = signed.merge(approved).commit();

      const [late] = await keyEvents(fromPhone);
      group = group.merge(late);

      assert.equal(group.messages[0].signatures.length, 3);
      assert.equal(group.messages[1].signatures.length, 2);
      assert.equal(group.state.threshold, 2);
    });

    test("should commit with two signatures, and take the third after the log has moved on in version 2", async () => {
      const inception = incept({
        version: 2,
        keys: [laptop.publicKey, server.publicKey, phone.publicKey],
        threshold: 2,
        next: nexts.map((next) => next.publicKeyDigest),
        nextThreshold: 2,
      }).sign(laptop);

      const fromPhone = await sign(phone, encode([inception.message]), null);
      const [fromServer] = await keyEvents(await approve(encode([inception.message]), null));
      let group = inception.merge(fromServer).commit();

      const signed = group.interact({ anchors: [{ kind: "digest", digest: digest(contract) }] }).sign(laptop);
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
      const [key, next] = companyKeys;
      return incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] })
        .sign(key)
        .commit();
    }

    /** The company anchors the event, and gives its log back */
    function approve(company: KeyEventLog, event: PendingEvent): KeyEventLog {
      return company
        .interact({ anchors: [event.seal] })
        .sign(companyKeys[0])
        .commit();
    }

    test("should be anchored by its delegator at inception and rotation in version 1", async () => {
      const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
      let company = createCompany(1);

      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        delegator: company.identifier,
      }).sign(first);
      assert.equal(inception.missing.anchor, company.identifier);

      company = approve(company, inception);
      let team = inception.addAnchor(company).commit();

      const rotation = team.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).sign(second);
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

      const inception = incept({
        version: 2,
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        delegator: company.identifier,
      }).sign(first);

      company = approve(company, inception);
      let team = inception.addAnchor(company).commit();

      const rotation = team.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] }).sign(second);

      company = approve(company, rotation);
      team = rotation.addAnchor(company).commit();

      const { logs } = await verify([encode([company, team])]);
      assert.deepEqual(logs.get(team.identifier)?.state, team.state);
      assert.equal(team.state.version, 2);
    });
  });
});
