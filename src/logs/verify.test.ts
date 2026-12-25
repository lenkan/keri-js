import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../test_utils/fixture.ts";
import { bodies } from "../../test_utils/samples.ts";
import { decodePrimitive, encodePrimitive, indexedSignatures } from "../cesr/main.ts";
import { encode, type KeyEventMessage, parse, serialize } from "../events/main.ts";
import { createInception, type Seal } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import {
  createCredential,
  createReceipt,
  createRegistry,
  incept,
  issue,
  type KeyEventLog,
  type PendingEvent,
  type Registry,
  revoke,
  type Verification,
  verify,
} from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function sign(event: PendingEvent): KeyEventLog {
  return event.sign(first).commit();
}

function createLog(version: 1 | 2 = 1): KeyEventLog {
  return sign(incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }));
}

function anchor(log: KeyEventLog, seal: Seal): KeyEventLog {
  return sign(log.interact([seal]));
}

function witnessed(): PendingEvent {
  const inception = incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.sign(first);
}

function receipted(event: PendingEvent): PendingEvent {
  return event.receipt(createReceipt(event, w1)).receipt(createReceipt(event, w2));
}

function forged(message: KeyEventMessage): KeyEventMessage {
  const [signature] = message.signatures;
  const { code, value, index } = decodePrimitive(indexedSignatures, signature);
  const flipped = value.map((byte, position) => (position === 0 ? byte ^ 1 : byte));
  return { ...message, signatures: [encodePrimitive(indexedSignatures, { code, value: flipped, index })] };
}

function issued() {
  let issuer = createLog();
  const creating = createRegistry(issuer);
  issuer = anchor(issuer, creating.seal);
  const registry = creating.anchor(issuer).commit();

  const credential = createCredential({ registry, schema: SCHEMA, claims: { LEI: "1" } });
  const issuing = issue(credential);
  issuer = anchor(issuer, issuing.seal);
  return { issuer, registry, credential, issuance: issuing.anchor(issuer).commit() };
}

describe(basename(import.meta.url), () => {
  describe("key event logs", () => {
    test("should give the log in a stream from KERIpy", async () => {
      const result = await verify([await readFixture("alice")]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.size, 1);
    });

    test("should give the log in a version 2 stream from KERIpy", async () => {
      const result = await verify([await readFixture("cesr_20")]);

      assert.deepEqual(result.problems, []);
      const [log] = result.logs.values();
      assert.equal(log.state.version, 2);
      assert.equal(log.state.sequence, 2);
    });

    test("should give a delegated log, and its delegator, in a stream from KERIpy", async () => {
      const result = await verify([await readFixture("delegated")]);

      assert.deepEqual(result.problems, []);
      const [delegator, delegate] = [...result.logs.values()];
      assert.equal(delegate.delegator, delegator);
    });

    test("should give the log in a stream", async () => {
      const log = createLog();

      const result = await verify([encode([log])]);

      assert.deepEqual(result.problems, []);
      assert.deepEqual(result.logs.get(log.identifier)?.state, log.state);
    });

    test("should give logs in version 2", async () => {
      const log = createLog(2);

      const result = await verify([encode([log])]);

      assert.equal(result.logs.get(log.identifier)?.state.version, 2);
    });

    test("should take messages, and anything that has them, as a stream", async () => {
      const log = createLog();

      const result = await verify([{ messages: log.messages }]);

      assert.deepEqual(result.logs.get(log.identifier)?.state, log.state);
    });

    test("should put the events of a log in order", async () => {
      const log = anchor(createLog(), { kind: "digest", digest: SCHEMA });

      const result = await verify([encode(log.messages.toReversed())]);

      assert.equal(result.logs.get(log.identifier)?.state.sequence, 1);
    });

    test("should not say that a log it knows has changed when nothing is new", async () => {
      const log = createLog();

      const result = await verify([log, encode([log])]);

      assert.deepEqual([...result.changed], []);
    });

    test("should say that a log has changed when it is new, and when it got an event", async () => {
      const log = createLog();
      const next = anchor(log, { kind: "digest", digest: SCHEMA });

      const received = await verify([encode([log])]);
      const continued = await verify([received, encode([next])]);

      assert.deepEqual([...received.changed], [log.identifier]);
      assert.deepEqual([...continued.changed], [log.identifier]);
    });

    test("should say that a log has changed when only its pending event got a signature", async () => {
      const log = receipted(witnessed()).commit();
      const interaction = log.interact([]);
      const earlier = await verify([log, encode([interaction.message])]);

      const signed = interaction.sign(first);
      const result = await verify([earlier, encode([signed.message])]);

      assert.deepEqual([...result.changed], [log.identifier]);
    });

    test("should keep what it knows when that comes after what is received", async () => {
      const log = createLog();
      const one = anchor(log, { kind: "digest", digest: SCHEMA });
      const other = anchor(log, { kind: "digest", digest: log.state.digest });

      const result = await verify([encode([other]), one]);

      assert.equal(result.logs.get(log.identifier)?.state.digest, one.state.digest);
      assert.deepEqual([...result.changed], []);
    });

    test("should continue a log from an earlier result", async () => {
      const log = createLog();
      const earlier = await verify([encode([log])]);
      const next = anchor(log, { kind: "digest", digest: SCHEMA });

      const result = await verify([earlier, encode([next.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(log.identifier)?.state.sequence, 1);
    });

    test("should keep the first of two events with the same sequence number", async () => {
      const log = createLog();
      const one = anchor(log, { kind: "digest", digest: SCHEMA });
      const other = anchor(log, { kind: "digest", digest: one.messages[1].body.d });

      const result = await verify([one, encode([other.messages[1]])]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.logs.get(log.identifier), one);
    });

    test("should replace a pending event that is not signed with one that is", async () => {
      const log = createLog();
      const unsigned = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(log, { kind: "digest", digest: log.state.digest });
      const earlier = await verify([log, encode([unsigned.message])]);

      const result = await verify([earlier, encode([signed.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(log.identifier)?.state.digest, signed.state.digest);
      assert.equal(result.pending.size, 0);
    });

    test("should replace an unsigned event that comes first in the same stream", async () => {
      const log = createLog();
      const unsigned = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(log, { kind: "digest", digest: log.state.digest });

      const result = await verify([log, encode([unsigned.message, signed.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(log.identifier)?.state.digest, signed.state.digest);
    });

    test("should replace a pending event that lacks receipts with one that is complete", async () => {
      const log = receipted(witnessed()).commit();
      const one = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = log.interact([]);
      const earlier = await verify([log, encode([one.sign(first)])]);

      const result = await verify([earlier, encode([receipted(other.sign(first))])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(log.identifier)?.state.digest, other.state.digest);
    });

    test("should keep a pending event that is signed against one that is not", async () => {
      const log = receipted(witnessed()).commit();
      const one = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = log.interact([]);

      const result = await verify([log, encode([one.sign(first), other.message])]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.pending.get(log.identifier)?.seal.digest, one.seal.digest);
    });

    test("should report a forged signature, and give no log", async () => {
      const [inception] = createLog().messages;

      const result = await verify([encode([forged(inception)])]);

      assert.match(result.problems[0].detail, /Invalid signature/);
      assert.equal(result.logs.size, 0);
    });

    test("should report an event whose threshold cannot be met, and give the other logs", async () => {
      const log = createLog();
      const unmeetable = createInception({ keys: [second.publicKey], threshold: 2, next: [] });

      const result = await verify([encode([unmeetable, ...log.messages])]);

      assert.match(result.problems[0].detail, /Invalid signing threshold/);
      assert.equal(result.logs.get(log.identifier)?.state.sequence, 0);
    });

    test("should give an event that lacks a receipt as pending, and the log before it", async () => {
      const log = receipted(witnessed()).commit();
      const interaction = log.interact([]);
      const signed = interaction.sign(first);

      const result = await verify([encode([signed])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(log.identifier)?.state.sequence, 0);
      assert.deepEqual(result.pending.get(log.identifier)?.missing.receipts, [w1.publicKey, w2.publicKey]);
    });

    test("should commit a pending event when its receipts arrive", async () => {
      const inception = witnessed();
      const earlier = await verify([encode([inception])]);
      const receipts = [createReceipt(inception, w1), createReceipt(inception, w2)];

      const result = await verify([earlier, encode(receipts)]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.size, 0);
      assert.equal(result.logs.get(inception.identifier)?.state.sequence, 0);
    });

    test("should give a delegated log that its delegator has anchored", async () => {
      const dip = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createLog().identifier,
      });
      const delegate = dip.sign(second);
      const delegator = anchor(createLog(), delegate.seal);

      const result = await verify([encode([delegate, delegator])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(delegate.identifier)?.delegator, result.logs.get(delegator.identifier));
    });

    test("should anchor a delegated inception that has events after it", async () => {
      const dip = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createLog().identifier,
      });
      const inception = dip.sign(second);
      const delegator = anchor(createLog(), inception.seal);
      const interaction = inception.anchor(delegator).commit().interact([]);
      const delegate = interaction.sign(second).commit();

      const result = await verify([encode([delegate, delegator])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.logs.get(delegate.identifier)?.state.sequence, 1);
    });

    test("should give a delegated log as pending until its delegator has anchored it", async () => {
      const delegator = createLog();
      const dip = incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: delegator.identifier });
      const delegate = dip.sign(second);

      const result = await verify([encode([delegator, delegate])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.get(delegate.identifier)?.missing.anchor, delegator.identifier);
    });

    test("should report a delegated log whose delegator does not delegate", async () => {
      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        doNotDelegate: true,
      });
      const company = sign(inception);
      const dip = incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.identifier });
      const delegate = dip.sign(second);

      const result = await verify([encode([anchor(company, delegate.seal), delegate])]);

      const detail = `Its delegator ${company.identifier} does not delegate`;
      assert.deepEqual(result.problems, [{ kind: "log", subject: delegate.identifier, detail }]);
      assert.equal(result.logs.has(delegate.identifier), false);
    });
  });

  describe("registries and issuances", () => {
    test("should give the issuance of a credential", async () => {
      const { issuer, registry, credential, issuance } = issued();

      const result = await verify([encode([issuer, registry, issuance])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.registries.get(registry.identifier)?.issuer, issuer.identifier);
      assert.deepEqual(result.issuances.get(credential.said)?.credential.claims, { LEI: "1" });
      assert.equal(result.issuances.get(credential.said)?.status, "issued");
    });

    test("should revoke an issuance from an earlier result", async () => {
      const { issuer, registry, credential, issuance } = issued();
      const earlier = await verify([encode([issuer, registry, issuance])]);
      const revoking = revoke(issuance);
      const revoked = revoking.anchor(anchor(issuer, revoking.seal)).commit();

      const result = await verify([earlier, encode([anchor(issuer, revoking.seal), revoked])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.issuances.get(credential.said)?.status, "revoked");
      assert.deepEqual([...result.changed], [issuer.identifier, credential.said]);
    });

    test("should report an issuance that the issuer has not anchored", async () => {
      const { registry, credential, issuance } = issued();
      const issuer = createLog();

      const result = await verify([encode([issuer, registry, issuance])]);

      assert.equal(result.issuances.size, 0);
      assert.ok(result.problems.some(({ kind, subject }) => kind === "issuance" && subject === credential.said));
    });

    test("should report a revocation that the issuer has not anchored, and keep it issued", async () => {
      const { issuer, registry, credential, issuance } = issued();
      const revoking = revoke(issuance);
      const revoked = revoking.anchor(anchor(issuer, revoking.seal)).commit();

      const result = await verify([encode([issuer, registry, revoked])]);

      assert.match(result.problems[0].detail, /has not anchored/);
      assert.equal(result.issuances.get(credential.said)?.status, "issued");
    });

    test("should report a credential with a changed claim", async () => {
      const { issuer, registry, credential, issuance } = issued();
      const stream = new TextDecoder().decode(encode([issuer, registry, issuance])).replace('"LEI":"1"', '"LEI":"2"');

      const result = await verify([stream]);

      assert.equal(result.issuances.size, 0);
      assert.ok(result.problems.some(({ kind, subject }) => kind === "issuance" && subject === credential.said));
    });

    test("should report an issuance without its credential", async () => {
      const { issuer, registry, issuance } = issued();

      const result = await verify([encode([issuer, registry, ...issuance.messages.slice(1)])]);

      assert.equal(result.issuances.size, 0);
      assert.match(result.problems[0].detail, /The credential is not in the input/);
    });

    test("should report a credential without its issuance", async () => {
      const { issuer, registry, credential } = issued();

      const result = await verify([encode([issuer, registry, credential])]);

      assert.equal(result.issuances.size, 0);
      assert.match(result.problems[0].detail, /Its issuance is not in the input/);
    });

    test("should report an issuance in a registry that it does not know", async () => {
      const { issuer, issuance } = issued();

      const result = await verify([encode([issuer, issuance])]);

      assert.equal(result.issuances.size, 0);
      assert.match(result.problems[0].detail, /Registry .* is not known/);
    });

    test("should refer to the issuer of a registry that it does not know", async () => {
      const { issuer, registry } = issued();

      const result = await verify([encode([registry])]);

      assert.equal(result.registries.size, 0);
      assert.ok(result.referenced.includes(issuer.identifier));
    });
  });

  describe("routed messages", () => {
    test("should give a message signed by a log that it knows", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const signed = reply.sign(first).commit();

      const result = await verify([log, encode([signed])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.messages[0].sender, log.identifier);
    });

    test("should report a message from a sender that it does not know, and refer to it", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const signed = reply.sign(first).commit();

      const result = await verify([encode([signed])]);

      assert.equal(result.messages.length, 0);
      assert.match(result.problems[0].detail, /is not known/);
      assert.ok(result.referenced.includes(log.identifier));
    });

    test("should report a message with a signature by another key", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const [message] = await Array.fromAsync(parse(encode([reply.message])));
      const other = createLog();

      const result = await verify([other, encode([message])]);

      assert.equal(result.messages.length, 0);
      assert.equal(result.problems.length, 1);
    });

    test("should give only the messages that are new", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const earlier = await verify([log, encode([reply.sign(first).commit()])]);

      const result = await verify([earlier]);

      assert.equal(result.messages.length, 0);
    });
  });

  describe("input", () => {
    test("should read an ArrayBuffer", async () => {
      const alice = createLog();
      const bytes = encode(alice.messages);

      const result = await verify([new Uint8Array(bytes).buffer]);

      assert.deepEqual(result.problems, []);
      assert.ok(result.logs.has(alice.identifier));
    });

    test("should read a ReadableStream that cannot be iterated", async () => {
      const alice = createLog();
      const bytes = encode(alice.messages);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(bytes.subarray(0, 50));
          controller.enqueue(bytes.subarray(50));
          controller.close();
        },
      });
      Object.defineProperty(stream, Symbol.asyncIterator, { value: undefined });

      const result = await verify([stream]);

      assert.deepEqual(result.problems, []);
      assert.ok(result.logs.has(alice.identifier));
    });

    test("should throw on an object that is not something to verify", async () => {
      await assert.rejects(verify([{} as Verification]), TypeError);
    });

    test("should throw on a Response, which is not its body", async () => {
      const response = new Response("{}");

      await assert.rejects(verify([response as unknown as Verification]), TypeError);
    });

    test("should throw on a number", async () => {
      await assert.rejects(verify([42 as unknown as Verification]), TypeError);
    });

    test("should throw on a result with a registry that keri did not make", async () => {
      const registry: Registry = { identifier: "Eregistry", issuer: "Eissuer", messages: [] };
      const result: Verification = {
        logs: new Map(),
        pending: new Map(),
        registries: new Map([[registry.identifier, registry]]),
        issuances: new Map(),
        messages: [],
        referenced: [],
        changed: new Set(),
        problems: [],
      };

      await assert.rejects(verify([result]), TypeError);
    });

    test("should report a key event that is not well formed", async () => {
      const [inception] = createLog().messages;
      const stream = new TextDecoder().decode(encode([inception])).replace('"kt":"1"', '"kt":"x"');

      const result = await verify([stream]);

      assert.equal(result.problems[0].kind, "malformed");
      assert.equal(result.problems[0].subject, inception.body.d);
    });

    test("should report an exchange that is not well formed", async () => {
      const { p: _, ...exn } = bodies().exn;

      const { problems } = await verify([serialize(exn)]);

      assert.deepEqual(problems, [
        { kind: "malformed", subject: exn.d, detail: "Missing field p, the SAID of the prior message" },
      ]);
    });

    test("should report a reply that is not well formed", async () => {
      const { a: _, ...rpy } = bodies().rpy;

      const { problems } = await verify([serialize(rpy)]);

      assert.deepEqual(problems, [{ kind: "malformed", subject: rpy.d, detail: "Missing field a, the attributes" }]);
    });

    test("should report a query that is not well formed", async () => {
      const { q: _, ...qry } = bodies().qry;

      const { problems } = await verify([serialize(qry)]);

      assert.deepEqual(problems, [{ kind: "malformed", subject: qry.d, detail: "Missing field q, the query" }]);
    });

    test("should report a receipt that is not well formed", async () => {
      const { d: _, ...rct } = bodies().rct;

      const { problems } = await verify([serialize(rct)]);

      assert.deepEqual(problems, [
        { kind: "malformed", subject: null, detail: "Missing field d, the SAID of the receipted event" },
      ]);
    });

    test("should not report a message of a type that no version has", async () => {
      const { problems } = await verify([serialize({ ...bodies().rpy, t: "new" })]);

      assert.deepEqual(problems, []);
    });

    test("should report a message written by hand whose bytes are not one", async () => {
      const message = { kind: "exchange", raw: new Uint8Array([1]) } as unknown as KeyEventMessage;

      const result = await verify([message]);

      assert.equal(result.problems[0].kind, "malformed");
      assert.equal(result.problems[0].subject, null);
    });

    test("should report a stream that cannot be read", async () => {
      const result = await verify(['{"v":"KERI10JSON0000ff_"']);

      assert.match(result.problems[0].detail, /cannot be read/);
    });
  });
});
