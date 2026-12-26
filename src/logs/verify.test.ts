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
  Identifier,
  Issuance,
  incept,
  issue,
  type PendingEvent,
  Registry,
  SignedMessage,
  type Verification,
  verify,
} from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function sign(event: PendingEvent): Identifier {
  return Identifier.from(event.sign(first));
}

function createLog(version: 1 | 2 = 1): Identifier {
  return sign(incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }));
}

function anchor(log: Identifier, seal: Seal): Identifier {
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
  return event.attach(createReceipt(event, w1)).attach(createReceipt(event, w2));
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
  const registry = Registry.from(creating.anchor(issuer));

  const credential = createCredential({ registry, schema: SCHEMA, claims: { LEI: "1" } });
  const issuing = issue(credential);
  issuer = anchor(issuer, issuing.seal);
  return { issuer, registry, credential, issuance: Issuance.from(issuing.anchor(issuer)) };
}

describe(basename(import.meta.url), () => {
  describe("what is given", () => {
    async function committedAfterVerify() {
      const inception = witnessed();
      const log = Identifier.from(receipted(inception));
      const event = log.interact([]).sign(first);
      const result = await verify([encode([log, event])]);
      const identifier = result.identifiers.get(log.id) as Identifier;
      identifier.commit(receipted(event));
      const later = identifier.interact([]).sign(first);
      identifier.commit(receipted(later));
      return { result, identifier, event };
    }

    test("should not lose events to a pending event that the log has passed", async () => {
      const { result, identifier, event } = await committedAfterVerify();

      const again = await verify([result, encode([createReceipt(event, w1)])]);

      assert.equal(again.identifiers.get(identifier.id)?.state.sequence, 2);
      assert.equal(again.pending.size, 0);
      assert.deepEqual(again.problems, []);
    });

    test("should drop a pending event that the log has passed, when nothing is received", async () => {
      const { result, identifier } = await committedAfterVerify();

      const again = await verify([result]);

      assert.equal(again.identifiers.get(identifier.id)?.state.sequence, 2);
      assert.equal(again.pending.size, 0);
      assert.deepEqual([...again.changed], []);
    });

    test("should drop and report a pending event that the log disagrees with", async () => {
      const log = createLog();
      const other = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const result = await verify([log, encode([other.message])]);
      log.commit(log.interact([]).sign(first));

      const again = await verify([log, result]);

      assert.equal(again.pending.size, 0);
      assert.match(again.problems[0].detail, /disagrees with/);
    });

    test("should not change when something is committed to the result", async () => {
      const log = createLog();

      const result = await verify([log]);
      result.identifiers.get(log.id)?.commit(log.interact([]).sign(first));

      assert.equal(log.state.sequence, 0);
    });

    test("should not change the result when something is committed to it", async () => {
      const log = createLog();

      const result = await verify([log]);
      log.commit(log.interact([]).sign(first));

      assert.equal(result.identifiers.get(log.id)?.state.sequence, 0);
    });

    test("should be as it was when `verify` was called, whatever is committed while a stream is read", async () => {
      const log = createLog();
      async function* stream() {
        log.commit(log.interact([]).sign(first));
        yield new Uint8Array();
      }

      const result = await verify([stream(), log]);

      assert.equal(result.identifiers.get(log.id)?.state.sequence, 0);
      assert.deepEqual([...result.changed], []);
    });

    test("should not change an issuance when the one in the result is revoked", async () => {
      const { issuer, registry, issuance, credential } = issued();
      const revoking = issuance.revoke();
      const result = await verify([issuer, registry, issuance]);

      result.issuances.get(credential.said)?.commit(revoking.anchor(anchor(issuer, revoking.seal)));

      assert.equal(issuance.status, "issued");
    });
  });

  describe("key event logs", () => {
    test("should give the log in a stream from KERIpy", async () => {
      const result = await verify([await readFixture("alice")]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.size, 1);
    });

    test("should give the log in a version 2 stream from KERIpy", async () => {
      const result = await verify([await readFixture("cesr_20")]);

      assert.deepEqual(result.problems, []);
      const [log] = result.identifiers.values();
      assert.equal(log.state.version, 2);
      assert.equal(log.state.sequence, 2);
    });

    test("should give a delegated log, and its delegator, in a stream from KERIpy", async () => {
      const result = await verify([await readFixture("delegated")]);

      assert.deepEqual(result.problems, []);
      const [delegator, delegate] = [...result.identifiers.values()];
      assert.equal(delegate.state.delegator, delegator.id);
    });

    test("should give the log in a stream", async () => {
      const log = createLog();

      const result = await verify([encode([log])]);

      assert.deepEqual(result.problems, []);
      assert.deepEqual(result.identifiers.get(log.id)?.state, log.state);
    });

    test("should give logs in version 2", async () => {
      const log = createLog(2);

      const result = await verify([encode([log])]);

      assert.equal(result.identifiers.get(log.id)?.state.version, 2);
    });

    test("should take messages, and anything that has them, as a stream", async () => {
      const log = createLog();

      const result = await verify([{ messages: log.messages }]);

      assert.deepEqual(result.identifiers.get(log.id)?.state, log.state);
    });

    test("should put the events of a log in order", async () => {
      const log = anchor(createLog(), { kind: "digest", digest: SCHEMA });

      const result = await verify([encode(log.messages.toReversed())]);

      assert.equal(result.identifiers.get(log.id)?.state.sequence, 1);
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

      assert.deepEqual([...received.changed], [log.id]);
      assert.deepEqual([...continued.changed], [log.id]);
    });

    test("should say that a log has changed when only its pending event got a signature", async () => {
      const log = Identifier.from(receipted(witnessed()));
      const interaction = log.interact([]);
      const earlier = await verify([log, encode([interaction.message])]);

      const signed = interaction.sign(first);
      const result = await verify([earlier, encode([signed.message])]);

      assert.deepEqual([...result.changed], [log.id]);
    });

    test("should keep what it knows when that comes after what is received", async () => {
      const log = createLog();
      const one = anchor(log, { kind: "digest", digest: SCHEMA });
      const other = anchor(log, { kind: "digest", digest: log.state.digest });

      const result = await verify([encode([other]), one]);

      assert.equal(result.identifiers.get(log.id)?.state.digest, one.state.digest);
      assert.deepEqual([...result.changed], []);
    });

    test("should continue a log from an earlier result", async () => {
      const log = createLog();
      const earlier = await verify([encode([log])]);
      const next = anchor(log, { kind: "digest", digest: SCHEMA });

      const result = await verify([earlier, encode([next.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(log.id)?.state.sequence, 1);
    });

    test("should keep the first of two events with the same sequence number", async () => {
      const log = createLog();
      const one = anchor(log, { kind: "digest", digest: SCHEMA });
      const other = anchor(log, { kind: "digest", digest: one.messages[1].body.d });

      const result = await verify([one, encode([other.messages[1]])]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.identifiers.get(log.id)?.state.digest, one.state.digest);
    });

    test("should replace a pending event that is not signed with one that is", async () => {
      const log = createLog();
      const unsigned = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(log, { kind: "digest", digest: log.state.digest });
      const earlier = await verify([log, encode([unsigned.message])]);

      const result = await verify([earlier, encode([signed.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(log.id)?.state.digest, signed.state.digest);
      assert.equal(result.pending.size, 0);
    });

    test("should replace an unsigned event that comes first in the same stream", async () => {
      const log = createLog();
      const unsigned = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(log, { kind: "digest", digest: log.state.digest });

      const result = await verify([log, encode([unsigned.message, signed.messages[1]])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(log.id)?.state.digest, signed.state.digest);
    });

    test("should replace a pending event that lacks receipts with one that is complete", async () => {
      const log = Identifier.from(receipted(witnessed()));
      const one = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = log.interact([]);
      const earlier = await verify([log, encode([one.sign(first)])]);

      const result = await verify([earlier, encode([receipted(other.sign(first))])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(log.id)?.state.digest, other.state.digest);
    });

    test("should keep a pending event that is signed against one that is not", async () => {
      const log = Identifier.from(receipted(witnessed()));
      const one = log.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = log.interact([]);

      const result = await verify([log, encode([one.sign(first), other.message])]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.pending.get(log.id)?.seal.digest, one.seal.digest);
    });

    test("should report a forged signature, and give no log", async () => {
      const [inception] = createLog().messages;

      const result = await verify([encode([forged(inception)])]);

      assert.match(result.problems[0].detail, /Invalid signature/);
      assert.equal(result.identifiers.size, 0);
    });

    test("should report an event whose threshold cannot be met, and give the other logs", async () => {
      const log = createLog();
      const unmeetable = createInception({ keys: [second.publicKey], threshold: 2, next: [] });

      const result = await verify([encode([unmeetable, ...log.messages])]);

      assert.match(result.problems[0].detail, /Invalid signing threshold/);
      assert.equal(result.identifiers.get(log.id)?.state.sequence, 0);
    });

    test("should give an event that lacks a receipt as pending, and the log before it", async () => {
      const log = Identifier.from(receipted(witnessed()));
      const interaction = log.interact([]);
      const signed = interaction.sign(first);

      const result = await verify([encode([signed])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(log.id)?.state.sequence, 0);
      assert.deepEqual(result.pending.get(log.id)?.missing.receipts, [w1.publicKey, w2.publicKey]);
    });

    test("should commit a pending event when its receipts arrive", async () => {
      const inception = witnessed();
      const earlier = await verify([encode([inception])]);
      const receipts = [createReceipt(inception, w1), createReceipt(inception, w2)];

      const result = await verify([earlier, encode(receipts)]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.size, 0);
      assert.equal(result.identifiers.get(inception.id)?.state.sequence, 0);
    });

    test("should give a delegated log that its delegator has anchored", async () => {
      const dip = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createLog().id,
      });
      const delegate = dip.sign(second);
      const delegator = anchor(createLog(), delegate.seal);

      const result = await verify([encode([delegate, delegator])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(delegate.id)?.state.delegator, delegator.id);
    });

    test("should anchor a delegated inception that has events after it", async () => {
      const dip = incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createLog().id,
      });
      const inception = dip.sign(second);
      const delegator = anchor(createLog(), inception.seal);
      const interaction = Identifier.from(inception.anchor(delegator)).interact([]);
      const delegate = Identifier.from(interaction.sign(second));

      const result = await verify([encode([delegate, delegator])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(delegate.id)?.state.sequence, 1);
    });

    test("should give a delegated log as pending until its delegator has anchored it", async () => {
      const delegator = createLog();
      const dip = incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: delegator.id });
      const delegate = dip.sign(second);

      const result = await verify([encode([delegator, delegate])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.get(delegate.id)?.missing.anchor, delegator.id);
    });

    test("should report a delegated log whose delegator does not delegate", async () => {
      const inception = incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        doNotDelegate: true,
      });
      const company = sign(inception);
      const dip = incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const delegate = dip.sign(second);

      const result = await verify([encode([anchor(company, delegate.seal), delegate])]);

      const detail = `Its delegator ${company.id} does not delegate`;
      assert.deepEqual(result.problems, [{ kind: "identifier", subject: delegate.id, detail }]);
      assert.equal(result.identifiers.has(delegate.id), false);
    });
  });

  describe("registries and issuances", () => {
    test("should give the issuance of a credential", async () => {
      const { issuer, registry, credential, issuance } = issued();

      const result = await verify([encode([issuer, registry, issuance])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.registries.get(registry.id)?.issuer, issuer.id);
      assert.deepEqual(result.issuances.get(credential.said)?.credential.claims, { LEI: "1" });
      assert.equal(result.issuances.get(credential.said)?.status, "issued");
    });

    test("should revoke an issuance from an earlier result", async () => {
      const { issuer, registry, credential, issuance } = issued();
      const earlier = await verify([encode([issuer, registry, issuance])]);
      const revoking = issuance.revoke();
      const revoked = Issuance.from(revoking.anchor(anchor(issuer, revoking.seal)));

      const result = await verify([earlier, encode([anchor(issuer, revoking.seal), revoked])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.issuances.get(credential.said)?.status, "revoked");
      assert.deepEqual([...result.changed], [issuer.id, credential.said]);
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
      const revoking = issuance.revoke();
      const revoked = Issuance.from(revoking.anchor(anchor(issuer, revoking.seal)));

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
      assert.ok(result.referenced.includes(issuer.id));
    });
  });

  describe("routed messages", () => {
    test("should give a message signed by a log that it knows", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const signed = SignedMessage.from(reply.sign(first));

      const result = await verify([log, encode([signed])]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.messages[0].sender, log.id);
    });

    test("should report a message from a sender that it does not know, and refer to it", async () => {
      const log = createLog();
      const reply = log.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const signed = SignedMessage.from(reply.sign(first));

      const result = await verify([encode([signed])]);

      assert.equal(result.messages.length, 0);
      assert.match(result.problems[0].detail, /is not known/);
      assert.ok(result.referenced.includes(log.id));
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
      const earlier = await verify([log, encode([SignedMessage.from(reply.sign(first))])]);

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
      assert.ok(result.identifiers.has(alice.id));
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
      assert.ok(result.identifiers.has(alice.id));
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
      const registry: Registry = { id: "Eregistry", issuer: "Eissuer", messages: [] };
      const result: Verification = {
        identifiers: new Map(),
        pending: new Map(),
        registries: new Map([[registry.id, registry]]),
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
