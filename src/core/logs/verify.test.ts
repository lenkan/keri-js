import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readFixture } from "../../../test_utils/fixture.ts";
import { bodies } from "../../../test_utils/samples.ts";
import { decodePrimitive, encodePrimitive, indexedSignatures } from "../../cesr/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { createInception, encode, type KeyEventMessage, parse, type Seal, serialize } from "../messages/main.ts";
import { type Credential, copyCredential } from "./credential.ts";
import { Identifier } from "./identifier.ts";
import { createReceipt, type KeyEvent } from "./key-event.ts";
import type { Registry } from "./registry.ts";
import { type Verification, verify } from "./verify.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const [w1, w2] = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

function sign(event: KeyEvent): Identifier {
  return Identifier.from(event.sign(first));
}

function createIdentifier(version: 1 | 2 = 1): Identifier {
  return sign(Identifier.incept({ version, keys: [first.publicKey], next: [second.publicKeyDigest] }));
}

function anchor(identifier: Identifier, seal: Seal | { seal: Seal }): Identifier {
  return sign(identifier.interact([seal]));
}

function witnessed(): KeyEvent {
  const inception = Identifier.incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses: [w1.publicKey, w2.publicKey],
    witnessThreshold: 2,
  });
  return inception.sign(first);
}

function receipted(event: KeyEvent): KeyEvent {
  return event.attach(createReceipt(event, w1)).attach(createReceipt(event, w2));
}

/** Without those of the addresses that KERIpy adds to a log, each signed by a witness, which has no log */
function logProblems({ problems }: Verification): Verification["problems"] {
  return problems.filter(({ kind }) => kind !== "message");
}

function forged(message: KeyEventMessage): KeyEventMessage {
  const [signature] = message.signatures;
  const { code, value, index } = decodePrimitive(indexedSignatures, signature);
  const flipped = value.map((byte, position) => (position === 0 ? byte ^ 1 : byte));
  return { ...message, signatures: [encodePrimitive(indexedSignatures, { code, value: flipped, index })] };
}

function issued() {
  const issuer = createIdentifier();
  const registry = issuer.commit(issuer.createRegistry().sign(first));
  const issuance = issuer.issue({ registry: registry.id, schema: SCHEMA, claims: { LEI: "1" } });
  return { issuer, registry, credential: issuer.commit(issuance.sign(first)) };
}

/** Copies of the log and the credential after the revocation, so that the ones given are still from before it */
function revoke(issuer: Identifier, credential: Credential): { later: Identifier; revoked: Credential } {
  const later = Identifier.from(issuer.events[issuer.state.sequence]);
  const revoked = later.commit(later.revoke(copyCredential(credential)).sign(first));
  return { later, revoked };
}

describe(basename(import.meta.url), () => {
  describe("what is given", () => {
    async function committedAfterVerify() {
      const inception = witnessed();
      const alice = Identifier.from(receipted(inception));
      const event = alice.interact([]).sign(first);
      const result = await verify(encode([alice, event]));
      const identifier = result.identifiers.get(alice.id) as Identifier;
      identifier.commit(receipted(event));
      const later = identifier.interact([]).sign(first);
      identifier.commit(receipted(later));
      return { result, identifier, event };
    }

    test("should not lose events to a pending event that the log has passed", async () => {
      const { result, identifier, event } = await committedAfterVerify();

      const again = await verify(encode([createReceipt(event, w1)]), result);

      assert.equal(again.identifiers.get(identifier.id)?.state.sequence, 2);
      assert.equal(again.pending.size, 0);
      assert.deepEqual(again.problems, []);
    });

    test("should drop a pending event that the log has passed, when nothing is received", async () => {
      const { result, identifier } = await committedAfterVerify();

      const again = await verify([], result);

      assert.equal(again.identifiers.get(identifier.id)?.state.sequence, 2);
      assert.equal(again.pending.size, 0);
      assert.deepEqual([...again.changed], []);
    });

    test("should drop and report a pending event that the log disagrees with", async () => {
      const alice = createIdentifier();
      const other = alice.interact([{ kind: "digest", digest: SCHEMA }]);
      const result = await verify(encode([other.message]), [alice]);
      alice.commit(alice.interact([]).sign(first));

      const again = await verify([], [alice, ...result.pending.values()]);

      assert.equal(again.pending.size, 0);
      assert.match(again.problems[0].detail, /disagrees with/);
    });

    test("should not change when something is committed to the result", async () => {
      const alice = createIdentifier();

      const result = await verify([], [alice]);
      result.identifiers.get(alice.id)?.commit(alice.interact([]).sign(first));

      assert.equal(alice.state.sequence, 0);
    });

    test("should not change the result when something is committed to it", async () => {
      const alice = createIdentifier();

      const result = await verify([], [alice]);
      alice.commit(alice.interact([]).sign(first));

      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 0);
    });

    test("should be as it was when `verify` was called, whatever is committed while a stream is read", async () => {
      const alice = createIdentifier();
      async function* stream() {
        alice.commit(alice.interact([]).sign(first));
        yield new Uint8Array();
      }

      const result = await verify(stream(), [alice]);

      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 0);
      assert.deepEqual([...result.changed], []);
    });

    test("should verify an identifier in the input, and only take a known one as it is", async () => {
      const company = createIdentifier();
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const event = dip.sign(second);
      const team = Identifier.from(event.anchor(anchor(company, event.seal)));

      const received = await verify([team]);
      const known = await verify([], [team]);

      // The log of its delegator is not in the input
      assert.equal(received.pending.get(team.id)?.missing.anchor, company.id);
      assert.equal(received.identifiers.size, 0);
      assert.deepEqual(known.identifiers.get(team.id)?.state, team.state);
      assert.equal(known.pending.size, 0);
    });

    test("should not change a credential when the one in the result is revoked", async () => {
      const { issuer, registry, credential } = issued();
      const { identifiers, credentials } = await verify([], [issuer, registry, credential]);
      const other = identifiers.get(issuer.id) as Identifier;

      other.commit(other.revoke(credentials.get(credential.said) as Credential).sign(first));

      assert.equal(credentials.get(credential.said)?.status, "revoked");
      assert.equal(credential.status, "issued");
    });

    test("should not change a pending event, whatever is received for it", async () => {
      const inception = witnessed();

      const result = await verify(encode([createReceipt(inception, w1)]), [inception]);

      assert.deepEqual(result.pending.get(inception.id)?.receipts, [w1.publicKey]);
      assert.deepEqual(inception.receipts, []);
    });

    test("should not change a pending event when the one in the result is signed", async () => {
      const inception = Identifier.incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });

      const result = await verify([], [inception]);
      result.pending.get(inception.id)?.sign(first);

      assert.equal(inception.complete, false);
    });
  });

  describe("key event logs", () => {
    test("should give the log in a stream from KERIpy", async () => {
      const result = await verify(await readFixture("alice"));

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.size, 1);
    });

    test("should give the log in a version 2 stream from KERIpy", async () => {
      const result = await verify(await readFixture("cesr_20"));

      assert.deepEqual(result.problems, []);
      const [alice] = result.identifiers.values();
      assert.equal(alice.state.version, 2);
      assert.equal(alice.state.sequence, 2);
    });

    test("should give a delegated log, and its delegator, in a stream from KERIpy", async () => {
      const result = await verify(await readFixture("delegated"));

      assert.deepEqual(result.problems, []);
      const [delegator, delegate] = [...result.identifiers.values()];
      assert.equal(delegate.state.delegator, delegator.id);
    });

    test("should give the log of GLEIF Root", async () => {
      const result = await verify(await readFixture("gleif/root"));

      assert.deepEqual(logProblems(result), []);
      assert.equal(result.identifiers.get("EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2")?.state.sequence, 4);
    });

    test("should give the log of GLEIF External", async () => {
      const result = await verify(await readFixture("gleif/external"));

      assert.deepEqual(logProblems(result), []);
      assert.equal(result.identifiers.get("EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS")?.state.sequence, 35);
    });

    test("should give the log of GLEIF Internal, with a rotation that adds keys", async () => {
      const result = await verify(await readFixture("gleif/internal"));

      assert.deepEqual(logProblems(result), []);
      assert.equal(result.identifiers.get("EFcrtYzHx11TElxDmEDx355zm7nJhbmdcIluw7UMbUIL")?.state.sequence, 46);
    });

    test("should give the log in a stream", async () => {
      const alice = createIdentifier();

      const result = await verify(encode([alice]));

      assert.deepEqual(result.problems, []);
      assert.deepEqual(result.identifiers.get(alice.id)?.state, alice.state);
    });

    test("should give logs in version 2", async () => {
      const alice = createIdentifier(2);

      const result = await verify(encode([alice]));

      assert.equal(result.identifiers.get(alice.id)?.state.version, 2);
    });

    test("should take messages, and anything that has them, as a stream", async () => {
      const alice = createIdentifier();

      const result = await verify([{ messages: alice.messages }]);

      assert.deepEqual(result.identifiers.get(alice.id)?.state, alice.state);
    });

    test("should put the events of a log in order", async () => {
      const alice = anchor(createIdentifier(), { kind: "digest", digest: SCHEMA });

      const result = await verify(encode(alice.messages.toReversed()));

      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 1);
    });

    test("should not say that a log it knows has changed when nothing is new", async () => {
      const alice = createIdentifier();

      const result = await verify(encode([alice]), [alice]);

      assert.deepEqual([...result.changed], []);
    });

    test("should say that a log has changed when it is new, and when it got an event", async () => {
      const alice = createIdentifier();
      const next = anchor(alice, { kind: "digest", digest: SCHEMA });

      const received = await verify(encode([alice]));
      const continued = await verify(encode([next]), received);

      assert.deepEqual([...received.changed], [alice.id]);
      assert.deepEqual([...continued.changed], [alice.id]);
    });

    test("should say that a log has changed when only its pending event got a signature", async () => {
      const alice = Identifier.from(receipted(witnessed()));
      const interaction = alice.interact([]);
      const earlier = await verify(encode([interaction.message]), [alice]);

      const signed = interaction.sign(first);
      const result = await verify(encode([signed.message]), earlier);

      assert.deepEqual([...result.changed], [alice.id]);
    });

    test("should keep what it knows when what is received disagrees", async () => {
      const alice = createIdentifier();
      const one = anchor(alice, { kind: "digest", digest: SCHEMA });
      const other = anchor(alice, { kind: "digest", digest: alice.state.digest });

      const result = await verify(encode([other]), [one]);

      assert.equal(result.identifiers.get(alice.id)?.state.digest, one.state.digest);
      assert.deepEqual([...result.changed], []);
    });

    test("should continue a log from an earlier result", async () => {
      const alice = createIdentifier();
      const earlier = await verify(encode([alice]));
      const next = anchor(alice, { kind: "digest", digest: SCHEMA });

      const result = await verify(encode([next.messages[1]]), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 1);
    });

    test("should keep the first of two events with the same sequence number", async () => {
      const alice = createIdentifier();
      const one = anchor(alice, { kind: "digest", digest: SCHEMA });
      const other = anchor(alice, { kind: "digest", digest: one.messages[1].body.d });

      const result = await verify(encode([other.messages[1]]), [one]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.identifiers.get(alice.id)?.state.digest, one.state.digest);
    });

    test("should replace a pending event that is not signed with one that is", async () => {
      const alice = createIdentifier();
      const unsigned = alice.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(alice, { kind: "digest", digest: alice.state.digest });
      const earlier = await verify(encode([unsigned.message]), [alice]);

      const result = await verify(encode([signed.messages[1]]), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(alice.id)?.state.digest, signed.state.digest);
      assert.equal(result.pending.size, 0);
    });

    test("should replace an unsigned event that comes first in the same stream", async () => {
      const alice = createIdentifier();
      const unsigned = alice.interact([{ kind: "digest", digest: SCHEMA }]);
      const signed = anchor(alice, { kind: "digest", digest: alice.state.digest });

      const result = await verify(encode([unsigned.message, signed.messages[1]]), [alice]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(alice.id)?.state.digest, signed.state.digest);
    });

    test("should replace a pending event that lacks receipts with one that is complete", async () => {
      const alice = Identifier.from(receipted(witnessed()));
      const one = alice.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = alice.interact([]);
      const earlier = await verify(encode([one.sign(first)]), [alice]);

      const result = await verify(encode([receipted(other.sign(first))]), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(alice.id)?.state.digest, other.state.digest);
    });

    test("should keep a pending event that is signed against one that is not", async () => {
      const alice = Identifier.from(receipted(witnessed()));
      const one = alice.interact([{ kind: "digest", digest: SCHEMA }]);
      const other = alice.interact([]);

      const result = await verify(encode([one.sign(first), other.message]), [alice]);

      assert.match(result.problems[0].detail, /disagrees with/);
      assert.equal(result.pending.get(alice.id)?.seal.digest, one.seal.digest);
    });

    test("should report a forged signature, and give no log", async () => {
      const [inception] = createIdentifier().messages;

      const result = await verify(encode([forged(inception)]));

      assert.match(result.problems[0].detail, /Invalid signature/);
      assert.equal(result.identifiers.size, 0);
    });

    test("should report an event whose threshold cannot be met, and give the other logs", async () => {
      const alice = createIdentifier();
      const unmeetable = createInception({ keys: [second.publicKey], threshold: 2, next: [] });

      const result = await verify(encode([unmeetable, ...alice.messages]));

      assert.match(result.problems[0].detail, /Invalid signing threshold/);
      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 0);
    });

    test("should give an event that lacks a receipt as pending, and the log before it", async () => {
      const alice = Identifier.from(receipted(witnessed()));
      const interaction = alice.interact([]);
      const signed = interaction.sign(first);

      const result = await verify(encode([signed]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(alice.id)?.state.sequence, 0);
      assert.deepEqual(result.pending.get(alice.id)?.missing.receipts, [w1.publicKey, w2.publicKey]);
    });

    test("should commit a pending event when its receipts arrive", async () => {
      const inception = witnessed();
      const earlier = await verify(encode([inception]));
      const receipts = [createReceipt(inception, w1), createReceipt(inception, w2)];

      const result = await verify(encode(receipts), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.size, 0);
      assert.equal(result.identifiers.get(inception.id)?.state.sequence, 0);
    });

    test("should give a delegated log that its delegator has anchored", async () => {
      const dip = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createIdentifier().id,
      });
      const delegate = dip.sign(second);
      const delegator = anchor(createIdentifier(), delegate.seal);

      const result = await verify(encode([delegate, delegator]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(delegate.id)?.state.delegator, delegator.id);
    });

    test("should anchor a delegated inception that has events after it", async () => {
      const dip = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: createIdentifier().id,
      });
      const inception = dip.sign(second);
      const delegator = anchor(createIdentifier(), inception.seal);
      const interaction = Identifier.from(inception.anchor(delegator)).interact([]);
      const delegate = Identifier.from(interaction.sign(second));

      const result = await verify(encode([delegate, delegator]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.identifiers.get(delegate.id)?.state.sequence, 1);
    });

    test("should give a delegated log as pending until its delegator has anchored it", async () => {
      const delegator = createIdentifier();
      const dip = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: delegator.id,
      });
      const delegate = dip.sign(second);

      const result = await verify(encode([delegator, delegate]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.get(delegate.id)?.missing.anchor, delegator.id);
    });

    test("should commit a delegated log when the log of its delegator arrives later", async () => {
      const company = createIdentifier();
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const delegate = dip.sign(second);
      const earlier = await verify(encode([delegate]));

      const result = await verify(encode([anchor(company, delegate.seal)]), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.pending.size, 0);
      assert.equal(result.identifiers.get(delegate.id)?.state.delegator, company.id);
      assert.ok(result.changed.has(delegate.id));
    });

    test("should not commit a delegated log that is not signed when its delegator has anchored it", async () => {
      const company = createIdentifier();
      const delegate = Identifier.incept({
        keys: [second.publicKey],
        next: [third.publicKeyDigest],
        delegator: company.id,
      });
      const earlier = await verify(encode([delegate]));

      const result = await verify(encode([anchor(company, delegate.seal)]), earlier);

      assert.equal(result.identifiers.has(delegate.id), false);
      assert.deepEqual(result.pending.get(delegate.id)?.missing.signatures, [second.publicKey]);
    });

    test("should report a delegated log whose delegator does not delegate", async () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        doNotDelegate: true,
      });
      const company = sign(inception);
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const delegate = dip.sign(second);

      const result = await verify(encode([anchor(company, delegate.seal), delegate]));

      const detail = `Its delegator ${company.id} does not delegate`;
      assert.deepEqual(result.problems, [{ kind: "identifier", subject: delegate.id, detail }]);
      assert.equal(result.identifiers.has(delegate.id), false);
    });

    test("should not report that again for input that has nothing to do with it", async () => {
      const inception = Identifier.incept({
        keys: [first.publicKey],
        next: [second.publicKeyDigest],
        doNotDelegate: true,
      });
      const company = sign(inception);
      const dip = Identifier.incept({ keys: [second.publicKey], next: [third.publicKeyDigest], delegator: company.id });
      const delegate = dip.sign(second);
      const earlier = await verify(encode([company, delegate]));

      const result = await verify(encode([createIdentifier()]), earlier);

      assert.equal(earlier.problems.length, 1);
      assert.deepEqual(result.problems, []);
      assert.ok(result.pending.has(delegate.id));
    });
  });

  describe("registries and credentials", () => {
    test("should give a credential", async () => {
      const { issuer, registry, credential } = issued();

      const result = await verify(encode([issuer, registry, credential]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.registries.get(registry.id)?.issuer, issuer.id);
      assert.deepEqual(result.credentials.get(credential.said)?.claims, { LEI: "1" });
      assert.equal(result.credentials.get(credential.said)?.status, "issued");
    });

    test("should revoke a credential from an earlier result", async () => {
      const { issuer, registry, credential } = issued();
      const earlier = await verify(encode([issuer, registry, credential]));
      const { later, revoked } = revoke(issuer, credential);

      const result = await verify(encode([later, revoked]), earlier);

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
      assert.deepEqual([...result.changed], [issuer.id, credential.said]);
    });

    test("should report a credential that the issuer has not anchored", async () => {
      const { registry, credential } = issued();
      const issuer = createIdentifier();

      const result = await verify(encode([issuer, registry, credential]));

      assert.equal(result.credentials.size, 0);
      assert.ok(result.problems.some(({ kind, subject }) => kind === "credential" && subject === credential.said));
    });

    test("should report a revocation that the issuer has not anchored, and keep it issued", async () => {
      const { issuer, registry, credential } = issued();
      const { revoked } = revoke(issuer, credential);

      const result = await verify(encode([issuer, registry, revoked]));

      assert.match(result.problems[0].detail, /has not anchored/);
      assert.equal(result.credentials.get(credential.said)?.status, "issued");
    });

    test("should refuse a credential when the issuer has anchored a revocation that is left out", async () => {
      const { issuer, registry, credential } = issued();
      const { later } = revoke(issuer, credential);

      const result = await verify(encode([later, registry, credential]));

      const detail = `${issuer.id} has revoked it, and the revocation is not in the input`;
      assert.equal(result.credentials.size, 0);
      assert.deepEqual(result.problems, [{ kind: "credential", subject: credential.said, detail }]);
    });

    test("should refuse one that is known when only the log of its issuer is newer", async () => {
      const { issuer, registry, credential } = issued();
      const { later } = revoke(issuer, credential);

      const result = await verify(encode([later]), [issuer, registry, credential]);

      assert.equal(result.credentials.size, 0);
      assert.deepEqual(
        result.problems.map(({ subject }) => subject),
        [credential.said],
      );
    });

    test("should refuse it again in the next call, and take it with its revocation", async () => {
      const { issuer, registry, credential } = issued();
      const { later, revoked } = revoke(issuer, credential);
      const earlier = await verify(encode([later]), [issuer, registry, credential]);

      const without = await verify(encode([issuer, registry, credential]), earlier);
      const complete = await verify(encode([revoked]), without);

      assert.equal(without.credentials.size, 0);
      assert.equal(without.problems.length, 1);
      assert.deepEqual(complete.problems, []);
      assert.equal(complete.credentials.get(credential.said)?.status, "revoked");
    });

    test("should keep a known credential revoked when the input leaves out the revocation", async () => {
      const { issuer, registry, credential } = issued();
      const { later, revoked } = revoke(issuer, credential);
      const earlier = await verify(encode([later, registry, revoked]));

      const result = await verify(encode([issuer, registry, credential]), earlier);

      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
    });

    test("should keep the other credentials of an issuer that has revoked one", async () => {
      const { issuer, registry, credential } = issued();
      const issuance = issuer.issue({ registry: registry.id, schema: SCHEMA, claims: { LEI: "2" } });
      const other = issuer.commit(issuance.sign(first));
      const { later } = revoke(issuer, credential);

      const result = await verify(encode([later, registry, credential, other]));

      assert.deepEqual([...result.credentials.keys()], [other.said]);
    });

    test("should find the revocation that is anchored after one that is not", async () => {
      const { issuer, registry, credential } = issued();
      const { rev: stray } = issuer.revoke(credential, { timestamp: new Date("2020-01-01") });
      const { later, revoked } = revoke(issuer, credential);

      const result = await verify(encode([later, registry, stray, revoked]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
      assert.deepEqual(result.credentials.get(credential.said)?.revokedAt, revoked.revokedAt);
    });

    test("should find it for a credential that is known", async () => {
      const { issuer, registry, credential } = issued();
      const { rev: stray } = issuer.revoke(credential, { timestamp: new Date("2020-01-01") });
      const { later, revoked } = revoke(issuer, credential);

      const result = await verify(encode([later, stray, revoked]), [issuer, registry, credential]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
    });

    test("should find the issuance after one with a changed date", async () => {
      const { issuer, registry, credential } = issued();
      const decoder = new TextDecoder();
      const changed = decoder.decode(encode([credential.messages[1]])).replace(/"dt":"\d{4}/, '"dt":"2020');

      const result = await verify(changed + decoder.decode(encode([issuer, registry, credential])));

      assert.deepEqual(result.problems, []);
      assert.deepEqual(result.credentials.get(credential.said)?.issuedAt, credential.issuedAt);
    });

    test("should report a credential with a changed claim", async () => {
      const { issuer, registry, credential } = issued();
      const stream = new TextDecoder().decode(encode([issuer, registry, credential])).replace('"LEI":"1"', '"LEI":"2"');

      const result = await verify(stream);

      assert.equal(result.credentials.size, 0);
      assert.ok(result.problems.some(({ kind, subject }) => kind === "credential" && subject === credential.said));
    });

    test("should report an issuance without its credential", async () => {
      const { issuer, registry, credential } = issued();

      const result = await verify(encode([issuer, registry, ...credential.messages.slice(1)]));

      assert.equal(result.credentials.size, 0);
      assert.match(result.problems[0].detail, /The credential is not in the input/);
    });

    test("should report a credential without its issuance", async () => {
      const { issuer, registry, credential } = issued();

      const result = await verify(encode([issuer, registry, credential.acdc]));

      assert.equal(result.credentials.size, 0);
      assert.match(result.problems[0].detail, /Its issuance is not in the input/);
    });

    test("should report a credential in a registry that it does not know", async () => {
      const { issuer, credential } = issued();

      const result = await verify(encode([issuer, credential]));

      assert.equal(result.credentials.size, 0);
      assert.match(result.problems[0].detail, /Registry .* is not known/);
    });

    test("should refer to the issuer of a registry that it does not know", async () => {
      const { issuer, registry } = issued();

      const result = await verify(encode([registry]));

      assert.equal(result.registries.size, 0);
      assert.ok(result.referenced.includes(issuer.id));
    });
  });

  describe("routed messages", () => {
    test("should give a message signed by a log that it knows", async () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { role: "mailbox" } });

      const result = await verify(encode([reply.sign(first)]), [alice]);

      assert.deepEqual(result.problems, []);
      assert.equal(result.messages[0].sender, alice.id);
    });

    test("should report a message from a sender that it does not know, and refer to it", async () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { role: "mailbox" } });

      const result = await verify(encode([reply.sign(first)]));

      assert.equal(result.messages.length, 0);
      assert.match(result.problems[0].detail, /is not known/);
      assert.ok(result.referenced.includes(alice.id));
    });

    test("should report a message with a signature by another key", async () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const [message] = await Array.fromAsync(parse(encode([reply.message])));
      const other = createIdentifier();

      const result = await verify(encode([message]), [other]);

      assert.equal(result.messages.length, 0);
      assert.equal(result.problems.length, 1);
    });

    test("should give only the messages that are new", async () => {
      const alice = createIdentifier();
      const reply = alice.reply({ route: "/end/role/add", data: { role: "mailbox" } });
      const earlier = await verify(encode([reply.sign(first)]), [alice]);

      const result = await verify([], earlier);

      assert.equal(result.messages.length, 0);
    });
  });

  describe("input", () => {
    test("should read an ArrayBuffer", async () => {
      const alice = createIdentifier();
      const bytes = encode(alice.messages);

      const result = await verify(new Uint8Array(bytes).buffer);

      assert.deepEqual(result.problems, []);
      assert.ok(result.identifiers.has(alice.id));
    });

    test("should read a ReadableStream that cannot be iterated", async () => {
      const alice = createIdentifier();
      const bytes = encode(alice.messages);
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(bytes.subarray(0, 50));
          controller.enqueue(bytes.subarray(50));
          controller.close();
        },
      });
      Object.defineProperty(stream, Symbol.asyncIterator, { value: undefined });

      const result = await verify(stream);

      assert.deepEqual(result.problems, []);
      assert.ok(result.identifiers.has(alice.id));
    });

    test("should throw on an object that is not something to verify", async () => {
      await assert.rejects(verify([{} as KeyEventMessage]), TypeError);
    });

    test("should throw on a Response, which is not its body", async () => {
      const response = new Response("{}");

      await assert.rejects(verify(response as unknown as string), TypeError);
    });

    test("should throw on a number", async () => {
      await assert.rejects(verify(42 as unknown as string), TypeError);
    });

    test("should throw on a stream in a list", async () => {
      const stream = encode([createIdentifier()]);

      await assert.rejects(verify([stream as unknown as KeyEventMessage]), /A stream goes by itself/);
    });

    test("should throw on a result as the input, or in a list", async () => {
      const result = await verify(encode([createIdentifier()]));

      await assert.rejects(verify(result as unknown as string), TypeError);
      await assert.rejects(verify([result as unknown as KeyEventMessage]), TypeError);
    });

    test("should throw on a stream or messages as what is known", async () => {
      const alice = createIdentifier();
      const stream = encode([alice]);

      await assert.rejects(verify([], stream as unknown as Verification), TypeError);
      await assert.rejects(verify([], alice.messages as unknown as Identifier[]), TypeError);
    });

    test("should throw on null as what is known, which is not the same as nothing", async () => {
      await assert.rejects(verify([], null as unknown as Verification), TypeError);
    });

    test("should throw on a result with a registry that keri did not make", async () => {
      const registry = { id: "Eregistry", issuer: "Eissuer", messages: [] } as unknown as Registry;
      const result: Verification = {
        identifiers: new Map(),
        pending: new Map(),
        registries: new Map([[registry.id, registry]]),
        credentials: new Map(),
        messages: [],
        referenced: [],
        changed: new Set(),
        problems: [],
      };

      await assert.rejects(verify([], result), TypeError);
    });

    test("should report a key event that is not well formed", async () => {
      const [inception] = createIdentifier().messages;
      const stream = new TextDecoder().decode(encode([inception])).replace('"kt":"1"', '"kt":"x"');

      const result = await verify(stream);

      assert.equal(result.problems[0].kind, "malformed");
      assert.equal(result.problems[0].subject, inception.body.d);
    });

    test("should report an exchange that is not well formed", async () => {
      const { p: _, ...exn } = bodies().exn;

      const { problems } = await verify(serialize(exn));

      assert.deepEqual(problems, [
        { kind: "malformed", subject: exn.d, detail: "Missing field p, the SAID of the prior message" },
      ]);
    });

    test("should report a reply that is not well formed", async () => {
      const { a: _, ...rpy } = bodies().rpy;

      const { problems } = await verify(serialize(rpy));

      assert.deepEqual(problems, [{ kind: "malformed", subject: rpy.d, detail: "Missing field a, the attributes" }]);
    });

    test("should report a query that is not well formed", async () => {
      const { q: _, ...qry } = bodies().qry;

      const { problems } = await verify(serialize(qry));

      assert.deepEqual(problems, [{ kind: "malformed", subject: qry.d, detail: "Missing field q, the query" }]);
    });

    test("should report a receipt that is not well formed", async () => {
      const { d: _, ...rct } = bodies().rct;

      const { problems } = await verify(serialize(rct));

      assert.deepEqual(problems, [
        { kind: "malformed", subject: null, detail: "Missing field d, the SAID of the receipted event" },
      ]);
    });

    test("should not report a message of a type that no version has", async () => {
      const { problems } = await verify(serialize({ ...bodies().rpy, t: "new" }));

      assert.deepEqual(problems, []);
    });

    test("should report a message written by hand whose bytes are not one", async () => {
      const message = { kind: "exchange", raw: new Uint8Array([1]) } as unknown as KeyEventMessage;

      const result = await verify([message]);

      assert.equal(result.problems[0].kind, "malformed");
      assert.equal(result.problems[0].subject, null);
    });

    test("should report a stream that cannot be read", async () => {
      const result = await verify('{"v":"KERI10JSON0000ff_"');

      assert.match(result.problems[0].detail, /cannot be read/);
    });
  });
});
