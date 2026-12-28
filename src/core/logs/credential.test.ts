import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { generateKeyPair } from "../keys/main.ts";
import {
  createIssuance,
  createRegistryInception,
  createRevocation,
  encode,
  type RegistryMessage,
} from "../messages/main.ts";
import { copyCredential, loadCredential, loadRevocation } from "./credential.ts";
import { Identifier } from "./identifier.ts";
import { getLog } from "./key-event-log.ts";
import { verify } from "./verify.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const key = generateKeyPair();
const next = generateKeyPair();

function createIssuer(version: 1 | 2 = 1): Identifier {
  return Identifier.from(Identifier.incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
}

function incepted() {
  const acme = createIssuer();
  const registry = acme.commit(acme.createRegistry().sign(key));
  return { acme, registry };
}

function issued(claims: Record<string, unknown> = {}) {
  const { acme, registry } = incepted();
  const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims }).sign(key);
  return { acme, registry, credential: acme.commit(issuance) };
}

describe(basename(import.meta.url), () => {
  describe("issue", () => {
    test("should issue and revoke, in messages that verify", async () => {
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });

      const credential = acme.commit(issuance.sign(key));

      assert.equal(credential.said, issuance.acdc.body.d);
      assert.equal(credential.status, "issued");
      assert.equal(credential.issuee, HOLDER);
      assert.deepEqual(credential.anchor, acme.messages[2]);
      const before = await verify(encode([acme, registry, credential]));
      assert.deepEqual(before.problems, []);
      assert.equal(before.credentials.get(credential.said)?.status, "issued");

      const revoked = acme.commit(acme.revoke(credential).sign(key));

      assert.equal(revoked, credential);
      assert.equal(credential.status, "revoked");
      const after = await verify(encode([acme, registry, credential]));
      assert.deepEqual(after.problems, []);
      assert.equal(after.credentials.get(credential.said)?.status, "revoked");
    });

    test("should give the ACDC, before and after it is anchored", () => {
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });

      const credential = acme.commit(issuance.sign(key));

      const { d, i, ri, s } = issuance.acdc.body;
      assert.deepEqual({ d, i, ri, s }, { d: credential.said, i: acme.id, ri: registry.id, s: SCHEMA });
      assert.deepEqual(credential.acdc.raw, issuance.acdc.raw);
      assert.equal(credential.acdc, credential.messages[0]);
    });

    test("should not have the credential in its messages, which go to witnesses", () => {
      const { acme, registry } = incepted();

      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: { LEI: "secret" } });

      assert.ok(issuance.messages.every(({ kind }) => kind === "key-event"));
      assert.doesNotMatch(new TextDecoder().decode(encode([issuance])), /secret/);
    });

    test("should verify when the issuance was stored before it was committed", async () => {
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {} }).sign(key);

      const result = await verify(encode([issuance, issuance.acdc, issuance.iss, registry]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(issuance.acdc.body.d)?.status, "issued");
    });

    test("should verify as revoked when the revocation was stored before it was committed", async () => {
      const { acme, registry, credential } = issued();
      const revocation = acme.revoke(credential).sign(key);

      const result = await verify(encode([revocation, registry, credential, revocation.rev]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
    });

    test("should give the credential and its issuance the same time", () => {
      const { acme, registry } = incepted();
      const timestamp = new Date("2026-01-01T00:00:00.000Z");

      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {}, timestamp });
      const credential = acme.commit(issuance.sign(key));

      assert.deepEqual(credential.timestamp, timestamp);
      assert.deepEqual(credential.issuedAt, timestamp);
    });

    test("should give them the same time when none is given", () => {
      const { credential } = issued();

      assert.deepEqual(credential.timestamp, credential.issuedAt);
    });

    test("should make the same issuance from the same arguments, for the members of a group", () => {
      const { acme, registry } = incepted();
      const same = {
        registry: registry.id,
        schema: SCHEMA,
        claims: {},
        timestamp: new Date("2026-01-01T00:00:00.000Z"),
      };

      assert.equal(acme.issue(same).said, acme.issue(same).said);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const { acme, registry, credential } = issued(claims);

      const result = await verify(encode([acme, registry, credential]));

      assert.deepEqual(result.credentials.get(credential.said)?.claims, claims);
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const { acme, registry } = incepted();
      const same = {
        registry: registry.id,
        schema: SCHEMA,
        claims: {},
        timestamp: new Date("2026-01-01T00:00:00.000Z"),
      };
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: SCHEMA, s: SCHEMA } };

      const plain = acme.issue({ ...same, rules, edges });
      const given = acme.issue({ ...same, rules: { d: SCHEMA, ...rules }, edges: { d: SCHEMA, ...edges } });

      assert.equal(given.acdc.body.d, plain.acdc.body.d);
    });

    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const { acme, registry } = incepted();
      const claims = { revenue: { "2024": 1 } };

      assert.throws(
        () => acme.issue({ registry: registry.id, schema: SCHEMA, claims }),
        /claims\.revenue has the key "2024"/,
      );
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const { acme, registry } = incepted();
      const rules = { terms: [{ "1": "" }] };

      assert.throws(
        () => acme.issue({ registry: registry.id, schema: SCHEMA, claims: {}, rules }),
        /rules\.terms\.0 has the key "1"/,
      );
    });

    test("should throw on an edge that is named a whole number", () => {
      const { acme, registry } = incepted();

      assert.throws(
        () => acme.issue({ registry: registry.id, schema: SCHEMA, claims: {}, edges: { "0": {} } }),
        /edges has the key "0"/,
      );
    });

    test("should throw on a claim with the name of a field of the attribute section", () => {
      const { acme, registry } = incepted();

      assert.throws(
        () => acme.issue({ registry: registry.id, schema: SCHEMA, claims: { dt: "2026-01-01" } }),
        /"dt" is not a claim/,
      );
    });

    test("should throw on a registry that is not anchored", () => {
      const acme = createIssuer();
      const { vcp } = acme.createRegistry();

      assert.throws(
        () => acme.issue({ registry: vcp.body.i, schema: SCHEMA, claims: {} }),
        /has not anchored registry/,
      );
    });

    test("should throw on the registry itself, instead of its id", () => {
      const { acme, registry } = incepted();

      assert.throws(
        // @ts-expect-error It takes the id
        () => acme.issue({ registry, schema: SCHEMA, claims: {} }),
        /The registry is not a string/,
      );
    });

    test("should throw on an issuer in version 2", async () => {
      const zoe = createIssuer(2);
      const vcp = createRegistryInception({ issuer: zoe.id });
      const { i, d } = vcp.body;
      zoe.commit(zoe.interact([{ kind: "event", id: i, sequence: 0, digest: d }]).sign(key));

      assert.throws(() => zoe.issue({ registry: i, schema: SCHEMA, claims: {} }), /version 2/);
    });
  });

  describe("commit of an issuance", () => {
    test("should throw while it is not signed, and change nothing", () => {
      const { acme, registry } = incepted();

      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(() => acme.commit(issuance), /needs a signature/);
      assert.equal(acme.state.sequence, 1);
    });

    test("should throw when another event was committed first", () => {
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {} }).sign(key);
      acme.commit(acme.interact([]).sign(key));

      assert.throws(() => acme.commit(issuance), /disagrees with/);
    });

    test("should throw when the credential has been revoked since", () => {
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {} }).sign(key);
      acme.commit(acme.revoke(acme.commit(issuance)).sign(key));

      assert.throws(() => acme.commit(issuance), /is revoked already/);
    });
  });

  describe("revoke", () => {
    test("should say when it was issued and when it was revoked", async () => {
      const [issuedAt, revokedAt] = [new Date("2026-01-01T00:00:00.000Z"), new Date("2026-02-01T00:00:00.000Z")];
      const { acme, registry } = incepted();
      const issuance = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {}, timestamp: issuedAt });
      const credential = acme.commit(issuance.sign(key));
      assert.deepEqual(credential.issuedAt, issuedAt);
      assert.equal(credential.revokedAt, null);

      acme.commit(acme.revoke(credential, { timestamp: revokedAt }).sign(key));

      const { credentials } = await verify(encode([acme, registry, credential]));
      assert.deepEqual(credentials.get(credential.said)?.issuedAt, issuedAt);
      assert.deepEqual(credentials.get(credential.said)?.revokedAt, revokedAt);
    });

    test("should throw when it is revoked already", () => {
      const { acme, credential } = issued();
      acme.commit(acme.revoke(credential).sign(key));

      assert.throws(() => acme.revoke(credential), /is revoked already/);
    });

    test("should throw when it is revoked already, also with a copy that does not say so", () => {
      const { acme, credential } = issued();
      const copy = copyCredential(credential);
      acme.commit(acme.revoke(credential).sign(key));

      assert.equal(copy.status, "issued");
      assert.throws(() => acme.revoke(copy), /is revoked already/);
    });

    test("should throw on a credential from another issuer", () => {
      const { credential } = issued();
      const other = Identifier.from(
        Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }).sign(key),
      );

      assert.throws(() => other.revoke(credential), /The issuer is/);
    });

    test("should throw on an object that keri did not make", () => {
      const { acme, credential } = issued();

      assert.throws(() => acme.revoke({ ...credential } as typeof credential), /Not a credential made by keri/);
    });
  });

  describe("commit of a revocation", () => {
    test("should change nothing when it is committed again", () => {
      const { acme, credential } = issued();
      const revocation = acme.revoke(credential).sign(key);
      acme.commit(revocation);
      const messages = credential.messages;

      acme.commit(revocation);

      assert.deepEqual(credential.messages, messages);
    });

    test("should change neither the log nor the credential when it is not signed", () => {
      const { acme, credential } = issued();

      assert.throws(() => acme.commit(acme.revoke(credential)), /needs a signature/);
      assert.equal(credential.status, "issued");
      assert.equal(acme.state.sequence, 2);
    });

    test("should throw on another revocation than the one that is there", () => {
      const { acme, credential } = issued();
      const one = acme.revoke(credential, { timestamp: new Date("2026-01-01T00:00:00.000Z") }).sign(key);
      const other = acme.revoke(credential, { timestamp: new Date("2026-02-01T00:00:00.000Z") }).sign(key);
      acme.commit(one);

      assert.throws(() => acme.commit(other), /disagrees with/);
      assert.deepEqual(credential.revokedAt, new Date("2026-01-01T00:00:00.000Z"));
    });
  });

  describe("loadCredential", () => {
    test("should throw on the log of someone else than the issuer", () => {
      const { credential } = issued();
      const iss = credential.messages[1] as RegistryMessage;

      assert.throws(() => loadCredential(credential.acdc, iss, getLog(createIssuer(2))), /The issuer is/);
    });

    test("should throw on a log that has not anchored the issuance", () => {
      const { acme, registry } = incepted();
      const { acdc, iss } = acme.issue({ registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(() => loadCredential(acdc, iss, getLog(acme)), /has not anchored/);
    });

    test("should throw on the issuance of another credential", () => {
      const { acme, registry, credential } = issued();
      const iss = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadCredential(credential.acdc, iss, getLog(acme)), /is not the issuance of/);
    });

    test("should throw on an issuance in another registry", () => {
      const { acme, credential } = issued();
      const iss = createIssuance({ credential: credential.said, registry: SCHEMA });

      assert.throws(() => loadCredential(credential.acdc, iss, getLog(acme)), /is not the issuance of/);
    });
  });

  describe("copyCredential", () => {
    test("should not see what is committed to the other one later", () => {
      const { acme, credential } = issued();
      const copy = copyCredential(credential);

      acme.commit(acme.revoke(credential).sign(key));

      assert.equal(copy.status, "issued");
      assert.equal(copyCredential(credential).status, "revoked");
    });
  });

  describe("loadRevocation", () => {
    test("should throw on the revocation of another credential", () => {
      const { acme, credential } = issued();
      const other = issued({ LEI: "2" });
      const { rev } = other.acme.revoke(other.credential);

      assert.throws(() => loadRevocation(credential, rev, getLog(acme)), /is not the revocation of/);
    });

    test("should throw on a revocation that follows another issuance", () => {
      const { acme, registry, credential } = issued();
      const rev = createRevocation({ credential: credential.said, registry: registry.id, issuance: SCHEMA });

      assert.throws(() => loadRevocation(credential, rev, getLog(acme)), /is not the revocation of/);
    });

    test("should throw on a revocation that is not anchored", () => {
      const { acme, credential } = issued();
      const { rev } = acme.revoke(credential);

      assert.throws(() => loadRevocation(credential, rev, getLog(acme)), /has not anchored/);
    });
  });
});
