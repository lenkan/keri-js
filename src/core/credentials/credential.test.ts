import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Identifier, type PendingEvent, type Seal } from "../identifiers/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { verify } from "../main.ts";
import { encode, type RegistryMessage } from "../messages/main.ts";
import { Credential, copyCredential, loadCredential, loadRevocation } from "./credential.ts";
import { createIssuance, createRevocation } from "./issuance-event.ts";
import { Registry } from "./registry.ts";
import { createRegistryInception } from "./registry-event.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const key = generateKeyPair();
const next = generateKeyPair();

function sign(event: PendingEvent): Identifier {
  return Identifier.from(event.sign(key));
}

function createIssuer(version: 1 | 2 = 1): Identifier {
  return sign(Identifier.incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }));
}

function anchor(issuer: Identifier, event: Seal | { seal: Seal }): Identifier {
  return sign(issuer.interact([event]));
}

function incepted() {
  const vcp = Registry.incept(createIssuer());
  const issuer = anchor(createIssuer(), vcp);
  return { issuer, registry: Registry.from(vcp, issuer) };
}

function issued(claims: Record<string, unknown> = {}) {
  const { issuer: before, registry } = incepted();
  const iss = Credential.issue({ issuer: before.id, registry: registry.id, schema: SCHEMA, claims });
  const issuer = anchor(before, iss);
  return { issuer, registry, credential: Credential.from(iss, issuer) };
}

/** The arguments of `issue` that the tests do not vary */
function args() {
  const { issuer, registry } = incepted();
  return { issuer: issuer.id, registry: registry.id, schema: SCHEMA, claims: {} };
}

describe(basename(import.meta.url), () => {
  describe("issue", () => {
    test("should issue and revoke, in messages that verify", async () => {
      const { issuer: before, registry } = incepted();
      const iss = Credential.issue({
        issuer: before.id,
        registry: registry.id,
        schema: SCHEMA,
        issuee: HOLDER,
        claims: { LEI: "1" },
      });
      const issuer = anchor(before, iss);
      const credential = Credential.from(iss, issuer);

      assert.equal(credential.said, iss.said);
      assert.equal(credential.status, "issued");
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.anchor, issuer.messages[2]);

      const issued = await verify(encode([issuer, registry, credential]));
      assert.deepEqual(issued.problems, []);
      assert.equal(issued.credentials.get(credential.said)?.status, "issued");

      const rev = credential.revoke();
      const later = anchor(issuer, rev);
      credential.commit(rev, later);

      assert.equal(credential.status, "revoked");
      assert.equal(credential.acdc, credential.messages[0]);
      const report = await verify(encode([later, registry, credential]));
      assert.deepEqual(report.problems, []);
      assert.equal(report.credentials.get(credential.said)?.status, "revoked");
    });

    test("should give the ACDC, before and after it is anchored", () => {
      const { issuer, registry } = incepted();
      const iss = Credential.issue({
        issuer: issuer.id,
        registry: registry.id,
        schema: SCHEMA,
        issuee: HOLDER,
        claims: { LEI: "1" },
      });
      const credential = Credential.from(iss, anchor(issuer, iss));

      const { d, i, ri, s } = iss.acdc.body;
      assert.deepEqual({ d, i, ri, s }, { d: iss.said, i: issuer.id, ri: registry.id, s: SCHEMA });
      assert.deepEqual(credential.acdc.raw, iss.acdc.raw);
      assert.equal(credential.acdc, credential.messages[0]);
    });

    test("should verify when the iss was stored before it was anchored", async () => {
      const { issuer: before, registry } = incepted();
      const iss = Credential.issue({ issuer: before.id, registry: registry.id, schema: SCHEMA, claims: {} });
      const stored = encode([iss]);

      const result = await verify(new Uint8Array([...stored, ...encode([anchor(before, iss), registry])]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(iss.said)?.status, "issued");
    });

    test("should verify as revoked when the rev was stored before it was anchored", async () => {
      const { issuer, registry, credential } = issued();
      const rev = credential.revoke();
      const stored = encode([rev]);

      const result = await verify(new Uint8Array([...stored, ...encode([anchor(issuer, rev), registry])]));

      assert.deepEqual(result.problems, []);
      assert.equal(result.credentials.get(credential.said)?.status, "revoked");
    });

    test("should be anchored by an issuer in version 2, in a registry that was received", async () => {
      const vcp = createRegistryInception({ issuer: createIssuer(2).id });
      const { i, d } = vcp.body;
      const before = anchor(createIssuer(2), { kind: "event", id: i, sequence: 0, digest: d });
      const registry = (await verify(encode([before, vcp]))).registries.get(i);
      assert.ok(registry);

      const iss = Credential.issue({ issuer: before.id, registry: registry.id, schema: SCHEMA, claims: {} });
      const issuer = anchor(before, iss);
      const credential = Credential.from(iss, issuer);

      const report = await verify(encode([issuer, registry, credential]));
      assert.deepEqual(report.problems, []);
      assert.equal(report.credentials.get(credential.said)?.status, "issued");
    });

    test("should give the credential and its issuance the same time", () => {
      const { issuer, registry } = incepted();
      const timestamp = new Date("2026-01-01T00:00:00.000Z");

      const iss = Credential.issue({ issuer: issuer.id, registry: registry.id, schema: SCHEMA, claims: {}, timestamp });
      const credential = Credential.from(iss, anchor(issuer, iss));

      assert.deepEqual(credential.timestamp, timestamp);
      assert.deepEqual(credential.issuedAt, timestamp);
    });

    test("should give them the same time when none is given", () => {
      const { credential } = issued();

      assert.deepEqual(credential.timestamp, credential.issuedAt);
    });

    test("should make the same issuance from the same arguments, for the members of a group", () => {
      const same = { ...args(), timestamp: new Date("2026-01-01T00:00:00.000Z") };

      assert.deepEqual(Credential.issue(same).seal, Credential.issue(same).seal);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const { issuer, registry, credential } = issued(claims);

      const result = await verify(encode([issuer, registry, credential]));

      assert.deepEqual(result.credentials.get(credential.said)?.claims, claims);
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const same = { ...args(), timestamp: new Date("2026-01-01T00:00:00.000Z") };
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: SCHEMA, s: SCHEMA } };

      const plain = Credential.issue({ ...same, rules, edges });
      const given = Credential.issue({ ...same, rules: { d: SCHEMA, ...rules }, edges: { d: SCHEMA, ...edges } });

      assert.equal(given.said, plain.said);
    });

    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const claims = { revenue: { "2024": 1 } };

      assert.throws(() => Credential.issue({ ...args(), claims }), /claims\.revenue has the key "2024"/);
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const rules = { terms: [{ "1": "" }] };

      assert.throws(() => Credential.issue({ ...args(), rules }), /rules\.terms\.0 has the key "1"/);
    });

    test("should throw on an edge that is named a whole number", () => {
      const edges = { "0": {} };

      assert.throws(() => Credential.issue({ ...args(), edges }), /edges has the key "0"/);
    });

    test("should throw on a claim with the name of a field of the attribute section", () => {
      const claims = { dt: "2026-01-01" };

      assert.throws(() => Credential.issue({ ...args(), claims }), /"dt" is not a claim/);
    });
  });

  describe("from", () => {
    test("should throw on a log that has not anchored the issuance", () => {
      const { issuer, registry } = incepted();
      const iss = Credential.issue({ issuer: issuer.id, registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(() => Credential.from(iss, issuer), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const { registry } = incepted();
      const other = createIssuer(2);
      const iss = Credential.issue({ issuer: other.id, registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(() => Credential.from(iss, anchor(createIssuer(), iss)), /The issuer is/);
    });

    test("should throw when the issuer has not anchored the registry", () => {
      const before = createIssuer();
      const iss = Credential.issue({ issuer: before.id, registry: SCHEMA, schema: SCHEMA, claims: {} });

      assert.throws(() => Credential.from(iss, anchor(before, iss)), /has not anchored registry/);
    });

    test("should throw from the constructor too, which JavaScript can call", () => {
      const before = createIssuer();
      const iss = Credential.issue({ issuer: before.id, registry: SCHEMA, schema: SCHEMA, claims: {} });

      assert.throws(
        // @ts-expect-error The constructor is private
        () => new Credential(iss, anchor(before, iss)),
        /has not anchored registry/,
      );
    });

    test("should throw on a pending revocation", () => {
      const { issuer, credential } = issued();
      const rev = credential.revoke();

      assert.throws(
        // @ts-expect-error A revocation has no ACDC
        () => Credential.from(rev, anchor(issuer, rev)),
        /Not a pending credential made by keri/,
      );
    });
  });

  describe("revoke", () => {
    test("should say when it was issued and when it was revoked", async () => {
      const [issuedAt, revokedAt] = [new Date("2026-01-01T00:00:00.000Z"), new Date("2026-02-01T00:00:00.000Z")];
      const { issuer: before, registry } = incepted();
      const iss = Credential.issue({
        issuer: before.id,
        registry: registry.id,
        schema: SCHEMA,
        claims: {},
        timestamp: issuedAt,
      });
      const afterIssue = anchor(before, iss);
      const credential = Credential.from(iss, afterIssue);
      assert.deepEqual(credential.issuedAt, issuedAt);
      assert.equal(credential.revokedAt, null);

      const rev = credential.revoke({ timestamp: revokedAt });
      const afterRevoke = anchor(afterIssue, rev);
      credential.commit(rev, afterRevoke);

      const { credentials } = await verify(encode([afterRevoke, registry, credential]));
      assert.deepEqual(credentials.get(credential.said)?.issuedAt, issuedAt);
      assert.deepEqual(credentials.get(credential.said)?.revokedAt, revokedAt);
    });
  });

  describe("commit", () => {
    function revocation() {
      const { issuer, credential } = issued();
      const rev = credential.revoke();
      return { credential, rev, issuer: anchor(issuer, rev) };
    }

    test("should revoke the credential", () => {
      const { credential, rev, issuer } = revocation();

      credential.commit(rev, issuer);

      assert.equal(credential.status, "revoked");
      assert.equal(credential.messages.length, 3);
    });

    test("should change nothing when a revocation is committed again", () => {
      const { credential, rev, issuer } = revocation();
      credential.commit(rev, issuer);
      const messages = credential.messages;

      credential.commit(rev, issuer);

      assert.deepEqual(credential.messages, messages);
    });

    test("should throw on a revocation that is not anchored, and change nothing", () => {
      const { issuer, credential } = issued();

      assert.throws(() => credential.commit(credential.revoke(), issuer), /has not anchored/);
      assert.equal(credential.status, "issued");
    });

    test("should throw on a pending credential", () => {
      const { issuer, registry, credential } = issued();
      const iss = Credential.issue({ issuer: issuer.id, registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(() => credential.commit(iss, anchor(issuer, iss)), /Not a pending revocation made by keri/);
    });

    test("should throw on the revocation of another credential", () => {
      const { credential } = issued({ LEI: "2" });
      const other = revocation();

      assert.throws(() => credential.commit(other.rev, other.issuer), /It is of|The issuer is/);
    });

    test("should throw on another revocation than the one that is there", () => {
      const { issuer, credential } = issued();
      const one = credential.revoke({ timestamp: new Date("2026-01-01T00:00:00.000Z") });
      const other = credential.revoke({ timestamp: new Date("2026-02-01T00:00:00.000Z") });
      credential.commit(one, anchor(issuer, one));

      assert.throws(() => credential.commit(other, anchor(issuer, other)), /disagrees with/);
    });

    test("should throw on revoke when it is revoked already", () => {
      const { credential, rev, issuer } = revocation();
      credential.commit(rev, issuer);

      assert.throws(() => credential.revoke(), /is revoked already/);
    });
  });

  describe("loadCredential", () => {
    test("should throw on a credential of another registry", () => {
      const { issuer, credential } = issued();
      const { registry } = incepted();
      const iss = credential.messages[1] as RegistryMessage;

      assert.throws(() => loadCredential(credential.acdc, iss, registry, issuer), /It is not issued in registry/);
    });

    test("should throw on the issuance of another credential", () => {
      const { issuer, registry, credential } = issued();
      const iss = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadCredential(credential.acdc, iss, registry, issuer), /is not the issuance of/);
    });

    test("should throw on an issuance in another registry", () => {
      const { issuer, registry, credential } = issued();
      const iss = createIssuance({ credential: credential.said, registry: SCHEMA });

      assert.throws(() => loadCredential(credential.acdc, iss, registry, issuer), /is not the issuance of/);
    });
  });

  describe("copyCredential", () => {
    test("should not see what is committed to the other one later", () => {
      const { issuer, credential } = issued();
      const copy = copyCredential(credential);
      const rev = credential.revoke();

      credential.commit(rev, anchor(issuer, rev));

      assert.equal(copy.status, "issued");
      assert.equal(copyCredential(credential).status, "revoked");
    });
  });

  describe("loadRevocation", () => {
    test("should throw on the revocation of another credential", () => {
      const { issuer, credential } = issued();
      const other = issued({ LEI: "2" }).credential.revoke().messages.at(-1) as RegistryMessage;

      assert.throws(() => loadRevocation(credential, other, issuer), /is not the revocation of/);
    });

    test("should throw on a revocation that follows another issuance", () => {
      const { issuer, registry, credential } = issued();
      const rev = createRevocation({ credential: credential.said, registry: registry.id, issuance: SCHEMA });

      assert.throws(() => loadRevocation(credential, rev, issuer), /is not the revocation of/);
    });
  });
});
