import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Identifier, incept, type PendingEvent, type Seal } from "../identifiers/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { verify } from "../main.ts";
import { type CredentialMessage, encode, type RegistryMessage } from "../messages/main.ts";
import { copyIssuance, Issuance, issue, loadIssuance, loadRevocation } from "./issuance.ts";
import { createIssuance, createRevocation } from "./issuance-event.ts";
import { createRegistry, Registry } from "./registry.ts";
import { createRegistryInception } from "./registry-event.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const key = generateKeyPair();
const next = generateKeyPair();

function sign(event: PendingEvent): Identifier {
  return Identifier.from(event.sign(key));
}

function createIssuer(version: 1 | 2 = 1): Identifier {
  return sign(incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }));
}

function anchor(issuer: Identifier, seal: Seal): Identifier {
  return sign(issuer.interact([seal]));
}

function issued(claims: Record<string, unknown> = {}) {
  let issuer = createIssuer();
  const creating = createRegistry(issuer);
  issuer = anchor(issuer, creating.seal);
  const registry = Registry.from(creating.anchor(issuer));
  const issuing = issue({ registry, schema: SCHEMA, claims });
  issuer = anchor(issuer, issuing.seal);
  return { issuer, registry, issuance: Issuance.from(issuing.anchor(issuer)) };
}

describe(basename(import.meta.url), () => {
  describe("issue", () => {
    test("should issue and revoke, in messages that verify", async () => {
      let issuer = createIssuer();
      const creating = createRegistry(issuer);
      issuer = anchor(issuer, creating.seal);
      const registry = Registry.from(creating.anchor(issuer));

      const issuing = issue({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });
      const { credential } = issuing;
      issuer = anchor(issuer, issuing.seal);
      const issuance = Issuance.from(issuing.anchor(issuer));

      assert.equal(issuance.status, "issued");
      assert.equal(issuance.anchor, issuer.messages[2]);

      const issued = await verify([encode([issuer, registry, issuance])]);
      assert.deepEqual(issued.problems, []);
      assert.equal(issued.issuances.get(credential.said)?.status, "issued");

      const revoking = issuance.revoke();
      issuer = anchor(issuer, revoking.seal);
      const revoked = Issuance.from(revoking.anchor(issuer));

      assert.equal(revoked.status, "revoked");
      const report = await verify([encode([issuer, registry, revoked])]);
      assert.deepEqual(report.problems, []);
      assert.equal(report.issuances.get(credential.said)?.status, "revoked");
    });

    test("should be anchored by an issuer in version 2, in a registry that was received", async () => {
      const inception = createRegistryInception({ issuer: createIssuer(2).id });
      const { i, d } = inception.body;
      let issuer = anchor(createIssuer(2), { kind: "event", id: i, sequence: 0, digest: d });
      const registry = (await verify([encode([issuer, inception])])).registries.get(i);
      assert.ok(registry);

      const issuing = issue({ registry, schema: SCHEMA, claims: { LEI: "1" } });
      issuer = anchor(issuer, issuing.seal);
      const issuance = Issuance.from(issuing.anchor(issuer));

      const report = await verify([encode([issuer, registry, issuance])]);
      assert.deepEqual(report.problems, []);
      assert.equal(report.issuances.get(issuing.credential.said)?.status, "issued");
    });

    test("should give the credential and its issuance the same time", () => {
      const { issuer, registry } = issued();
      const timestamp = new Date("2026-01-01T00:00:00.000Z");

      const issuing = issue({ registry, schema: SCHEMA, claims: {}, timestamp });
      const issuance = Issuance.from(issuing.anchor(anchor(issuer, issuing.seal)));

      assert.deepEqual(issuance.credential.timestamp, timestamp);
      assert.deepEqual(issuance.issuedAt, timestamp);
    });

    test("should give them the same time when none is given", () => {
      const { issuance } = issued();

      assert.deepEqual(issuance.credential.timestamp, issuance.issuedAt);
    });

    test("should make the same issuance from the same arguments, for the members of a group", () => {
      const { registry } = issued();
      const args = { registry, schema: SCHEMA, claims: { LEI: "1" }, timestamp: new Date("2026-01-01T00:00:00.000Z") };

      assert.deepEqual(issue(args).seal, issue(args).seal);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const { issuer, registry, issuance } = issued(claims);

      const result = await verify([encode([issuer, registry, issuance])]);

      assert.deepEqual(result.issuances.get(issuance.credential.said)?.credential.claims, claims);
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const { registry } = issued();
      const args = { registry, schema: SCHEMA, claims: {}, timestamp: new Date("2026-01-01T00:00:00.000Z") };
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: SCHEMA, s: SCHEMA } };

      const plain = issue({ ...args, rules, edges });
      const given = issue({ ...args, rules: { d: SCHEMA, ...rules }, edges: { d: SCHEMA, ...edges } });

      assert.equal(given.credential.said, plain.credential.said);
    });

    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const { registry } = issued();
      const claims = { revenue: { "2024": 1 } };

      assert.throws(() => issue({ registry, schema: SCHEMA, claims }), /claims\.revenue has the key "2024"/);
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const { registry } = issued();
      const rules = { terms: [{ "1": "" }] };

      assert.throws(() => issue({ registry, schema: SCHEMA, claims: {}, rules }), /rules\.terms\.0 has the key "1"/);
    });

    test("should throw on an edge that is named a whole number", () => {
      const { registry } = issued();
      const edges = { "0": {} };

      assert.throws(() => issue({ registry, schema: SCHEMA, claims: {}, edges }), /edges has the key "0"/);
    });

    test("should throw on a claim with the name of a field of the attribute section", () => {
      const { registry } = issued();

      assert.throws(() => issue({ registry, schema: SCHEMA, claims: { dt: "2026-01-01" } }), /"dt" is not a claim/);
    });

    test("should throw on a registry that keri did not make", () => {
      const { registry } = issued();
      const copy = { ...registry } as Registry;

      assert.throws(() => issue({ registry: copy, schema: SCHEMA, claims: {} }), /Not a registry made by keri/);
    });
  });

  describe("revoke", () => {
    test("should say when it was issued and when it was revoked", async () => {
      const [issuedAt, revokedAt] = [new Date("2026-01-01T00:00:00.000Z"), new Date("2026-02-01T00:00:00.000Z")];
      const { registry, issuer } = issued();

      const issuing = issue({ registry, schema: SCHEMA, claims: { LEI: "1" }, timestamp: issuedAt });
      const { credential } = issuing;
      const afterIssue = anchor(issuer, issuing.seal);
      const issuance = Issuance.from(issuing.anchor(afterIssue));
      assert.deepEqual(issuance.issuedAt, issuedAt);
      assert.equal(issuance.revokedAt, null);

      const revoking = issuance.revoke({ timestamp: revokedAt });
      const afterRevoke = anchor(afterIssue, revoking.seal);
      const { issuances } = await verify([
        encode([afterRevoke, registry, Issuance.from(revoking.anchor(afterRevoke))]),
      ]);
      assert.deepEqual(issuances.get(credential.said)?.issuedAt, issuedAt);
      assert.deepEqual(issuances.get(credential.said)?.revokedAt, revokedAt);
    });

    test("should throw on an issuance that was made from a revocation", () => {
      const { issuer, issuance } = issued();
      const revoking = issuance.revoke();

      const revoked = Issuance.from(revoking.anchor(anchor(issuer, revoking.seal)));

      assert.throws(() => revoked.revoke(), /is revoked already/);
    });
  });

  describe("from", () => {
    test("should throw on a pending registry", () => {
      const creating = createRegistry(createIssuer());

      assert.throws(() => Issuance.from(creating as never), /Not a pending issuance or revocation made by keri/);
    });
  });

  describe("commit", () => {
    function revocation() {
      const { issuer, issuance } = issued();
      const revoking = issuance.revoke();
      return { issuance, revoking: revoking.anchor(anchor(issuer, revoking.seal)) };
    }

    test("should revoke the issuance", () => {
      const { issuance, revoking } = revocation();

      issuance.commit(revoking);

      assert.equal(issuance.status, "revoked");
      assert.equal(issuance.messages.length, 3);
    });

    test("should change nothing when a revocation is committed again", () => {
      const { issuance, revoking } = revocation();
      issuance.commit(revoking);
      const messages = issuance.messages;

      issuance.commit(revoking);

      assert.deepEqual(issuance.messages, messages);
    });

    test("should throw on a revocation that is not anchored, and change nothing", () => {
      const { issuance } = issued();

      assert.throws(() => issuance.commit(issuance.revoke()), /needs an anchor from/);
      assert.equal(issuance.status, "issued");
    });

    test("should throw on the revocation of another credential", () => {
      const { issuance } = issued({ LEI: "2" });

      assert.throws(() => issuance.commit(revocation().revoking), /It is of/);
    });

    test("should throw on another revocation than the one that is there", () => {
      const { issuer, issuance } = issued();
      const one = issuance.revoke({ timestamp: new Date("2026-01-01T00:00:00.000Z") });
      const other = issuance.revoke({ timestamp: new Date("2026-02-01T00:00:00.000Z") });
      issuance.commit(one.anchor(anchor(issuer, one.seal)));

      assert.throws(() => issuance.commit(other.anchor(anchor(issuer, other.seal))), /disagrees with/);
    });

    test("should throw on revoke when it is revoked already", () => {
      const { issuance, revoking } = revocation();
      issuance.commit(revoking);

      assert.throws(() => issuance.revoke(), /is revoked already/);
    });
  });

  describe("loadIssuance", () => {
    test("should throw on a credential of another registry", () => {
      const { issuer, issuance } = issued();
      const { registry } = issued();
      const [credential, event] = issuance.messages as [CredentialMessage, RegistryMessage];

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /It is not issued in registry/);
    });

    test("should throw on the issuance of another credential", () => {
      const { issuer, registry, issuance } = issued();
      const [credential] = issuance.messages as [CredentialMessage];
      const event = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /is not the issuance of/);
    });

    test("should throw on an issuance in another registry", () => {
      const { issuer, registry, issuance } = issued();
      const [credential] = issuance.messages as [CredentialMessage];
      const event = createIssuance({ credential: issuance.credential.said, registry: SCHEMA });

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /is not the issuance of/);
    });
  });

  describe("copyIssuance", () => {
    test("should not see what is committed to the other one later", () => {
      const { issuer, issuance } = issued();
      const copy = copyIssuance(issuance);
      const revoking = issuance.revoke();

      issuance.commit(revoking.anchor(anchor(issuer, revoking.seal)));

      assert.equal(copy.status, "issued");
      assert.equal(copyIssuance(issuance).status, "revoked");
    });
  });

  describe("loadRevocation", () => {
    test("should throw on the revocation of another credential", () => {
      const { issuer, issuance } = issued();
      const other = issued({ LEI: "2" }).issuance.revoke().messages.at(-1) as RegistryMessage;

      assert.throws(() => loadRevocation(issuance, other, issuer), /is not the revocation of/);
    });

    test("should throw on a revocation that follows another issuance", () => {
      const { issuer, registry, issuance } = issued();
      const { said } = issuance.credential;
      const event = createRevocation({ credential: said, registry: registry.id, issuance: SCHEMA });

      assert.throws(() => loadRevocation(issuance, event, issuer), /is not the revocation of/);
    });
  });
});
