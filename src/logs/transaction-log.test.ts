import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8, encodeUtf8 } from "../cesr/main.ts";
import { type CredentialMessage, encode, type RegistryMessage } from "../events/main.ts";
import type { Seal } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import * as Registries from "../registries/main.ts";
import {
  createCredential,
  createRegistry,
  Identifier,
  Issuance,
  incept,
  issue,
  type PendingEvent,
  Registry,
  verify,
} from "./main.ts";
import { loadIssuance, loadRegistry, loadRevocation } from "./transaction-log.ts";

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
  const issuing = issue(createCredential({ registry, schema: SCHEMA, claims }));
  issuer = anchor(issuer, issuing.seal);
  return { issuer, registry, issuance: Issuance.from(issuing.anchor(issuer)) };
}

describe(basename(import.meta.url), () => {
  describe("createRegistry", () => {
    test("should have the same identifier when it has the same nonce", () => {
      const nonce = "0AAUiJMii_rPXXCiLTEEaDT7";
      const issuer = createIssuer();

      const [one, same] = [createRegistry(issuer, { nonce }), createRegistry(issuer, { nonce })];

      assert.equal(one.seal.id, same.seal.id);
      assert.notEqual(one.seal.id, createRegistry(issuer).seal.id);
    });

    test("should be committed when the issuer has anchored it", () => {
      const creating = createRegistry(createIssuer());
      const issuer = anchor(createIssuer(), creating.seal);

      const registry = Registry.from(creating.anchor(issuer));

      assert.equal(registry.id, creating.seal.id);
      assert.equal(registry.issuer, issuer.id);
    });

    test("should throw on a commit before it is anchored", () => {
      const creating = createRegistry(createIssuer());

      assert.throws(() => Registry.from(creating), /needs an anchor from/);
    });

    test("should throw on a log that has not anchored it", () => {
      const creating = createRegistry(createIssuer());

      assert.throws(() => creating.anchor(createIssuer()), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const other = sign(incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));
      const creating = createRegistry(other);

      assert.throws(() => creating.anchor(anchor(createIssuer(), creating.seal)), /The issuer is/);
    });

    test("should throw on an issuer in version 2", () => {
      assert.throws(() => createRegistry(createIssuer(2)), /version 2/);
    });
  });

  describe("createCredential", () => {
    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const claims = { revenue: { "2024": 1 } };

      assert.throws(() => createCredential({ registry, schema: SCHEMA, claims }), /claims\.revenue has the key "2024"/);
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const rules = { terms: [{ "1": "" }] };

      assert.throws(
        () => createCredential({ registry, schema: SCHEMA, claims: {}, rules }),
        /rules\.terms\.0 has the key "1"/,
      );
    });

    test("should throw on an edge that is named a whole number", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const edges = { "0": {} };

      assert.throws(() => createCredential({ registry, schema: SCHEMA, claims: {}, edges }), /edges has the key "0"/);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      let issuer = createIssuer();
      const creating = createRegistry(issuer);
      issuer = anchor(issuer, creating.seal);
      const registry = Registry.from(creating.anchor(issuer));
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const credential = createCredential({ registry, schema: SCHEMA, claims });
      const issuing = issue(credential);
      issuer = anchor(issuer, issuing.seal);

      const result = await verify([encode([issuer, registry, Issuance.from(issuing.anchor(issuer))])]);

      assert.deepEqual(result.issuances.get(credential.said)?.credential.claims, claims);
    });

    test("should read back the claims, without the fields of the attribute section", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));

      const credential = createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });

      assert.deepEqual(credential.claims, { LEI: "1" });
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.issuer, issuer.id);
      assert.equal(credential.registry, registry.id);
    });

    test("should read back the time, the rules and the edges", () => {
      const { registry } = issued();
      const timestamp = new Date("2026-01-01T00:00:00.000Z");
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: HOLDER, s: SCHEMA } };

      const credential = createCredential({ registry, schema: SCHEMA, claims: {}, rules, edges, timestamp });

      assert.deepEqual(credential.timestamp, timestamp);
      assert.deepEqual(credential.rules, rules);
      assert.deepEqual(credential.edges, { qvi: HOLDER });
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const timestamp = new Date("2026-01-01T00:00:00.000Z");
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: SCHEMA, s: SCHEMA } };

      const plain = createCredential({ registry, schema: SCHEMA, claims: {}, rules, edges, timestamp });
      const given = createCredential({
        registry,
        schema: SCHEMA,
        claims: {},
        rules: { d: SCHEMA, ...rules },
        edges: { d: SCHEMA, ...edges },
        timestamp,
      });

      assert.equal(given.said, plain.said);
    });

    test("should throw on a claim with the name of a field of the attribute section", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));

      assert.throws(
        () => createCredential({ registry, schema: SCHEMA, claims: { dt: "2026-01-01" } }),
        /"dt" is not a claim/,
      );
    });
  });

  describe("issue", () => {
    test("should issue and revoke, in messages that verify", async () => {
      let issuer = createIssuer();
      const creating = createRegistry(issuer);
      issuer = anchor(issuer, creating.seal);
      const registry = Registry.from(creating.anchor(issuer));

      const credential = createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });
      const issuing = issue(credential);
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
      const inception = Registries.incept({ issuer: createIssuer(2).id });
      const { i, d } = inception.body;
      let issuer = anchor(createIssuer(2), { kind: "event", id: i, sequence: 0, digest: d });
      const registry = (await verify([encode([issuer, inception])])).registries.get(i);
      assert.ok(registry);

      const credential = createCredential({ registry, schema: SCHEMA, claims: { LEI: "1" } });
      const issuing = issue(credential);
      issuer = anchor(issuer, issuing.seal);
      const issuance = Issuance.from(issuing.anchor(issuer));

      const report = await verify([encode([issuer, registry, issuance])]);
      assert.deepEqual(report.problems, []);
      assert.equal(report.issuances.get(credential.said)?.status, "issued");
    });

    test("should throw on a revocation of a credential that is revoked", () => {
      let issuer = createIssuer();
      const creating = createRegistry(issuer);
      issuer = anchor(issuer, creating.seal);
      const registry = Registry.from(creating.anchor(issuer));
      const issuing = issue(createCredential({ registry, schema: SCHEMA, claims: {} }));
      issuer = anchor(issuer, issuing.seal);
      const revoking = Issuance.from(issuing.anchor(issuer)).revoke();
      issuer = anchor(issuer, revoking.seal);

      const revoked = Issuance.from(revoking.anchor(issuer));

      assert.throws(() => revoked.revoke(), /is revoked already/);
    });

    test("should read the claims from the message, and not from what a copy says", () => {
      let issuer = createIssuer();
      const creating = createRegistry(issuer);
      issuer = anchor(issuer, creating.seal);
      const registry = Registry.from(creating.anchor(issuer));
      const credential = createCredential({ registry, schema: SCHEMA, claims: { role: "guest" } });

      const issuing = issue({ ...credential, claims: { role: "admin" } });
      const issuance = Issuance.from(issuing.anchor(anchor(issuer, issuing.seal)));

      assert.deepEqual(issuance.credential.claims, { role: "guest" });
    });

    test("should throw on a credential whose message does not have its SAID", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const credential = createCredential({ registry, schema: SCHEMA, claims: { role: "guest" } });
      const [message] = credential.messages;
      const raw = encodeUtf8(decodeUtf8(message.raw).replace("guest", "admin"));

      assert.throws(() => issue({ ...credential, messages: [{ ...message, raw }] }), /SAID mismatch/);
    });

    test("should throw on a credential without its message", () => {
      const issuer = createIssuer();
      const creating = createRegistry(issuer);
      const registry = Registry.from(creating.anchor(anchor(issuer, creating.seal)));
      const credential = { ...createCredential({ registry, schema: SCHEMA, claims: {} }), messages: [] };

      assert.throws(() => issue(credential), /has no credential message/);
    });
  });

  describe("revoke", () => {
    test("should say when it was issued and when it was revoked", async () => {
      const [issuedAt, revokedAt] = [new Date("2026-01-01T00:00:00.000Z"), new Date("2026-02-01T00:00:00.000Z")];
      const { registry, issuer } = issued();
      const credential = createCredential({ registry, schema: SCHEMA, claims: { LEI: "1" } });

      const issuing = issue(credential, { timestamp: issuedAt });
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
  });

  describe("from", () => {
    test("should not make a registry from a pending issuance", () => {
      const { issuance } = issued();

      assert.throws(() => Registry.from(issuance.revoke() as never), /Not a pending registry made by keri/);
    });

    test("should not make an issuance from a pending registry", () => {
      const creating = createRegistry(createIssuer());

      assert.throws(() => Issuance.from(creating as never), /Not a pending issuance or revocation made by keri/);
    });
  });

  describe("commit", () => {
    function revocation() {
      const { issuer, registry, issuance } = issued();
      const revoking = issuance.revoke();
      return { registry, issuance, revoking: revoking.anchor(anchor(issuer, revoking.seal)) };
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

  describe("loadRegistry", () => {
    test("should throw on an event that is not an inception", () => {
      const { issuer, issuance } = issued();
      const event = issuance.messages[1] as RegistryMessage;

      assert.throws(() => loadRegistry(event, issuer), /A iss is not a registry inception/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const { registry } = issued();
      const other = sign(incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));

      assert.throws(() => loadRegistry(registry.messages[0] as RegistryMessage, other), /The issuer is/);
    });
  });

  describe("loadIssuance", () => {
    test("should throw on a registry that keri did not make", () => {
      const { issuer, registry, issuance } = issued();
      const [credential, event] = issuance.messages as [CredentialMessage, RegistryMessage];

      assert.throws(() => loadIssuance(credential, event, { ...registry }, issuer), /Not a registry made by keri/);
    });

    test("should throw on a credential of another registry", () => {
      const { issuer, issuance } = issued();
      const { registry } = issued();
      const [credential, event] = issuance.messages as [CredentialMessage, RegistryMessage];

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /It is not issued in registry/);
    });

    test("should throw on the issuance of another credential", () => {
      const { issuer, registry, issuance } = issued();
      const [credential] = issuance.messages as [CredentialMessage];
      const event = Registries.issue({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /is not the issuance of/);
    });

    test("should throw on an issuance in another registry", () => {
      const { issuer, registry, issuance } = issued();
      const [credential] = issuance.messages as [CredentialMessage];
      const event = Registries.issue({ credential: issuance.credential.said, registry: SCHEMA });

      assert.throws(() => loadIssuance(credential, event, registry, issuer), /is not the issuance of/);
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
      const event = Registries.revoke({ credential: said, registry: registry.id, issuance: SCHEMA });

      assert.throws(() => loadRevocation(issuance, event, issuer), /is not the revocation of/);
    });
  });
});
