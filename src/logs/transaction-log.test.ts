import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8, encodeUtf8 } from "../cesr/main.ts";
import { encode } from "../events/main.ts";
import type { Seal } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import * as Registries from "../registries/main.ts";
import {
  createCredential,
  createRegistry,
  incept,
  issue,
  type KeyEventLog,
  type PendingEvent,
  verify,
} from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const key = generateKeyPair();
const next = generateKeyPair();

function sign(event: PendingEvent): KeyEventLog {
  return event.sign(key).commit();
}

function createIssuer(version: 1 | 2 = 1): KeyEventLog {
  return sign(incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }));
}

function anchor(issuer: KeyEventLog, seal: Seal): KeyEventLog {
  return sign(issuer.interact({ anchors: [seal] }));
}

describe(basename(import.meta.url), () => {
  describe("createRegistry", () => {
    test("should be committed when the issuer has anchored it", () => {
      const creating = createRegistry({ issuer: createIssuer() });
      const issuer = anchor(createIssuer(), creating.seal);

      const registry = creating.anchor(issuer).commit();

      assert.equal(registry.identifier, creating.seal.identifier);
      assert.equal(registry.issuer, issuer.identifier);
    });

    test("should throw on a commit before it is anchored", () => {
      const creating = createRegistry({ issuer: createIssuer() });

      assert.throws(() => creating.commit(), /needs an anchor from/);
    });

    test("should throw on a log that has not anchored it", () => {
      const creating = createRegistry({ issuer: createIssuer() });

      assert.throws(() => creating.anchor(createIssuer()), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const other = sign(incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));
      const creating = createRegistry({ issuer: other });

      assert.throws(() => creating.anchor(anchor(createIssuer(), creating.seal)), /The issuer is/);
    });

    test("should throw on an issuer in version 2", () => {
      assert.throws(() => createRegistry({ issuer: createIssuer(2) }), /version 2/);
    });
  });

  describe("createCredential", () => {
    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
      const create = () => createCredential({ registry, schema: SCHEMA, claims: { revenue: { "2024": 1 } } });

      assert.throws(create, /claims\.revenue has the key "2024"/);
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
      const create = () => createCredential({ registry, schema: SCHEMA, claims: {}, rules: { terms: [{ "1": "" }] } });

      assert.throws(create, /rules\.terms\.0 has the key "1"/);
    });

    test("should throw on an edge that is named a whole number", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
      const create = () => createCredential({ registry, schema: SCHEMA, claims: {}, edges: { "0": {} } });

      assert.throws(create, /edges has the key "0"/);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      let issuer = createIssuer();
      const creating = createRegistry({ issuer });
      issuer = anchor(issuer, creating.seal);
      const registry = creating.anchor(issuer).commit();
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const credential = createCredential({ registry, schema: SCHEMA, claims });
      const issuing = issue(credential);
      issuer = anchor(issuer, issuing.seal);

      const result = await verify([encode([issuer, registry, issuing.anchor(issuer).commit()])]);

      assert.deepEqual(result.issuances.get(credential.said)?.credential.claims, claims);
    });

    test("should read back the claims, without the fields of the attribute section", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();

      const credential = createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });

      assert.deepEqual(credential.claims, { LEI: "1" });
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.issuer, issuer.identifier);
      assert.equal(credential.registry, registry.identifier);
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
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
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();

      assert.throws(
        () => createCredential({ registry, schema: SCHEMA, claims: { dt: "2026-01-01" } }),
        /"dt" is not a claim/,
      );
    });
  });

  describe("issue", () => {
    test("should issue and revoke, in messages that verify", async () => {
      let issuer = createIssuer();
      const creating = createRegistry({ issuer });
      issuer = anchor(issuer, creating.seal);
      const registry = creating.anchor(issuer).commit();

      const credential = createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });
      const issuing = issue(credential);
      issuer = anchor(issuer, issuing.seal);
      const issuance = issuing.anchor(issuer).commit();

      assert.equal(issuance.status, "issued");
      assert.equal(issuance.anchor, issuer.messages[2]);

      const issued = await verify([encode([issuer, registry, issuance])]);
      assert.deepEqual(issued.problems, []);
      assert.equal(issued.issuances.get(credential.said)?.status, "issued");

      const revoking = issuance.revoke();
      issuer = anchor(issuer, revoking.seal);
      const revoked = revoking.anchor(issuer).commit();

      assert.equal(revoked.status, "revoked");
      const report = await verify([encode([issuer, registry, revoked])]);
      assert.deepEqual(report.problems, []);
      assert.equal(report.issuances.get(credential.said)?.status, "revoked");
    });

    test("should be anchored by an issuer in version 2, in a registry that was received", async () => {
      const inception = Registries.incept({ issuer: createIssuer(2).identifier });
      const { i, d } = inception.body;
      let issuer = anchor(createIssuer(2), { kind: "event", identifier: i, sequence: 0, digest: d });
      const registry = (await verify([encode([issuer, inception])])).registries.get(i);
      assert.ok(registry);

      const credential = createCredential({ registry, schema: SCHEMA, claims: { LEI: "1" } });
      const issuing = issue(credential);
      issuer = anchor(issuer, issuing.seal);
      const issuance = issuing.anchor(issuer).commit();

      const report = await verify([encode([issuer, registry, issuance])]);
      assert.deepEqual(report.problems, []);
      assert.equal(report.issuances.get(credential.said)?.status, "issued");
    });

    test("should throw on a revocation of a credential that is revoked", () => {
      let issuer = createIssuer();
      const creating = createRegistry({ issuer });
      issuer = anchor(issuer, creating.seal);
      const registry = creating.anchor(issuer).commit();
      const issuing = issue(createCredential({ registry, schema: SCHEMA, claims: {} }));
      issuer = anchor(issuer, issuing.seal);
      const revoking = issuing.anchor(issuer).commit().revoke();
      issuer = anchor(issuer, revoking.seal);

      const revoked = revoking.anchor(issuer).commit();

      assert.throws(() => revoked.revoke(), /is revoked already/);
    });

    test("should read the claims from the message, and not from what a copy says", () => {
      let issuer = createIssuer();
      const creating = createRegistry({ issuer });
      issuer = anchor(issuer, creating.seal);
      const registry = creating.anchor(issuer).commit();
      const credential = createCredential({ registry, schema: SCHEMA, claims: { role: "guest" } });

      const issuing = issue({ ...credential, claims: { role: "admin" } });
      const issuance = issuing.anchor(anchor(issuer, issuing.seal)).commit();

      assert.deepEqual(issuance.credential.claims, { role: "guest" });
    });

    test("should throw on a credential whose message does not have its SAID", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
      const credential = createCredential({ registry, schema: SCHEMA, claims: { role: "guest" } });
      const [message] = credential.messages;
      const raw = encodeUtf8(decodeUtf8(message.raw).replace("guest", "admin"));

      assert.throws(() => issue({ ...credential, messages: [{ ...message, raw }] }), /SAID mismatch/);
    });

    test("should throw on a credential without its message", () => {
      const issuer = createIssuer();
      const creating = createRegistry({ issuer });
      const registry = creating.anchor(anchor(issuer, creating.seal)).commit();
      const credential = { ...createCredential({ registry, schema: SCHEMA, claims: {} }), messages: [] };

      assert.throws(() => issue(credential), /has no credential message/);
    });
  });
});
