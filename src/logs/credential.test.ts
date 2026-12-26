import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encode } from "../events/main.ts";
import type { Seal } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { createCredential, createRegistry, Identifier, Issuance, incept, issue, Registry, verify } from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const key = generateKeyPair();
const next = generateKeyPair();

function anchor(issuer: Identifier, seal: Seal): void {
  issuer.commit(issuer.interact([seal]).sign(key));
}

function created(): { issuer: Identifier; registry: Registry } {
  const issuer = Identifier.from(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
  const creating = createRegistry(issuer);
  anchor(issuer, creating.seal);
  return { issuer, registry: Registry.from(creating.anchor(issuer)) };
}

describe(basename(import.meta.url), () => {
  describe("createCredential", () => {
    test("should throw on a claim that is a whole number, which JS would move first", () => {
      const { registry } = created();
      const claims = { revenue: { "2024": 1 } };

      assert.throws(() => createCredential({ registry, schema: SCHEMA, claims }), /claims\.revenue has the key "2024"/);
    });

    test("should throw on a whole number as a key in a list of rules", () => {
      const { registry } = created();
      const rules = { terms: [{ "1": "" }] };

      assert.throws(
        () => createCredential({ registry, schema: SCHEMA, claims: {}, rules }),
        /rules\.terms\.0 has the key "1"/,
      );
    });

    test("should throw on an edge that is named a whole number", () => {
      const { registry } = created();
      const edges = { "0": {} };

      assert.throws(() => createCredential({ registry, schema: SCHEMA, claims: {}, edges }), /edges has the key "0"/);
    });

    test("should take claims that are any JSON, and give them back when they are verified", async () => {
      const { issuer, registry } = created();
      const claims = { age: 42, member: true, middleName: null, roles: ["a", { b: 1.5 }] };
      const credential = createCredential({ registry, schema: SCHEMA, claims });
      const issuing = issue(credential);
      anchor(issuer, issuing.seal);

      const result = await verify([encode([issuer, registry, Issuance.from(issuing.anchor(issuer))])]);

      assert.deepEqual(result.issuances.get(credential.said)?.credential.claims, claims);
    });

    test("should read back the claims, without the fields of the attribute section", () => {
      const { issuer, registry } = created();

      const credential = createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: { LEI: "1" } });

      assert.deepEqual(credential.claims, { LEI: "1" });
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.issuer, issuer.id);
      assert.equal(credential.registry, registry.id);
    });

    test("should read back the time, the rules and the edges", () => {
      const { registry } = created();
      const timestamp = new Date("2026-01-01T00:00:00.000Z");
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: HOLDER, s: SCHEMA } };

      const credential = createCredential({ registry, schema: SCHEMA, claims: {}, rules, edges, timestamp });

      assert.deepEqual(credential.timestamp, timestamp);
      assert.deepEqual(credential.rules, rules);
      assert.deepEqual(credential.edges, { qvi: HOLDER });
    });

    test("should make the same rules and edges whatever SAID they are given with", () => {
      const { registry } = created();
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
      const { registry } = created();

      assert.throws(
        () => createCredential({ registry, schema: SCHEMA, claims: { dt: "2026-01-01" } }),
        /"dt" is not a claim/,
      );
    });
  });
});
