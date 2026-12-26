import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8, encodeUtf8 } from "../../cesr/main.ts";
import { readCredential, readEdges } from "./credential.ts";
import { createCredential } from "./credential-message.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const ISSUER = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
const REGISTRY = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const args = { issuer: ISSUER, registry: REGISTRY, schema: SCHEMA };

describe(basename(import.meta.url), () => {
  describe("readCredential", () => {
    test("should read back the claims, without the fields of the attribute section", () => {
      const message = createCredential({ ...args, issuee: HOLDER, claims: { LEI: "1" } });

      const credential = readCredential(message);

      assert.equal(credential.said, message.body.d);
      assert.deepEqual(credential.claims, { LEI: "1" });
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.issuer, ISSUER);
      assert.equal(credential.registry, REGISTRY);
    });

    test("should read back the time, the rules and the edges", () => {
      const timestamp = new Date("2026-01-01T00:00:00.000Z");
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: HOLDER, s: SCHEMA } };

      const credential = readCredential(createCredential({ ...args, claims: {}, rules, edges, timestamp }));

      assert.deepEqual(credential.timestamp, timestamp);
      assert.deepEqual(credential.rules, rules);
      assert.deepEqual(credential.edges, { qvi: HOLDER });
    });

    test("should read the claims from the signed bytes, and not from the body of a copy", () => {
      const message = createCredential({ ...args, claims: { role: "guest" } });
      const body = { ...message.body, a: { d: SCHEMA, role: "admin" } };

      assert.deepEqual(readCredential({ ...message, body }).claims, { role: "guest" });
    });

    test("should throw on a message that does not have its SAID", () => {
      const message = createCredential({ ...args, claims: { role: "guest" } });
      const raw = encodeUtf8(decodeUtf8(message.raw).replace("guest", "admin"));

      assert.throws(() => readCredential({ ...message, raw }), /SAID mismatch/);
    });
  });

  describe("readEdges", () => {
    test("should leave out what does not point at a credential", () => {
      const { body } = createCredential({ ...args, claims: {}, edges: { o: "AND", qvi: { n: HOLDER, s: SCHEMA } } });

      assert.deepEqual(readEdges(body), { qvi: HOLDER });
    });
  });
});
