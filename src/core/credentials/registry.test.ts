import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Identifier, type PendingEvent, type Seal } from "../identifiers/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import type { RegistryMessage } from "../messages/main.ts";
import { Credential } from "./credential.ts";
import { createIssuance } from "./issuance-event.ts";
import { loadRegistry, Registry } from "./registry.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const key = generateKeyPair();
const next = generateKeyPair();

function sign(event: PendingEvent): Identifier {
  return Identifier.from(event.sign(key));
}

function createIssuer(version: 1 | 2 = 1): Identifier {
  return sign(Identifier.incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }));
}

function anchor(issuer: Identifier, event: { seal: Seal }): Identifier {
  return sign(issuer.interact([event]));
}

function incepted(): { issuer: Identifier; registry: Registry } {
  const vcp = Registry.incept(createIssuer());
  const issuer = anchor(createIssuer(), vcp);
  return { issuer, registry: Registry.from(vcp, issuer) };
}

describe(basename(import.meta.url), () => {
  describe("incept", () => {
    test("should have the same identifier when it has the same nonce", () => {
      const nonce = "0AAUiJMii_rPXXCiLTEEaDT7";
      const issuer = createIssuer();

      const [one, same] = [Registry.incept(issuer, { nonce }), Registry.incept(issuer, { nonce })];

      assert.equal(one.id, same.id);
      assert.notEqual(one.id, Registry.incept(issuer).id);
    });

    test("should throw on an issuer in version 2", () => {
      assert.throws(() => Registry.incept(createIssuer(2)), /version 2/);
    });
  });

  describe("from", () => {
    test("should make a registry when the issuer has anchored it", () => {
      const vcp = Registry.incept(createIssuer());
      const issuer = anchor(createIssuer(), vcp);

      const registry = Registry.from(vcp, issuer);

      assert.equal(registry.id, vcp.id);
      assert.equal(registry.issuer, issuer.id);
    });

    test("should throw on a log that has not anchored it", () => {
      const vcp = Registry.incept(createIssuer());

      assert.throws(() => Registry.from(vcp, createIssuer()), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const other = sign(Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));
      const vcp = Registry.incept(other);

      assert.throws(() => Registry.from(vcp, anchor(createIssuer(), vcp)), /The issuer is/);
    });

    test("should throw on a pending credential", () => {
      const { issuer, registry } = incepted();
      const iss = Credential.issue({ issuer: issuer.id, registry: registry.id, schema: SCHEMA, claims: {} });

      assert.throws(
        // @ts-expect-error It has no `id`
        () => Registry.from(iss, anchor(issuer, iss)),
        /Not a pending registry made by keri/,
      );
    });
  });

  describe("loadRegistry", () => {
    test("should throw on an event that is not an inception", () => {
      const { issuer, registry } = incepted();
      const iss = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadRegistry(iss, issuer), /A iss is not a registry inception/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const { registry } = incepted();
      const other = sign(Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));

      assert.throws(() => loadRegistry(registry.messages[0] as RegistryMessage, other), /The issuer is/);
    });
  });
});
