import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Identifier, type PendingEvent, type Seal } from "../identifiers/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import type { RegistryMessage } from "../messages/main.ts";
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

function anchor(issuer: Identifier, seal: Seal): Identifier {
  return sign(issuer.interact([seal]));
}

function created(): { issuer: Identifier; registry: Registry } {
  const creating = Registry.incept(createIssuer());
  const issuer = anchor(createIssuer(), creating.seal);
  return { issuer, registry: creating.anchor(issuer) };
}

describe(basename(import.meta.url), () => {
  describe("incept", () => {
    test("should have the same identifier when it has the same nonce", () => {
      const nonce = "0AAUiJMii_rPXXCiLTEEaDT7";
      const issuer = createIssuer();

      const [one, same] = [Registry.incept(issuer, { nonce }), Registry.incept(issuer, { nonce })];

      assert.equal(one.seal.id, same.seal.id);
      assert.notEqual(one.seal.id, Registry.incept(issuer).seal.id);
    });

    test("should throw on an issuer in version 2", () => {
      assert.throws(() => Registry.incept(createIssuer(2)), /version 2/);
    });
  });

  describe("anchor", () => {
    test("should make a registry when the issuer has anchored it", () => {
      const creating = Registry.incept(createIssuer());
      const issuer = anchor(createIssuer(), creating.seal);

      const registry = creating.anchor(issuer);

      assert.equal(registry.id, creating.seal.id);
      assert.equal(registry.issuer, issuer.id);
    });

    test("should throw on a log that has not anchored it", () => {
      const creating = Registry.incept(createIssuer());

      assert.throws(() => creating.anchor(createIssuer()), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const other = sign(Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));
      const creating = Registry.incept(other);

      assert.throws(() => creating.anchor(anchor(createIssuer(), creating.seal)), /The issuer is/);
    });
  });

  describe("loadRegistry", () => {
    test("should throw on an event that is not an inception", () => {
      const { issuer, registry } = created();
      const event = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadRegistry(event, issuer), /A iss is not a registry inception/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const { registry } = created();
      const other = sign(Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));

      assert.throws(() => loadRegistry(registry.messages[0] as RegistryMessage, other), /The issuer is/);
    });
  });
});
