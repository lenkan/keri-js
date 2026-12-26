import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import type { RegistryMessage } from "../events/main.ts";
import type { Seal } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import * as Registries from "../registries/main.ts";
import { createCredential, createRegistry, Identifier, incept, issue, type PendingEvent, Registry } from "./main.ts";
import { loadRegistry } from "./registry.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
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

function created(): { issuer: Identifier; registry: Registry } {
  const creating = createRegistry(createIssuer());
  const issuer = anchor(createIssuer(), creating.seal);
  return { issuer, registry: Registry.from(creating.anchor(issuer)) };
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

  describe("from", () => {
    test("should make a registry when the issuer has anchored it", () => {
      const creating = createRegistry(createIssuer());
      const issuer = anchor(createIssuer(), creating.seal);

      const registry = Registry.from(creating.anchor(issuer));

      assert.equal(registry.id, creating.seal.id);
      assert.equal(registry.issuer, issuer.id);
    });

    test("should throw before it is anchored", () => {
      const creating = createRegistry(createIssuer());

      assert.throws(() => Registry.from(creating), /needs an anchor from/);
    });

    test("should throw on a pending issuance", () => {
      const { registry } = created();
      const issuing = issue(createCredential({ registry, schema: SCHEMA, claims: {} }));

      assert.throws(() => Registry.from(issuing as never), /Not a pending registry made by keri/);
    });
  });

  describe("loadRegistry", () => {
    test("should throw on an event that is not an inception", () => {
      const { issuer, registry } = created();
      const event = Registries.issue({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadRegistry(event, issuer), /A iss is not a registry inception/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const { registry } = created();
      const other = sign(incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }));

      assert.throws(() => loadRegistry(registry.messages[0] as RegistryMessage, other), /The issuer is/);
    });
  });
});
