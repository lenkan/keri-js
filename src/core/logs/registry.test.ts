import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { generateKeyPair } from "../keys/main.ts";
import { createIssuance, type RegistryMessage } from "../messages/main.ts";
import { Identifier } from "./identifier.ts";
import { getLog } from "./key-event-log.ts";
import { loadRegistry } from "./registry.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const key = generateKeyPair();
const next = generateKeyPair();

function createIssuer(version: 1 | 2 = 1): Identifier {
  return Identifier.from(Identifier.incept({ version, keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
}

function createOther(): Identifier {
  return Identifier.from(
    Identifier.incept({ keys: [key.publicKey], next: [generateKeyPair().publicKeyDigest] }).sign(key),
  );
}

describe(basename(import.meta.url), () => {
  describe("createRegistry", () => {
    test("should make a registry when it is committed", () => {
      const acme = createIssuer();
      const registration = acme.createRegistry();

      const registry = acme.commit(registration.sign(key));

      assert.equal(registry.id, registration.vcp.body.i);
      assert.equal(registry.issuer, acme.id);
      assert.equal(acme.state.sequence, 1);
    });

    test("should have the same identifier when it has the same nonce", () => {
      const nonce = "0AAUiJMii_rPXXCiLTEEaDT7";
      const acme = createIssuer();

      const [one, same] = [acme.createRegistry({ nonce }), acme.createRegistry({ nonce })];

      assert.equal(one.vcp.body.i, same.vcp.body.i);
      assert.notEqual(one.vcp.body.i, acme.createRegistry().vcp.body.i);
    });

    test("should give the same registry when it is committed again", () => {
      const acme = createIssuer();
      const registration = acme.createRegistry().sign(key);

      const [one, same] = [acme.commit(registration), acme.commit(registration)];

      assert.equal(one.id, same.id);
      assert.equal(acme.state.sequence, 1);
    });

    test("should throw on a commit without a signature, and change nothing", () => {
      const acme = createIssuer();

      assert.throws(() => acme.commit(acme.createRegistry()), /needs a signature/);
      assert.equal(acme.state.sequence, 0);
    });

    test("should throw on an issuer in version 2", () => {
      assert.throws(() => createIssuer(2).createRegistry(), /version 2/);
    });
  });

  describe("loadRegistry", () => {
    test("should throw on an event that is not an inception", () => {
      const acme = createIssuer();
      const registry = acme.commit(acme.createRegistry().sign(key));
      const iss = createIssuance({ credential: SCHEMA, registry: registry.id });

      assert.throws(() => loadRegistry(iss, getLog(acme)), /A iss is not a registry inception/);
    });

    test("should throw on a log that has not anchored it", () => {
      const acme = createIssuer();
      const { vcp } = acme.createRegistry();

      assert.throws(() => loadRegistry(vcp, getLog(acme)), /has not anchored/);
    });

    test("should throw on the log of someone else than the issuer", () => {
      const acme = createIssuer();
      const registry = acme.commit(acme.createRegistry().sign(key));

      assert.throws(
        () => loadRegistry(registry.messages[0] as RegistryMessage, getLog(createOther())),
        /The issuer is/,
      );
    });
  });
});
