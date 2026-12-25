import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import {
  createCredential,
  createRegistry,
  generateKeyPair,
  incept,
  issue,
  type KeyEventLog,
  revoke,
  type Seal,
} from "../main.ts";
import { admit, grant, readAdmit, readGrant } from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const GRANT = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const [key, next] = [generateKeyPair(), generateKeyPair()];

function anchor(issuer: KeyEventLog, seal: Seal): KeyEventLog {
  return issuer.interact([seal]).sign(key).commit();
}

function issued() {
  let issuer = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] })
    .sign(key)
    .commit();
  const creating = createRegistry(issuer);
  issuer = anchor(issuer, creating.seal);
  const registry = creating.anchor(issuer).commit();
  const issuing = issue(createCredential({ registry, schema: SCHEMA, issuee: HOLDER, claims: {} }));
  issuer = anchor(issuer, issuing.seal);
  return { issuer, issuance: issuing.anchor(issuer).commit() };
}

describe(basename(import.meta.url), () => {
  describe("grant", () => {
    test("should be read back from the signed message", () => {
      const { issuer, issuance } = issued();
      const granting = issuer.exchange(grant({ issuance, recipient: HOLDER, note: "Your LEI" }));
      const message = granting.sign(key).commit();

      assert.deepEqual(readGrant(message), {
        said: message.said,
        sender: issuer.identifier,
        recipient: HOLDER,
        note: "Your LEI",
        credentialSaid: issuance.credential.said,
      });
    });

    test("should embed the credential, its issuance and the event that anchors it", () => {
      const { issuance } = issued();
      const [acdc, iss] = issuance.messages;

      assert.deepEqual(grant({ issuance, recipient: HOLDER }).embeds, { acdc, iss, anc: issuance.anchor });
    });

    test("should throw on a credential that is revoked", () => {
      const { issuer, issuance } = issued();
      const revoking = revoke(issuance);
      const revoked = revoking.anchor(anchor(issuer, revoking.seal)).commit();

      assert.throws(() => grant({ issuance: revoked, recipient: HOLDER }), /is revoked/);
    });
  });

  describe("admit", () => {
    test("should be read back from the signed message", () => {
      const { issuer } = issued();
      const message = issuer
        .exchange(admit(GRANT, { note: "Thanks" }))
        .sign(key)
        .commit();

      assert.deepEqual(readAdmit(message), {
        said: message.said,
        sender: issuer.identifier,
        grantSaid: GRANT,
        note: "Thanks",
      });
    });

    test("should have an empty note when there is none", () => {
      assert.deepEqual(admit(GRANT), { route: "/ipex/admit", prior: GRANT, data: { m: "" } });
    });
  });

  describe("readGrant", () => {
    test("should give null for another message", () => {
      const { issuer } = issued();

      assert.equal(readGrant(issuer.exchange(admit(GRANT)).sign(key).commit()), null);
    });

    test("should give null for a grant without a credential", () => {
      const { issuer } = issued();
      const message = issuer.exchange({ route: "/ipex/grant", recipient: HOLDER, data: { m: "", i: HOLDER } });

      assert.equal(readGrant(message.sign(key).commit()), null);
    });
  });

  describe("readAdmit", () => {
    test("should give null for another message", () => {
      const { issuer, issuance } = issued();
      const message = issuer.exchange(grant({ issuance, recipient: HOLDER }));

      assert.equal(readAdmit(message.sign(key).commit()), null);
    });

    test("should give null for an admit that names no grant", () => {
      const { issuer } = issued();
      const message = issuer.exchange({ route: "/ipex/admit", data: { m: "" } });

      assert.equal(readAdmit(message.sign(key).commit()), null);
    });
  });
});
