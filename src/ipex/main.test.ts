import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encode, generateKeyPair, Identifier, Registry, type Seal, SignedMessage, verify } from "../core/main.ts";
import { admit, grant, readAdmit, readGrant } from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const GRANT = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const [key, next] = [generateKeyPair(), generateKeyPair()];

function anchor(issuer: Identifier, seal: Seal): Identifier {
  return Identifier.from(issuer.interact([seal]).sign(key));
}

function issued() {
  let issuer = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
  const creating = Registry.incept(issuer);
  issuer = anchor(issuer, creating.seal);
  const registry = creating.anchor(issuer);
  const issuing = registry.issue({ schema: SCHEMA, issuee: HOLDER, claims: {} });
  issuer = anchor(issuer, issuing.seal);
  return { issuer, issuance: issuing.anchor(issuer) };
}

describe(basename(import.meta.url), () => {
  describe("grant", () => {
    test("should be read back from the signed message", () => {
      const { issuer, issuance } = issued();
      const granting = issuer.exchange(grant({ issuance, recipient: HOLDER, note: "Your LEI" }));
      const message = SignedMessage.from(granting.sign(key));

      assert.deepEqual(readGrant(message), {
        said: message.said,
        sender: issuer.id,
        recipient: HOLDER,
        note: "Your LEI",
        credentialSaid: issuance.credential.said,
      });
    });

    test("should give no issuance to verify without the registry of the credential", async () => {
      const { issuer, issuance } = issued();
      const granting = issuer.exchange(grant({ issuance, recipient: HOLDER }));

      const result = await verify(encode([issuer, SignedMessage.from(granting.sign(key))]));

      assert.equal(readGrant(result.messages[0])?.credentialSaid, issuance.credential.said);
      assert.equal(result.issuances.size, 0);
    });

    test("should embed the credential, its issuance and the event that anchors it", () => {
      const { issuance } = issued();
      const [acdc, iss] = issuance.messages;

      assert.deepEqual(grant({ issuance, recipient: HOLDER }).embeds, { acdc, iss, anc: issuance.anchor });
    });

    test("should throw on a credential that is revoked", () => {
      const { issuer, issuance } = issued();
      const revoking = issuance.revoke();
      issuance.commit(revoking, anchor(issuer, revoking.seal));

      assert.throws(() => grant({ issuance, recipient: HOLDER }), /is revoked/);
    });
  });

  describe("admit", () => {
    test("should be read back from the signed message", () => {
      const { issuer } = issued();
      const message = SignedMessage.from(issuer.exchange(admit(GRANT, { note: "Thanks" })).sign(key));

      assert.deepEqual(readAdmit(message), {
        said: message.said,
        sender: issuer.id,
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

      assert.equal(readGrant(SignedMessage.from(issuer.exchange(admit(GRANT)).sign(key))), null);
    });

    test("should give null for a grant without a credential", () => {
      const { issuer } = issued();
      const message = issuer.exchange({ route: "/ipex/grant", recipient: HOLDER, data: { m: "", i: HOLDER } });

      assert.equal(readGrant(SignedMessage.from(message.sign(key))), null);
    });
  });

  describe("readAdmit", () => {
    test("should give null for another message", () => {
      const { issuer, issuance } = issued();
      const message = issuer.exchange(grant({ issuance, recipient: HOLDER }));

      assert.equal(readAdmit(SignedMessage.from(message.sign(key))), null);
    });

    test("should give null for an admit that names no grant", () => {
      const { issuer } = issued();
      const message = issuer.exchange({ route: "/ipex/admit", data: { m: "" } });

      assert.equal(readAdmit(SignedMessage.from(message.sign(key))), null);
    });
  });
});
