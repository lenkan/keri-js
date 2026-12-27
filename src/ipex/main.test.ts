import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Credential, encode, generateKeyPair, Identifier, Registry, SignedMessage, verify } from "../core/main.ts";
import { admit, grant, readAdmit, readGrant } from "./main.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const GRANT = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const [key, next] = [generateKeyPair(), generateKeyPair()];

function anchor(issuer: Identifier, event: Parameters<Identifier["interact"]>[0][number]): Identifier {
  return Identifier.from(issuer.interact([event]).sign(key));
}

function issued() {
  let issuer = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
  const vcp = Registry.incept(issuer);
  issuer = anchor(issuer, vcp);
  const iss = Credential.issue({ issuer: issuer.id, registry: vcp.id, schema: SCHEMA, issuee: HOLDER, claims: {} });
  issuer = anchor(issuer, iss);
  return { issuer, credential: Credential.from(iss, issuer) };
}

describe(basename(import.meta.url), () => {
  describe("grant", () => {
    test("should be read back from the signed message", () => {
      const { issuer, credential } = issued();
      const exn = issuer.exchange(grant({ credential, recipient: HOLDER, note: "Your LEI" }));
      const message = SignedMessage.from(exn.sign(key));

      assert.deepEqual(readGrant(message), {
        said: message.said,
        sender: issuer.id,
        recipient: HOLDER,
        note: "Your LEI",
        credentialSaid: credential.said,
      });
    });

    test("should give no credential to verify without its registry", async () => {
      const { issuer, credential } = issued();
      const exn = issuer.exchange(grant({ credential, recipient: HOLDER }));

      const result = await verify(encode([issuer, SignedMessage.from(exn.sign(key))]));

      assert.equal(readGrant(result.messages[0])?.credentialSaid, credential.said);
      assert.equal(result.credentials.size, 0);
    });

    test("should embed the credential, its issuance and the event that anchors it", () => {
      const { credential } = issued();
      const [acdc, iss] = credential.messages;

      assert.deepEqual(grant({ credential, recipient: HOLDER }).embeds, { acdc, iss, anc: credential.anchor });
    });

    test("should throw on a credential that is revoked", () => {
      const { issuer, credential } = issued();
      const rev = credential.revoke();
      credential.commit(rev, anchor(issuer, rev));

      assert.throws(() => grant({ credential, recipient: HOLDER }), /is revoked/);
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
      const { issuer, credential } = issued();
      const message = issuer.exchange(grant({ credential, recipient: HOLDER }));

      assert.equal(readAdmit(SignedMessage.from(message.sign(key))), null);
    });

    test("should give null for an admit that names no grant", () => {
      const { issuer } = issued();
      const message = issuer.exchange({ route: "/ipex/admit", data: { m: "" } });

      assert.equal(readAdmit(SignedMessage.from(message.sign(key))), null);
    });
  });
});
