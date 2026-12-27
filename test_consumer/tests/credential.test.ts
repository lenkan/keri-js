import assert from "node:assert/strict";
import { test } from "node:test";
import { encode, generateKeyPair, Identifier, Registry, SignedMessage, verify } from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  let issuer = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));

  // A registry is a log of its own. The issuer only anchors its seal.
  const creating = Registry.incept(issuer);
  issuer = Identifier.from(issuer.interact([creating.seal]).sign(key));
  const registry = creating.anchor(issuer);

  // Makes the credential, which is a document, and its issuance, which is a log of its own
  const issuing = registry.issue({ schema: SCHEMA, issuee: HOLDER, claims: { LEI: "5493001KJTIIGC8Y1R17" } });
  const { credential } = issuing;
  issuer = Identifier.from(issuer.interact([issuing.seal]).sign(key));
  const issuance = issuing.anchor(issuer);

  // Send it to the holder, with everything that proves it
  const signed = SignedMessage.from(issuer.exchange(grant({ issuance, recipient: HOLDER })).sign(key));
  const received = await verify(encode([issuer, registry, signed]));

  assert.deepEqual(received.problems, []);
  const message = received.messages.find(({ route }) => route === "/ipex/grant");
  const granted = message && readGrant(message);
  assert.ok(granted);
  assert.equal(received.issuances.get(granted.credentialSaid)?.credential.issuee, HOLDER);

  // Revoke it, a year later and in another process
  const stored = encode([issuer, registry, issuance]);
  const { identifiers, issuances } = await verify(stored);
  const loadedIssuer = identifiers.get(issuer.id);
  const loadedIssuance = issuances.get(credential.said);
  assert.ok(loadedIssuer && loadedIssuance);

  const revoking = loadedIssuance.revoke();
  const laterIssuer = Identifier.from(loadedIssuer.interact([revoking.seal]).sign(key));
  loadedIssuance.commit(revoking, laterIssuer);
  assert.equal(loadedIssuance.status, "revoked");

  const later = await verify(encode([laterIssuer, loadedIssuance]), received);
  assert.deepEqual(later.problems, []);
  assert.equal(later.issuances.get(credential.said)?.status, "revoked");
});
