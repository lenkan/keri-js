import assert from "node:assert/strict";
import { test } from "node:test";
import {
  createCredential,
  createRegistry,
  encode,
  generateKeyPair,
  Identifier,
  Issuance,
  incept,
  issue,
  Registry,
  SignedMessage,
  verify,
} from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  let issuer = Identifier.from(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));

  // A registry is a log of its own. The issuer only anchors its seal.
  const creating = createRegistry(issuer);
  issuer = Identifier.from(issuer.interact([creating.seal]).sign(key));
  const registry = Registry.from(creating.anchor(issuer));

  // A credential is a document, and its issuance is a log of its own
  const credential = createCredential({
    registry,
    schema: SCHEMA,
    issuee: HOLDER,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  });
  const issuing = issue(credential);
  issuer = Identifier.from(issuer.interact([issuing.seal]).sign(key));
  const issuance = Issuance.from(issuing.anchor(issuer));

  // Send it to the holder, with everything that proves it
  const signed = SignedMessage.from(issuer.exchange(grant({ issuance, recipient: HOLDER })).sign(key));
  const received = await verify([encode([issuer, registry, signed])]);

  assert.deepEqual(received.problems, []);
  const message = received.messages.find(({ route }) => route === "/ipex/grant");
  const granted = message && readGrant(message);
  assert.ok(granted);
  assert.equal(received.issuances.get(granted.credentialSaid)?.credential.issuee, HOLDER);

  // Revoke it, a year later and in another process
  const stored = encode([issuer, registry, issuance]);
  const { identifiers: logs, issuances } = await verify([stored]);
  const loadedIssuer = logs.get(issuer.id);
  const loadedIssuance = issuances.get(credential.said);
  assert.ok(loadedIssuer && loadedIssuance);

  const revoking = loadedIssuance.revoke();
  const laterIssuer = Identifier.from(loadedIssuer.interact([revoking.seal]).sign(key));
  const revoked = Issuance.from(revoking.anchor(laterIssuer));
  assert.equal(revoked.status, "revoked");

  const later = await verify([received, encode([laterIssuer, revoked])]);
  assert.deepEqual(later.problems, []);
  assert.equal(later.issuances.get(credential.said)?.status, "revoked");
});
