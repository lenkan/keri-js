import assert from "node:assert";
import { test } from "node:test";
import { createCredential, createRegistry, encode, generateKeyPair, incept, issue, verify } from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// Program 5 of docs/plan/keri-api, and the credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  let issuer = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] })
    .sign(key)
    .commit();

  // A registry is a log of its own. The issuer only anchors its seal.
  const creating = createRegistry({ issuer });
  issuer = issuer
    .interact({ anchors: [creating.seal] })
    .sign(key)
    .commit();
  const registry = creating.addAnchor(issuer).commit();

  // A credential is a document, and its issuance is a log of its own
  const credential = createCredential({
    registry,
    schema: SCHEMA,
    issuee: HOLDER,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  });
  const issuing = issue(credential);
  issuer = issuer
    .interact({ anchors: [issuing.seal] })
    .sign(key)
    .commit();
  const issuance = issuing.addAnchor(issuer).commit();

  // Send it to the holder, with everything that proves it
  const signed = issuer
    .exchange(grant({ issuance, recipient: HOLDER }))
    .sign(key)
    .commit();
  const received = await verify([encode([issuer, registry, signed])]);

  assert.deepEqual(received.problems, []);
  const message = received.messages.find(({ route }) => route === "/ipex/grant");
  const granted = message && readGrant(message, received);
  assert.equal(granted?.issuance?.credential.issuee, HOLDER);

  // Revoke it, a year later and in another process
  const stored = encode([issuer, registry, issuance]);
  const { logs, issuances } = await verify([stored]);
  const loadedIssuer = logs.get(issuer.identifier);
  const loadedIssuance = issuances.get(credential.said);
  assert.ok(loadedIssuer && loadedIssuance);

  const revoking = loadedIssuance.revoke();
  const laterIssuer = loadedIssuer
    .interact({ anchors: [revoking.seal] })
    .sign(key)
    .commit();
  const revoked = revoking.addAnchor(laterIssuer).commit();
  assert.equal(revoked.status, "revoked");

  const later = await verify([received, encode([laterIssuer, revoked])]);
  assert.deepEqual(later.problems, []);
  assert.equal(later.issuances.get(credential.said)?.status, "revoked");
});
