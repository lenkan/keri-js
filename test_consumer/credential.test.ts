import assert from "node:assert";
import { test } from "node:test";
import {
  createCredential,
  createRegistry,
  encode,
  generateKeyPair,
  incept,
  issue,
  type KeyEventLog,
  type PendingEvent,
  type Signer,
  verify,
} from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

/** For one key in memory and no witnesses */
function sign(event: PendingEvent, signer: Signer): KeyEventLog {
  return event.addSignature(signer.sign(event.raw)).commit();
}

// Program 5 of docs/plan/keri-api, and the credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  let issuer = sign(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }), key);

  // A registry is a log of its own. The issuer only anchors its seal.
  const creating = createRegistry({ issuer: issuer.identifier });
  issuer = sign(issuer.interact({ anchors: [creating.seal] }), key);
  const registry = creating.addAnchor(issuer).commit();

  // A credential is a document, and its issuance is a log of its own
  const credential = createCredential({
    registry,
    schema: SCHEMA,
    issuee: HOLDER,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  });
  const issuing = issue(credential);
  issuer = sign(issuer.interact({ anchors: [issuing.seal] }), key);
  const issuance = issuing.addAnchor(issuer).commit();

  // Send it to the holder, with everything that proves it
  const message = issuer.exchange(grant({ issuance, recipient: HOLDER }));
  const signed = message.addSignature(key.sign(message.raw)).commit();
  const received = await verify([encode([issuer, registry, signed])]);

  assert.deepEqual(received.problems, []);
  assert.equal(received.issuances.get(credential.said)?.credential.issuee, HOLDER);
  assert.equal(readGrant(received.messages[0])?.credential, credential.said);

  // Revoke it, a year later and in another process
  const stored = encode([issuer, registry, issuance]);
  const { logs, issuances } = await verify([stored]);
  const loadedIssuer = logs.get(issuer.identifier);
  const loadedIssuance = issuances.get(credential.said);
  assert.ok(loadedIssuer && loadedIssuance);

  const revoking = loadedIssuance.revoke();
  const laterIssuer = sign(loadedIssuer.interact({ anchors: [revoking.seal] }), key);
  const revoked = revoking.addAnchor(laterIssuer).commit();
  assert.equal(revoked.status, "revoked");

  const later = await verify([received, encode([laterIssuer, revoked])]);
  assert.deepEqual(later.problems, []);
  assert.equal(later.issuances.get(credential.said)?.status, "revoked");
});
