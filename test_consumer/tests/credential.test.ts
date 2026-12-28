import assert from "node:assert/strict";
import { test } from "node:test";
import { Credential, encode, generateKeyPair, Identifier, Registry, SignedMessage, verify } from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  const icp = Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
  const acme = Identifier.from(icp.sign(key));

  // A registry is a log of its own. The issuer only anchors its seal.
  const vcp = Registry.incept(acme);
  acme.commit(acme.interact([vcp]).sign(key));
  const registry = Registry.from(vcp, acme);

  // The credential and its issuance
  const iss = Credential.issue({
    issuer: acme.id,
    registry: registry.id,
    schema: SCHEMA,
    issuee: HOLDER,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  });
  acme.commit(acme.interact([iss]).sign(key));
  const credential = Credential.from(iss, acme);

  // Send it to the holder, with everything that proves it
  const signed = SignedMessage.from(acme.exchange(grant({ credential, recipient: HOLDER })).sign(key));
  const received = await verify(encode([acme, registry, signed]));

  assert.deepEqual(received.problems, []);
  const message = received.messages.find(({ route }) => route === "/ipex/grant");
  const granted = message && readGrant(message);
  assert.ok(granted);
  assert.equal(received.credentials.get(granted.credentialSaid)?.issuee, HOLDER);

  // Revoke it, a year later and in another process
  const stored = encode([acme, registry, credential]);
  const { identifiers, credentials } = await verify(stored);
  const loadedAcme = identifiers.get(acme.id);
  const loaded = credentials.get(credential.said);
  assert.ok(loadedAcme && loaded);

  const rev = loaded.revoke();
  loadedAcme.commit(loadedAcme.interact([rev]).sign(key));
  loaded.commit(rev, loadedAcme);
  assert.equal(loaded.status, "revoked");

  const later = await verify(encode([loadedAcme, loaded]), received);
  assert.deepEqual(later.problems, []);
  assert.equal(later.credentials.get(credential.said)?.status, "revoked");
});
