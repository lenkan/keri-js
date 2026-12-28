import assert from "node:assert/strict";
import { test } from "node:test";
import { encode, generateKeyPair, Identifier, verify } from "keri";
import { grant, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, stores, loads and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  const icp = Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
  icp.sign(key);
  const acme = Identifier.from(icp);

  const registration = acme.createRegistry().sign(key);
  const registry = acme.commit(registration);

  const issuance = acme
    .issue({
      registry: registry.id,
      schema: SCHEMA,
      issuee: HOLDER,
      claims: { LEI: "5493001KJTIIGC8Y1R17" },
    })
    .sign(key);
  const credential = acme.commit(issuance);

  // Send it to the holder, with everything that proves it
  const exn = acme.exchange(grant({ credential, recipient: HOLDER })).sign(key);
  const received = await verify(encode([acme, registry, exn]));

  assert.deepEqual(received.problems, []);
  const message = received.messages.find(({ route }) => route === "/ipex/grant");
  const granted = message && readGrant(message);
  assert.ok(granted);
  assert.equal(received.credentials.get(granted.credentialSaid)?.issuee, HOLDER);

  // Revoke it, a year later and in another process
  const stored = encode([registry, issuance, issuance.acdc, issuance.iss]);
  const { identifiers, credentials } = await verify(stored);
  const loadedAcme = identifiers.get(acme.id);
  const loaded = credentials.get(credential.said);
  assert.ok(loadedAcme && loaded);

  const revocation = loadedAcme.revoke(loaded).sign(key);
  loadedAcme.commit(revocation);
  assert.equal(loaded.status, "revoked");

  const later = await verify(encode([loadedAcme, loaded]), received);
  assert.deepEqual(later.problems, []);
  assert.equal(later.credentials.get(credential.said)?.status, "revoked");
});
