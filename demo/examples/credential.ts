import {
  createCredential,
  createRegistry,
  digest,
  encode,
  generateKeyPair,
  Identifier,
  Issuance,
  incept,
  issue,
  Registry,
  verify,
} from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();
const next = [key1.publicKeyDigest];
const acme = Identifier.from(
  incept({ keys: [key0.publicKey], next }).sign(key0),
);
const alice = incept({
  keys: [generateKeyPair().publicKey],
  next,
}).id;

// Create a registry, which records what is issued and revoked
const creating = createRegistry(acme);
acme.commit(acme.interact([creating.seal]).sign(key0));
const registry = Registry.from(creating.anchor(acme));

const credential = createCredential({
  registry,
  schema: digest("A badge with a name and a role"),
  issuee: alice,
  claims: { name: "Alice", role: "guest" },
});

// Issue it, by anchoring it in the log of Acme
const issuing = issue(credential);
acme.commit(acme.interact([issuing.seal]).sign(key0));
const issuance = Issuance.from(issuing.anchor(acme));

const issued = encode([acme, registry, issuance]);
const before = await verify([issued]);
console.log("Claims:", credential.claims);
console.log("Status:", before.issuances.get(credential.said)?.status);

const revoking = issuance.revoke();
acme.commit(acme.interact([revoking.seal]).sign(key0));
issuance.commit(revoking.anchor(acme));
const revoked = encode([acme, registry, issuance]);

// Verify the old stream again, now that the revocation is known
const known = await verify([revoked]);
const after = await verify([known, issued]);
console.log("Status:", after.issuances.get(credential.said)?.status);
