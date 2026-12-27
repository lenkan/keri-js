import {
  digest,
  encode,
  generateKeyPair,
  Identifier,
  Registry,
  verify,
} from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();
const next = [key1.publicKeyDigest];
const acme = Identifier.from(
  Identifier.incept({ keys: [key0.publicKey], next }).sign(key0),
);
const alice = Identifier.incept({
  keys: [generateKeyPair().publicKey],
  next,
}).id;

// Create a registry, which records what is issued and revoked
const creating = Registry.incept(acme);
acme.commit(acme.interact([creating.seal]).sign(key0));
const registry = creating.anchor(acme);

// Issue a credential, by anchoring it in the log of Acme
const issuing = registry.issue({
  schema: digest("A badge with a name and a role"),
  issuee: alice,
  claims: { name: "Alice", role: "guest" },
});
const { credential } = issuing;
acme.commit(acme.interact([issuing.seal]).sign(key0));
const issuance = issuing.anchor(acme);

const issued = encode([acme, registry, issuance]);
const before = await verify(issued);
console.log("Claims:", credential.claims);
console.log("Status:", before.issuances.get(credential.said)?.status);

const revoking = issuance.revoke();
acme.commit(acme.interact([revoking.seal]).sign(key0));
issuance.commit(revoking, acme);
const revoked = encode([acme, registry, issuance]);

// Verify the old stream again, now that the revocation is known
const known = await verify(revoked);
const after = await verify(issued, known);
console.log("Status:", after.issuances.get(credential.said)?.status);
