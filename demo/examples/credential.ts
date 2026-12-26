import {
  createCredential,
  createRegistry,
  digest,
  encode,
  generateKeyPair,
  incept,
  issue,
  revoke,
  verify,
} from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();
const next = [key1.publicKeyDigest];
let acme = incept({ keys: [key0.publicKey], next })
  .sign(key0)
  .commit();
const alice = incept({
  keys: [generateKeyPair().publicKey],
  next,
}).identifier;

// Create a registry, which records what is issued and revoked
const creating = createRegistry(acme);
acme = acme.interact([creating.seal]).sign(key0).commit();
const registry = creating.anchor(acme).commit();

const credential = createCredential({
  registry,
  schema: digest("A badge with a name and a role"),
  issuee: alice,
  claims: { name: "Alice", role: "guest" },
});

// Issue it, by anchoring it in the log of Acme
const issuing = issue(credential);
acme = acme.interact([issuing.seal]).sign(key0).commit();
const issuance = issuing.anchor(acme).commit();

const issued = encode([acme, registry, issuance]);
const before = await verify([issued]);
console.log("Claims:", credential.claims);
console.log("Status:", before.issuances.get(credential.said)?.status);

const revoking = revoke(issuance);
acme = acme.interact([revoking.seal]).sign(key0).commit();
const revoked = encode([
  acme,
  registry,
  revoking.anchor(acme).commit(),
]);

// Verify the old stream again, now that the revocation is known
const known = await verify([revoked]);
const after = await verify([known, issued]);
console.log("Status:", after.issuances.get(credential.said)?.status);
