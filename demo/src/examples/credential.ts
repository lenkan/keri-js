import {
  Credential,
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
const icp = Identifier.incept({ keys: [key0.publicKey], next });
const acme = Identifier.from(icp.sign(key0));
const alice = Identifier.incept({
  keys: [generateKeyPair().publicKey],
  next,
}).id;

// Create a registry, which records what is issued and revoked
const vcp = Registry.incept(acme);
acme.commit(acme.interact([vcp]).sign(key0));
const registry = Registry.from(vcp, acme);

// Issue a credential, by anchoring it in the log of Acme
const iss = Credential.issue({
  issuer: acme.id,
  registry: registry.id,
  schema: digest("A badge with a name and a role"),
  issuee: alice,
  claims: { name: "Alice", role: "guest" },
});
acme.commit(acme.interact([iss]).sign(key0));
const credential = Credential.from(iss, acme);

const issued = encode([acme, registry, credential]);
const before = await verify(issued);
console.log("Claims:", credential.claims);
console.log(
  "Status:",
  before.credentials.get(credential.said)?.status,
);

const rev = credential.revoke();
acme.commit(acme.interact([rev]).sign(key0));
credential.commit(rev, acme);
const revoked = encode([acme, registry, credential]);

// Verify the old stream again, now that the revocation is known
const known = await verify(revoked);
const after = await verify(issued, known);
console.log(
  "Status:",
  after.credentials.get(credential.said)?.status,
);
