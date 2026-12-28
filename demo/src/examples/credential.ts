import {
  digest,
  encode,
  generateKeyPair,
  Identifier,
  verify,
} from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();
const next = [key1.publicKeyDigest];
const icp = Identifier.incept({ keys: [key0.publicKey], next });
icp.sign(key0);
const acme = Identifier.from(icp);
const alice = Identifier.incept({
  keys: [generateKeyPair().publicKey],
  next,
}).id;

// Create a registry, which records what is issued and revoked
const registration = acme.createRegistry();
registration.sign(key0);
const registry = acme.commit(registration);

// Issue a credential, by anchoring it in the log of Acme
const issuance = acme.issue({
  registry: registry.id,
  schema: digest("A badge with a name and a role"),
  issuee: alice,
  claims: { name: "Alice", role: "guest" },
});
issuance.sign(key0);
const credential = acme.commit(issuance);

const issued = encode([acme, registry, credential]);
const before = await verify(issued);
console.log("Claims:", credential.claims);
console.log(
  "Status:",
  before.credentials.get(credential.said)?.status,
);

const revocation = acme.revoke(credential);
revocation.sign(key0);
acme.commit(revocation);
const revoked = encode([acme, registry, credential]);

// Verify the old stream again, now that the revocation is known
const known = await verify(revoked);
const after = await verify(issued, known);
console.log(
  "Status:",
  after.credentials.get(credential.said)?.status,
);
