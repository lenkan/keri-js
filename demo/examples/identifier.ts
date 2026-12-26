import {
  encode,
  generateKeyPair,
  Identifier,
  incept,
  verify,
} from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();

// Only a digest of the next key is published
const inception = incept({
  keys: [key0.publicKey],
  next: [key1.publicKeyDigest],
}).sign(key0);
const alice = Identifier.from(inception);

console.log("Identifier:", alice.id);
console.log("Key:", alice.state.keys[0]);

// Rotate to the next key
const key2 = generateKeyPair();
const rotation = alice
  .rotate({
    keys: [key1.publicKey],
    next: [key2.publicKeyDigest],
  })
  .sign(key1);
alice.commit(rotation);

console.log("New key:", alice.state.keys[0]);

// Encode the log, and verify it as someone else would
const { identifiers } = await verify([encode([alice])]);
const verified = identifiers.get(alice.id);

console.log("Verified:", verified?.id);
console.log("Events:", verified?.events.length);
