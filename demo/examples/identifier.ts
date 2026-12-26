import { encode, generateKeyPair, incept, verify } from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();

// Only a digest of the next key is published
let alice = incept({
  keys: [key0.publicKey],
  next: [key1.publicKeyDigest],
})
  .sign(key0)
  .commit();

console.log("Identifier:", alice.identifier);
console.log("Key:", alice.state.keys[0]);

// Rotate to the next key
const key2 = generateKeyPair();
alice = alice
  .rotate({
    keys: [key1.publicKey],
    next: [key2.publicKeyDigest],
  })
  .sign(key1)
  .commit();

console.log("New key:", alice.state.keys[0]);

// Encode the log, and verify it as someone else would
const { logs } = await verify([encode([alice])]);
const verified = logs.get(alice.identifier);

console.log("Verified:", verified?.identifier);
console.log("Events:", verified?.events.length);
