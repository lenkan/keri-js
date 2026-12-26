import { encode, generateKeyPair, incept, verify } from "keri";

const key = generateKeyPair();
const next = generateKeyPair();

// Only a digest of the next key is published
let alice = incept({
  keys: [key.publicKey],
  next: [next.publicKeyDigest],
})
  .sign(key)
  .commit();

console.log("Identifier:", alice.identifier);
console.log("Key:", alice.state.keys[0]);

// Rotate to the next key
const following = generateKeyPair();
alice = alice
  .rotate({
    keys: [next.publicKey],
    next: [following.publicKeyDigest],
  })
  .sign(next)
  .commit();

console.log("New key:", alice.state.keys[0]);

// Encode the log, and verify it as someone else would
const { logs } = await verify([encode([alice])]);
const verified = logs.get(alice.identifier);

console.log("Verified:", verified?.identifier);
console.log("Events:", verified?.events.length);
