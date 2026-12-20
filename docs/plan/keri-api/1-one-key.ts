// One key: create, interact, rotate, store and load.

import { digest, encode, generateKeyPair, incept, verify } from "keri";

declare const contract: Uint8Array;

const first = generateKeyPair();
const second = generateKeyPair();
const third = generateKeyPair();

// Create
const inception = incept({ keys: [first.publicKey], next: [second.publicKeyDigest] });
let alice = inception.addSignature(first.sign(inception.raw)).commit();

// Commit to a document
const interaction = alice.interact({ anchors: [{ digest: digest(contract) }] });
alice = interaction.addSignature(first.sign(interaction.raw)).commit();

// Rotate. The new key signs.
const rotation = alice.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
alice = rotation.addSignature(second.sign(rotation.raw)).commit();

// Store and load
const stored = encode([alice]);
const { logs } = await verify([stored]);
export const loaded = logs.get(alice.identifier);
