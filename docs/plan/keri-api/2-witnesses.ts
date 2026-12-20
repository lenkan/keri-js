// Three witnesses, with receipts arriving one at a time. Two are enough. Only primitives: a controller does
// this by itself, see program 8.

import { type Encodable, encode, generateKeyPair, incept, parse, type ReceiptMessage, verify } from "keri";

interface WitnessAddress {
  identifier: string;
  url: string;
}

declare const w1: WitnessAddress;
declare const w2: WitnessAddress;
declare const w3: WitnessAddress;
declare const w4: WitnessAddress;

const first = generateKeyPair();
const second = generateKeyPair();
const third = generateKeyPair();

// Create
let inception = incept({
  keys: [first.publicKey],
  next: [second.publicKeyDigest],
  witnesses: [w1.identifier, w2.identifier, w3.identifier],
  witnessThreshold: 2,
});
inception = inception.addSignature(first.sign(inception.raw));
inception = inception.addReceipt(await requestReceipt(w1, [inception]));
// inception.missing.receipts is now w2 and w3
inception = inception.addReceipt(await requestReceipt(w2, [inception]));

let alice = inception.commit();

// The third receipt, after the commit
alice = alice.addReceipt(await requestReceipt(w3, [alice]));

// Replace a witness
let rotation = alice.rotate({
  keys: [second.publicKey],
  next: [third.publicKeyDigest],
  witnesses: [w2.identifier, w3.identifier, w4.identifier],
  witnessThreshold: 2,
});
rotation = rotation.addSignature(second.sign(rotation.raw));
const stored = encode([rotation]);

// The process restarts here. What was stored is still pending, so it continues where it was.
const { pending } = await verify([stored]);
const loaded = pending.get(alice.identifier);

if (loaded) {
  // The new witness needs the whole log, and not only the rotation
  const receipts = [
    await requestReceipt(w2, [loaded.message]),
    await requestReceipt(w3, [loaded.message]),
    await requestReceipt(w4, [loaded]),
  ];
  alice = loaded.addReceipt(...receipts).commit();
}

/** A witness receipts every event that it is sent. The last receipt is the one for the last event. */
async function requestReceipt(witness: WitnessAddress, items: Encodable[]): Promise<ReceiptMessage> {
  const response = await fetch(`${witness.url}/receipts`, { method: "POST", body: encode(items) });
  const messages = await Array.fromAsync(parse(await response.text()));
  const receipt = messages.findLast((message) => message.kind === "receipt");
  if (!receipt) {
    throw new Error(`No receipt from ${witness.identifier}`);
  }

  return receipt;
}
