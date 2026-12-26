import { generateKeyPair, incept } from "keri";
import { createReceiptor, MemoryStore, Witness } from "keri/witness";

const wan = "https://wan.example.com";
const wil = "https://wil.example.com";
const wes = "https://wes.example.com";

const offline = [wan];

// The witnesses run here, so `fetch` below calls them directly
const urls = [wan, wil, wes];
const witnesses = urls.map((url) => {
  const { privateKey } = generateKeyPair();
  return new Witness({ privateKey, url, store: new MemoryStore() });
});

const receiptor = createReceiptor({
  witnesses: Object.fromEntries(
    witnesses.map(({ identifier }, index) => [
      identifier,
      urls[index],
    ]),
  ),
  fetch: async (request) => {
    const { origin } = new URL(request.url);
    if (offline.includes(origin)) {
      throw new TypeError(`${origin} is offline`);
    }
    return witnesses[urls.indexOf(origin)].fetch(request);
  },
});

const key0 = generateKeyPair();
const key1 = generateKeyPair();
let event = incept({
  keys: [key0.publicKey],
  next: [key1.publicKeyDigest],
  witnesses: witnesses.map(({ identifier }) => identifier),
  witnessThreshold: 2,
}).sign(key0);

const { receipts, failures } = await receiptor.collect(event);
for (const receipt of receipts) {
  event = event.receipt(receipt);
}

console.log("Receipts:", receipts.length);
console.log("Failures:", failures.length);

if (event.complete) {
  console.log("Committed:", event.commit().identifier);
} else {
  console.log("Pending, no receipt from:", event.missing.receipts);
}
