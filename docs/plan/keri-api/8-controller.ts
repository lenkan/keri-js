// Programs 1, 2, 4, 5 and the identifier of the witness, with a controller.

import {
  createCredential,
  createRegistry,
  digest,
  ed25519Signer,
  encode,
  encodePublicKey,
  issue,
  type KeyEventLog,
} from "keri";
import { Controller, type Keystore, type Store } from "keri/controller";
import { grant } from "keri/ipex";

declare const contract: Uint8Array;
declare const holder: string;
declare const schema: string;
declare const keystore: Keystore; // For a CLI: an encrypted file
declare const store: Store;
declare function requestApproval(log: Uint8Array): Promise<KeyEventLog>;
declare function send(recipient: string, stream: Uint8Array): Promise<void>;

const controller = new Controller({ keystore, store });

// ---- One key, no witnesses. Every event is complete at once.

const { identifier: alice } = await controller.incept();
await controller.interact(alice, { anchors: [{ digest: digest(contract) }] });
await controller.rotate(alice);

// ---- Two witnesses

const w1 = await controller.introduce("https://w1.example.com/oobi");
const w2 = await controller.introduce("https://w2.example.com/oobi");

let event = await controller.incept({ witnesses: [w1, w2] });
const issuer = event.identifier;

if (event.missing.receipts.length > 0) {
  event = await controller.receipt(issuer);
}

if (!event.complete) {
  // A witness is down. The event is stored, so call `receipt` again later, also after a restart.
}

// ---- A credential. The controller only anchors the seals.

const creating = createRegistry({ issuer });
await controller.interact(issuer, { anchors: [creating.seal] });
await controller.receipt(issuer);
const registry = creating.addAnchor(await controller.load(issuer)).commit();

const issuing = issue(createCredential({ registry, schema, issuee: holder, claims: { LEI: "5493001KJTIIGC8Y1R17" } }));
await controller.interact(issuer, { anchors: [issuing.seal] });
await controller.receipt(issuer);
const log = await controller.load(issuer);
const issuance = issuing.addAnchor(log).commit();

const message = await controller.sign(log.exchange(grant({ issuance, recipient: holder })));
await send(holder, encode([log, registry, message.commit()]));

// ---- A delegated identifier

const company = await controller.introduce("https://w1.example.com/oobi/EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC");
const inception = await controller.incept({ version: 2, delegator: company });
await controller.addAnchor(inception.identifier, await requestApproval(encode([inception])));

// ---- The identifier of a witness, from a seed. Made again at every start, so nothing has to be kept.

declare const seed: Uint8Array;
declare const memory: Store;

const signer = ed25519Signer(seed, { nonTransferable: true });
const witness = new Controller({
  keystore: {
    create: async () => signer.publicKey,
    list: async () => [signer.publicKey],
    sign: async (_publicKey, raw) => signer.sign(raw).signature,
  },
  store: memory,
});

const me = (await witness.incept({ version: 2, nonTransferable: true })).commit();
const location = me.reply({ route: "/loc/scheme", data: { eid: me.identifier, url: "https://w1.example.com" } });
export const signedLocation = (await witness.sign(location)).commit();

// ---- A keystore for the browser. The private keys cannot be read, not even by this code.

declare const database: {
  put(publicKey: string, key: CryptoKey): Promise<void>;
  get(publicKey: string): Promise<CryptoKey>;
  keys(): Promise<string[]>;
}; // IndexedDB, since localStorage cannot hold a CryptoKey

export const browserKeystore: Keystore = {
  async create(options) {
    const { publicKey, privateKey } = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    const encoded = encodePublicKey(new Uint8Array(await crypto.subtle.exportKey("raw", publicKey)), options);
    await database.put(encoded, privateKey);
    return encoded;
  },
  list() {
    return database.keys();
  },
  async sign(publicKey, raw) {
    const key = await database.get(publicKey);
    return new Uint8Array(await crypto.subtle.sign("Ed25519", key, new Uint8Array(raw)));
  },
};
