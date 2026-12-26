# keri

KERI (Key Event Receipt Infrastructure) for JavaScript: key event logs, ACDC credentials, signed messages and CESR streams.

It does no I/O. You bring the network and the storage.

[Try it in your browser](https://lenkan.dev/keri-js/). The programs on that page are in [`demo/examples`](demo/examples), and run on Node.js too.

## Install

```sh
npm install keri
```

Runs on Node.js 22 or later, on Deno and in the browser.

## Usage

### Create an identifier

```ts
import { generateKeyPair, incept } from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();

let log = incept({ keys: [key0.publicKey], next: [key1.publicKeyDigest] })
  .sign(key0)
  .commit();
log.identifier; // "E…"
```

An event is pending until it has its signatures, receipts and anchor. `missing` says what it lacks, and `commit` throws until nothing is missing. Evidence is verified when it is added.

`threshold` and `nextThreshold` take a count or weights such as `["1/2", "1/2", "1/2"]`. By default every key has to sign.

### Rotate and anchor

```ts
const key2 = generateKeyPair();

log = log
  .rotate({ keys: [key1.publicKey], next: [key2.publicKeyDigest] })
  .sign(key1)
  .commit();
log = log
  .interact([{ kind: "digest", digest: digest(document) }])
  .sign(key1)
  .commit();
```

### Sign with WebCrypto, an HSM or a KMS

`sign` also takes a signature of `raw` that was made somewhere else:

```ts
const key = await crypto.subtle.generateKey("Ed25519", false, ["sign"]);
const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));

const inception = incept({ keys: [publicKey], next: [nextDigest] });
const signature = await crypto.subtle.sign("Ed25519", key.privateKey, inception.raw);
const log = inception.sign({ publicKey, signature }).commit();
```

### Sign on several machines

```ts
// On another machine: look at pending.anchors before you sign
const pending = propose(message, log); // without a log for an inception
send(encode([pending.sign(myKey).message]));

// Back at the one who proposed the event
log = event.merge(reply).commit();
```

### Collect witness receipts

```ts
import { createReceiptor } from "keri/witness";

const receiptor = createReceiptor({
  fetch,
  witnesses: { [w1]: "https://w1.example.com", [w2]: "https://w2.example.com", [w3]: "https://w3.example.com" },
});

let event = incept({ keys, next, witnesses: [w1, w2, w3], witnessThreshold: 2 }).sign(key0);
// Store `event` before you send it, so that you never sign another one in its place

const { receipts, failures } = await receiptor.collect(event);
for (const receipt of receipts) {
  event = event.receipt(receipt);
}
const log = event.commit();
```

`collect` also gives each witness the receipts of the others, and the earlier events to one that lacks them. When `failures` leaves you with too few receipts, call it again. `log.receipt` takes one that arrives after the commit.

### Delegate

```ts
const event = incept({ keys, next, delegator: company.identifier }).sign(key0);

company = company.interact([event.seal]).sign(companyKey).commit();
const team = event.anchor(company).commit();
```

### Issue and revoke a credential

A registry and an issuance are not signed. The issuer anchors them in its log instead.

```ts
import { createCredential, createRegistry, encode, issue, revoke } from "keri";
import { grant } from "keri/ipex";

const creating = createRegistry(issuer);
issuer = issuer.interact([creating.seal]).sign(key0).commit();
const registry = creating.anchor(issuer).commit();

const credential = createCredential({ registry, schema, issuee: holder, claims: { LEI: "5493001KJTIIGC8Y1R17" } });
const issuing = issue(credential);
issuer = issuer.interact([issuing.seal]).sign(key0).commit();
const issuance = issuing.anchor(issuer).commit();

const message = issuer
  .exchange(grant({ issuance, recipient: holder }))
  .sign(key0)
  .commit();
send(encode([issuer, registry, message]));

const revoking = revoke(issuance);
issuer = issuer.interact([revoking.seal]).sign(key0).commit();
const revoked = revoking.anchor(issuer).commit();
```

The holder answers with `holder.exchange(admit(message.said))`. `log.exchange`, `log.reply` and `log.query` make any other signed message.

### Verify what you receive

```ts
import { verify } from "keri";
import { readGrant } from "keri/ipex";

const known = await verify([stored]);
const result = await verify([known, received]);

result.logs; // by identifier, as are `pending` and `registries`
result.issuances; // by the SAID of the credential
result.messages; // signed messages that are new
result.changed; // the keys of what to store
result.problems; // what did not verify, as { kind, subject, detail }

const message = result.messages.find(({ route }) => route === "/ipex/grant");
const presented = message && readGrant(message);
const issuance = presented && result.issuances.get(presented.credentialSaid);
issuance?.status; // "issued", and no issuance when the credential did not verify
```

Then check what `verify` cannot know:

- You trust `issuance.credential.issuer`, and `schema` is the one you expect. Claims are not validated against it.
- `presented.recipient` is you.
- `presented.sender` is the issuee when a credential is presented, or the issuer when it is issued to you.
- `message.current` is true. Otherwise it is signed with keys that have been rotated away.

What you know wins over what you receive, so nobody can hide a revocation you have seen.

### Save and restore

```ts
await save(encode([event])); // a log, or a pending event with the log before it

const { logs, pending } = await verify([await load()]);
logs.get(event.identifier); // the part that is complete
pending.get(event.identifier)?.missing;
```

### Resolve an OOBI

```ts
const response = await fetch(oobi);
const { logs, messages } = await verify([response.body]);

const witness = logs.get(response.headers.get("Keri-Aid"));
const [location] = messages
  .filter(({ route, sender }) => route === "/loc/scheme" && sender === witness.identifier)
  .sort((a, b) => b.timestamp - a.timestamp); // the newest one counts
location.data.url; // "https://w1.example.com"
```

The OOBI of a controller also has the location of its witness, signed by that witness. Resolve the witness first, and pass the result to `verify` too.

### Read and write streams

```ts
import { encode, parse } from "keri";

for await (const message of parse(encode([log]))) {
  message.kind; // "key-event"
}
```

`parse` does not verify anything. `keri/cesr` reads and writes the CESR frames below the messages.

## Run a witness

```ts
import { MemoryStore, Witness } from "keri/witness";

const witness = new Witness({
  privateKey, // 32 bytes
  url: "https://witness.example.com",
  store: new MemoryStore(), // loses everything on restart
});

Deno.serve(witness.fetch);
witness.oobi; // "https://witness.example.com/oobi/B…"
```

A witness is also a mailbox. The owner asks for its messages with a signed query:

```ts
import { createRequest, readMailbox } from "keri/witness";

const query = log
  .query({ route: "mbx", query: { src: witness.identifier, i: log.identifier, topics: { "/credential": 0 } } })
  .sign(key0)
  .commit();

const response = await fetch(createRequest("https://witness.example.com", query.message));
for await (const { id, message } of readMailbox(response)) {
  // The next time, ask from the last `id` plus one
}
```

A deployment needs a durable `Store`, such as the one over Deno KV in [`examples/witness-deno-deploy`](examples/witness-deno-deploy).

## Compatibility

Tested against KERIpy 1.3.6, and 2.1.0.dev3 for KERI v2. `incept({ version: 2 })` makes a v2 log. Credentials are v1 only.

Not supported: keys other than Ed25519, groups of weights in a threshold, and recovery and reserve rotations. [`docs/specs`](docs/specs) has the details.

## Development

```sh
npm install
npm run lint
npm run check           # types
npm run test
npm run test:vector     # vectors made by KERIpy
npm run test:consumer   # the package, as a dependent sees it
npm run test:deno
npm run test:interop    # against a running KERIpy, in .venv
npm run demo            # the demo page, on a local server
npm run test:demo
```

[`fixtures/README.md`](fixtures/README.md) says how to set up `.venv` and make the vectors.
