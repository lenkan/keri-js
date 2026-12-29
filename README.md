# keri

KERI (Key Event Receipt Infrastructure) for JavaScript and TypeScript: key event logs, ACDC credentials, signed messages and CESR streams.

It does no I/O. You bring the network and the storage.

It has no cryptography of its own. It uses [`@noble/curves`](https://github.com/paulmillr/noble-curves) and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes), which are its only dependencies. `keri/cesr` imports nothing at all: it reads and writes digests and signatures, but does not verify them.

[Try it in your browser](https://lenkan.dev/keri-js/). The programs on that page are in [`demo/src/examples`](demo/src/examples), and run on Node.js too. [The vLEI page](https://lenkan.dev/keri-js/vlei/) verifies the public logs of GLEIF.

## Install

```sh
npm install keri
```

Runs on Node.js 22 or later, on Deno and in the browser.

## Usage

### Create an identifier

```ts
import { generateKeyPair, Identifier } from "keri";

const key0 = generateKeyPair();
const key1 = generateKeyPair();

const icp = Identifier.incept({ keys: [key0.publicKey], next: [key1.publicKeyDigest] });
const alice = Identifier.from(icp.sign(key0));
alice.id; // "E…"
```

An `Identifier` is a verified key event log. An event is pending until it has its signatures, receipts and anchor. `missing` says what it lacks, and `from` and `commit` throw until nothing is missing. Evidence is verified when it is added.

`commit` is the only thing that changes an identifier. It takes the next event, or one that is there already with more evidence, and throws on an event that disagrees with the log.

`threshold` and `nextThreshold` take a count or weights such as `["1/2", "1/2", "1/2"]`. By default every key has to sign.

### Rotate and anchor

```ts
const key2 = generateKeyPair();

alice.commit(alice.rotate({ keys: [key1.publicKey], next: [key2.publicKeyDigest] }).sign(key1));
alice.commit(alice.interact([{ kind: "digest", digest: digest(document) }]).sign(key1));
```

### Sign with WebCrypto, an HSM or a KMS

`sign` also takes a signature of `raw` that was made somewhere else:

```ts
const key = await crypto.subtle.generateKey("Ed25519", false, ["sign"]);
const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));

const icp = Identifier.incept({ keys: [publicKey], next: [nextDigest] });
const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key.privateKey, icp.raw));
const alice = Identifier.from(icp.sign({ publicKey, signature }));
```

### Sign on several machines

```ts
// On another machine: look at pending.anchors before you sign
const [message] = await Array.fromAsync(parse(received));
const pending = propose(message, alice); // without an identifier for an inception
send(encode([pending.sign(myKey).message]));

// Back at the one who proposed the event
const [reply] = await Array.fromAsync(parse(replied));
alice.commit(event.attach(reply));
```

### Collect witness receipts

```ts
import { createReceiptor } from "keri/controller";

const receiptor = createReceiptor({
  fetch,
  witnesses: { [w1]: "https://w1.example.com", [w2]: "https://w2.example.com", [w3]: "https://w3.example.com" },
});

let icp = Identifier.incept({ keys, next, witnesses: [w1, w2, w3], witnessThreshold: 2 }).sign(key0);
// Store `icp` before you send it, so that you never sign another one in its place

const { receipts, failures } = await receiptor.collect(icp);
icp = icp.attach(...receipts);
const alice = Identifier.from(icp);
```

`collect` also gives each witness the receipts of the others, and the earlier events to one that lacks them. When `failures` leaves you with too few receipts, call it again. For a receipt that arrives after the commit, `alice.commit(icp.attach(receipt))`.

### Delegate

```ts
const dip = Identifier.incept({ keys, next, delegator: company.id }).sign(key0);

company.commit(company.interact([dip]).sign(companyKey));
const team = Identifier.from(dip.anchor(company));
```

### Issue and revoke a credential

There are three kinds of log. `from` starts one, and `commit` continues it.

| Log           | First event                   | It needs                           | `from` gives                 | Next events                    |
| ------------- | ----------------------------- | ---------------------------------- | ---------------------------- | ------------------------------ |
| Key event log | `icp = Identifier.incept(…)`  | signatures, receipts               | `Identifier.from(icp)`       | `alice.commit(rot)`            |
| Registry      | `vcp = Registry.incept(acme)` | an anchor in the log of the issuer | `Registry.from(vcp, acme)`   | none                           |
| Credential    | `iss = Credential.issue(…)`   | an anchor in the log of the issuer | `Credential.from(iss, acme)` | `credential.commit(rev, acme)` |

`vcp`, `iss` and `rev` are not signed. The issuer anchors them in its log instead. A `Credential` is the ACDC together with its issuance and revocation. The ACDC alone is `credential.acdc`, or `iss.acdc` before it is anchored, and its fields are in `acdc.body`.

```ts
import { Credential, encode, Registry, SignedMessage } from "keri";
import { grant } from "keri/ipex";

// Once
const vcp = Registry.incept(acme);
acme.commit(acme.interact([vcp]).sign(key0));
const registry = Registry.from(vcp, acme);

const iss = Credential.issue({
  issuer: acme.id,
  registry: registry.id,
  schema,
  issuee: holder,
  claims: { LEI: "5493001KJTIIGC8Y1R17" },
});
acme.commit(acme.interact([iss]).sign(key0));
const credential = Credential.from(iss, acme);

const message = SignedMessage.from(acme.exchange(grant({ credential, recipient: holder })).sign(key0));
send(encode([acme, registry, message]));

const rev = credential.revoke();
acme.commit(acme.interact([rev]).sign(key0));
credential.commit(rev, acme);
credential.status; // "revoked"
```

Store `vcp`, `iss` and `rev` with `encode` before you anchor them, so that what the log of the issuer anchors cannot get lost. `encode([iss])` has the ACDC too, and `verify` finds the anchor when you load them.

Anchor one of them in each interaction. KERIpy does not accept a registry or credential event that shares one with another seal.

The holder answers with `holder.exchange(admit(message.said))`. `exchange`, `reply` and `query` on an identifier make any other signed message.

### Verify what you receive

```ts
import { verify } from "keri";
import { readGrant } from "keri/ipex";

const known = await verify(stored);
const result = await verify(received, known);

result.identifiers; // by their `id`, as are `pending` and `registries`
result.credentials; // by their `said`
result.messages; // signed messages that are new
result.changed; // the keys of what to store
result.problems; // what did not verify, as { kind, subject, detail }

const message = result.messages.find(({ route }) => route === "/ipex/grant");
const presented = message && readGrant(message);
const credential = presented && result.credentials.get(presented.credentialSaid);
credential?.status; // "issued", and no credential when it did not verify
```

Then check what `verify` cannot know:

- You trust `credential.issuer`, and `schema` is the one you expect. Claims are not validated against it.
- `presented.recipient` is you.
- `presented.sender` is the issuee when a credential is presented, or the issuer when it is issued to you.
- `message.current` is true. Otherwise it is signed with keys that have been rotated away.

Always pass what you know. It wins over what you receive, so nobody can hide a revocation you have seen. Without it, a sender can leave the revocation out, together with the event of the issuer that anchors it, and the credential looks issued. When the log of the issuer has that event and the revocation is missing, the credential is not in `credentials`, and `problems` says why.

`result` is what you know the next time. Keep it only when you accept what you received: anyone can make an identifier that verifies. It has the identifiers, pending events, registries and credentials of both, but not a message or a credential that could not be verified yet. `known` can also be a list, such as `[alice]`.

### Save and restore

```ts
await save(encode([event])); // an identifier, or a pending event with the log before it

const { identifiers, pending } = await verify(await load());
identifiers.get(event.id); // the part that is complete
pending.get(event.id)?.missing;
```

### Resolve an OOBI

```ts
const response = await fetch(oobi);
const { identifiers, messages } = await verify(response.body);

const witness = identifiers.get(response.headers.get("Keri-Aid"));
const [location] = messages
  .filter(({ route, sender }) => route === "/loc/scheme" && sender === witness.id)
  .sort((a, b) => b.timestamp - a.timestamp); // the newest one counts
location.data.url; // "https://w1.example.com"
```

The OOBI of a controller also has the location of its witness, signed by that witness. Resolve the witness first, and pass the result to `verify` as what is known.

### Read and write streams

```ts
import { encode, parse } from "keri";

for await (const message of parse(encode([alice]))) {
  message.kind; // "key-event"
}
```

`parse` does not verify anything. In `keri/cesr`, `parse` gives any message with its attachments as CESR groups, and `Decoder` and `Encoder` read and write the frames.

## Run a controller

`Controller` does the above for you: it makes the keys, stores the logs, and never signs two events with the same sequence number.

```ts
import { Controller, MemoryKeystore } from "keri/controller";
import { MemoryStore } from "keri/store";

const controller = new Controller({
  keystore: new MemoryKeystore(), // both lose everything on restart
  store: new MemoryStore(),
  fetch,
});

const witness = await controller.introduce("https://witness.example.com/oobi/B…");

const { id } = await controller.incept({ witnesses: [witness.id] });
const { event, failures } = await controller.receipt(id);
event.complete; // when it is not, call `receipt` again

await controller.rotate(id);
await controller.receipt(id);

const alice = await controller.load(id); // an `Identifier`
const message = await controller.sign(alice.exchange({ route: "/hello", recipient }));
```

`incept`, `rotate` and `interact` store the event before anyone else sees it. Until it is complete no other event can follow it, and `loadPending` gives it back, also after a restart.

A delegated event also waits for its delegator. Send `event.seal` to it, and when it is anchored, `introduce` the delegator again.

The private keys stay in the `Keystore`: an interface with `create`, `list` and `sign`, for a KMS, an encrypted file or WebCrypto. A `Store` that several processes share must have an atomic `create`.

## Run a witness

```ts
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";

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
import { SignedMessage } from "keri";
import { createRequest, readMailbox } from "keri/controller";

const query = SignedMessage.from(
  alice.query({ route: "mbx", query: { src: witness.id, i: alice.id, topics: { "/credential": 0 } } }).sign(key0),
);

const request = createRequest("https://witness.example.com", query.message, { destination: witness.id });
const response = await fetch(request);
for await (const { id, message } of readMailbox(response)) {
  // The next time, ask from the last `id` plus one
}
```

A deployment needs a durable `Store`, such as the one over Deno KV in [`examples/witness-deno-deploy`](examples/witness-deno-deploy). A public one also needs a rate limit in front of `POST /` and `/receipts`, which take events of any identifier.

## Compatibility

Tested against KERIpy 1.3.6, and 2.1.0.dev3 for KERI v2. `Identifier.incept({ version: 2 })` makes a v2 log. Credentials are v1 only.

Not supported: keys other than Ed25519, groups of weights in a threshold, and recovery rotations. [`docs/specs`](docs/specs) has the details.

## Development

```sh
npm install
npm run lint
npm run check           # types
npm run knip            # unused code and dependencies
npm run test            # unit, vector, consumer and demo tests
npm run test:deno
npm run test:browser    # needs `npx playwright install` once
npm run test:interop    # against a running KERIpy, in .venv
npm run demo            # the demo pages, on a local server
```

[`fixtures/README.md`](fixtures/README.md) says how to set up `.venv` and make the vectors.

To release, create a GitHub release from `main`. Its tag is tested and then published to npm as `latest`.

```sh
gh release create v0.3.0 --generate-notes
```

On `0.x`, a breaking change or a feature is a new minor version, and fixes alone are a new patch.
