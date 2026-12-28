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
icp.sign(key0);
const alice = Identifier.from(icp);
alice.id; // "E…"
```

An `Identifier` is a verified key event log, and never has keys. Its methods make events:

- A `KeyEvent` goes into the log: sign it, and `commit` it.
- A `RoutedEvent` goes to someone else: sign it, and send it.

`sign` changes the event and returns it, so `alice.commit(alice.rotate({ … }).sign(key1))` works too. So do `attach`, for receipts and the signatures of others, and `anchor`, for a delegator. They verify what they add, and change nothing when they throw. `missing` says what the event still lacks, and `from` and `commit` throw until that is nothing.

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
icp.sign({ publicKey, signature });
```

### Sign on several machines

```ts
const ixn = alice.interact(anchors);
send(encode([ixn.message]));

// On another machine
const [message] = await Array.fromAsync(parse(received));
const proposed = propose(message, alice); // without an identifier for an inception
proposed.anchors; // look at what it does before you sign
proposed.sign(myKey);
reply(encode([proposed.message]));

// Back at the one who proposed the event
const [signed] = await Array.fromAsync(parse(replied));
ixn.attach(signed);
alice.commit(ixn);
```

### Collect witness receipts

```ts
import { createReceiptor } from "keri/controller";

const receiptor = createReceiptor({
  fetch,
  witnesses: { [w1]: "https://w1.example.com", [w2]: "https://w2.example.com", [w3]: "https://w3.example.com" },
});

const icp = Identifier.incept({ keys, next, witnesses: [w1, w2, w3], witnessThreshold: 2 }).sign(key0);
// Store `icp` before you send it, so that you never sign another one in its place

const { failures } = await receiptor.collect(icp);
const alice = Identifier.from(icp);
```

`collect` attaches the receipts to the event. It also gives each witness the receipts of the others, and the earlier events to one that lacks them. When `failures` leaves you with too few receipts, call it again. For a receipt that arrives after the commit, `alice.commit(icp.attach(receipt))`.

### Delegate

```ts
const dip = Identifier.incept({ keys, next, delegator: company.id }).sign(key0);

company.commit(company.interact([dip]).sign(companyKey));
dip.anchor(company);
const team = Identifier.from(dip);
```

### Issue and revoke a credential

```ts
import { encode } from "keri";
import { grant } from "keri/ipex";

// Once
const registration = acme.createRegistry().sign(key0);
const registry = acme.commit(registration);

const issuance = acme
  .issue({
    registry: registry.id,
    schema,
    issuee: holder,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  })
  .sign(key0);
const credential = acme.commit(issuance);

const message = acme.exchange(grant({ credential, recipient: holder })).sign(key0);
send(encode([acme, registry, message]));

const revocation = acme.revoke(credential).sign(key0);
acme.commit(revocation);
credential.status; // "revoked"
```

These are key events like any other, so an issuer with witnesses needs receipts for them before `commit`. Each is an interaction that anchors an event of the registry, which has no signature of its own: `registration.vcp`, `issuance.iss` and `revocation.rev`. `issuance.acdc` is the credential itself.

Store them before you send the event to anyone, so that what the log anchors cannot get lost. They are not in `messages`, since that goes to witnesses, and a credential must not:

```ts
await save(encode([issuance, issuance.acdc, issuance.iss]));
```

A pending issuance has its place in the log. When another event is committed first, issue it again, with the same `timestamp` to get the same credential.

The holder answers with `holder.exchange(admit(message.said))`. `exchange`, `reply` and `query` on an identifier make any other routed event. `encode` throws on one that is not signed by enough keys. Its `message` can always be sent, for others in a group to sign.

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

`parse` does not verify anything. `keri/cesr` reads and writes the CESR frames below the messages.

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
const message = alice.exchange({ route: "/hello", recipient });
await controller.sign(message);
```

It issues credentials too, and stores them:

```ts
const { vcp } = await controller.createRegistry(id);
await controller.receipt(id);

const { acdc } = await controller.issue({ id, registry: vcp.body.i, schema, issuee, claims });
await controller.receipt(id);
const credential = await controller.loadCredential(acdc.body.d);

await controller.revoke({ id, credential: credential.said });
await controller.receipt(id);
```

To send one, `encode` it with `controller.load(id)` and `controller.loadRegistry(credential.registry)`.

All that makes a key event stores it before anyone else sees it. Until it is complete no other event can follow it, and `loadPending` gives it back, also after a restart.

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
import { createRequest, readMailbox } from "keri/controller";

const query = alice.query({ route: "mbx", query: { src: witness.id, i: alice.id, topics: { "/credential": 0 } } });
query.sign(key0);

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
