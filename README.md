# keri

KERI (Key Event Receipt Infrastructure) for JavaScript. Creates key events, messages and
credentials, verifies key event logs and ACDC credentials, and encodes, decodes and parses CESR
streams.

The package is platform, transport and storage agnostic: it operates on messages and byte streams
and performs no I/O. Bring your own network and database.

`keri/witness` builds a deployable witness on top of those primitives. It performs no I/O either —
it hands you a request handler and reads through a storage port you supply.

## Install

```sh
npm install keri
```

Requires Node.js 22 or later. Runs unchanged in Deno and in the browser.

## Usage

You hold verified logs, propose events, and add the evidence they need: signatures, receipts and
anchors. An event that is still missing something is a `PendingEvent`, and a `KeyEventLog` only has
complete ones, so nothing that is not verified looks verified. Messages are what goes in and out, and
are read and written with `parse` and `encode`. What you receive goes through `verify`, which gives
logs back.

### Create an identifier

```ts
import { generateKeyPair, incept } from "keri";

const key = generateKeyPair();
const next = generateKeyPair();

const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
let log = inception.addSignature(key.sign(inception.raw)).commit();
log.identifier; // "E…"
```

`inception.raw` is what to sign, and `inception.missing` says what is still needed: the keys that can
still sign, the witnesses that can still receipt, and the delegator, until it has anchored the event.
`commit` throws while something is missing.

Every function that adds evidence verifies it, and throws when it is not valid or does not belong to
the event.

`next` takes digests of the next keys, not the keys themselves. A `KeyPair` has its own as
`publicKeyDigest`, and `digest(publicKey)` makes one for a key you already hold.

`threshold` and `nextThreshold` take a count, or a list of fractional weights such as
`["1/2", "1/2", "1/2"]`. Groups of weights are not supported yet. Both default to every key being required, where KERIpy defaults to a
majority, so pass them to build the same event as KERIpy from the same keys.

`version: 2` makes the inception in KERI v2. Everything after it follows the log.

A key that must be awaited, such as an HSM or a non-extractable WebCrypto `CryptoKey`, signs `raw`
itself. `encodePublicKey` makes its public key from the plain bytes, and the result is added as
`{ publicKey, signature }`, where the signature can be the plain bytes it returns:

```ts
const key = await crypto.subtle.generateKey("Ed25519", false, ["sign"]);
const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey));

const inception = incept({ keys: [publicKey], next: [nextDigest] });
const signature = await crypto.subtle.sign("Ed25519", key.privateKey, inception.raw);
const log = inception.addSignature({ publicKey, signature }).commit();
```

### Rotate keys and anchor data

```ts
const following = generateKeyPair();

const rotation = log.rotate({ keys: [next.publicKey], next: [following.publicKeyDigest] });
log = rotation.addSignature(next.sign(rotation.raw)).commit();

const interaction = log.interact({ anchors: [{ kind: "digest", digest: digest(document) }] });
log = interaction.addSignature(next.sign(interaction.raw)).commit();
```

A seal is of kind `"event"`, such as the `seal` of anything pending, or `"digest"`. `pending.anchors` gives
the seals of an event back, and one it does not know is of kind `"unknown"`, with its fields in `data`. Look at
them before you sign an event that someone else made.

A rotation is signed by the keys it introduces, and an interaction by the current ones. The log knows
which, so it asks for them in `missing.signatures`. A rotation must meet both its own threshold and
the prior next threshold, so a rotation to fewer keys than that throws. So does a rotation to keys
that were not committed to, and recovery and reserve rotations, which are not supported.

### Signers on other machines

An event made by someone else is proposed as the next one in your copy of the log. Its signatures are
verified and kept:

```ts
const pending = propose(message, log); // null for an inception
const signed = pending.addSignature(myKey.sign(pending.raw));
send(encode([signed.message]));
```

The one who proposed it adds the copies that come back with `merge`. A signature that arrives after the
commit is merged into the log the same way: `log.merge(message)`.

### Witness receipts

```ts
const inception = incept({
  keys: [key.publicKey],
  next: [next.publicKeyDigest],
  witnesses: [w1, w2, w3],
  witnessThreshold: 2,
});
const signed = inception.addSignature(key.sign(inception.raw));

// A witness makes its receipt with createReceipt(event, witnessKey.sign(event.raw))
let log = signed.addReceipt(receipt1, receipt2).commit();
log = log.addReceipt(receipt3); // a receipt that arrives after the commit
```

`witnessThreshold` defaults to KERI's fault-tolerant threshold for the number of witnesses: three
witnesses require all three. A rotation takes the whole new set of `witnesses`, and keeps them as they
are when it is left out.

### Delegated identifiers

```ts
const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest], delegator: company.identifier });
const signed = inception.addSignature(key.sign(inception.raw));

// The delegator anchors the event, and sends back its log
const approval = company.interact({ anchors: [signed.seal] });
const approved = approval.addSignature(companyKey.sign(approval.raw)).commit();

const team = signed.addAnchor(approved).commit();
```

The log knows that it is delegated, so its rotations need an anchor too.

`incept` takes KERI's two configuration traits as `establishmentOnly`, for a log without interaction
events, and `doNotDelegate`, for an identifier that may not delegate. Both are enforced.

### Replies, exchanges and queries

```ts
const reply = log.reply({ route: "/end/role/add", data: { cid: log.identifier, role: "mailbox", eid } });
const signed = reply.addSignature(key.sign(reply.raw)).commit();
send(encode([signed]));

const received = verifyMessage(message, senderLog); // throws unless the current keys of the sender signed it
received.route;
received.data;
```

`verify` does the same for every routed message in a stream, with the logs it knows.

### Read and write messages

```ts
import { encode, encodeAttachments, parse } from "keri";

const stream = encode([log]); // bytes, from messages and anything that has them
const header = encodeAttachments(log.messages[0]); // the CESR-ATTACHMENT header of KERIpy's HTTP requests

for await (const message of parse(stream)) {
  message.kind; // "key-event"
}
```

`parse` takes a stream, bytes or a string, and gives each message with what is attached to it. It
checks the form of a message, not its signatures or its SAID.

| `kind`         | Body                                | Attachments                                                         |
| -------------- | ----------------------------------- | ------------------------------------------------------------------- |
| `"key-event"`  | `icp`, `rot`, `ixn`, `dip` or `drt` | `signatures`, `witnessSignatures`, `sourceSeals`, maybe `firstSeen` |
| `"receipt"`    | `rct`                               | `witnessSignatures`, `couples`                                      |
| `"query"`      | `qry`                               | `endorsements`, `couples`                                           |
| `"reply"`      | `rpy`                               | `endorsements`, `couples`                                           |
| `"exchange"`   | `exn`, or `xip` in version 2        | `endorsements`, `couples`, and the messages it embeds: `embeds`     |
| `"registry"`   | `vcp`, `iss` or `rev`               | `sourceSeals`                                                       |
| `"credential"` | ACDC                                | `sourceSeals`                                                       |
| `"unknown"`    | Anything else, or malformed         |                                                                     |

`message.raw` holds the bytes exactly as they were received, which is what the signatures are over.

### Issue a credential

A registry is a log of its own, and so is the issuance of a credential. They are not signed: they count
because the issuer anchors their seal in its key event log, which is.

```ts
import { createCredential, createRegistry, encode, issue } from "keri";
import { grant } from "keri/ipex";

const creating = createRegistry({ issuer });
issuer = sign(issuer.interact({ anchors: [creating.seal] }), key);
const registry = creating.addAnchor(issuer).commit();

const credential = createCredential({
  registry,
  schema: schemaSaid,
  issuee: holder,
  claims: { LEI: "5493001KJTIIGC8Y1R17" },
});
const issuing = issue(credential);
issuer = sign(issuer.interact({ anchors: [issuing.seal] }), key);
const issuance = issuing.addAnchor(issuer).commit();

// Send it to the holder in an IPEX grant, together with the logs that prove it
const message = issuer.exchange(grant({ issuance, recipient: holder }));
const signed = message.addSignature(key.sign(message.raw)).commit();
send(encode([issuer, registry, signed]));
```

`sign` is not in the library. For one key in memory it is:

```ts
function sign(event, signer) {
  return event.addSignature(signer.sign(event.raw)).commit();
}
```

To revoke it later, load what was stored, and anchor the revocation the same way:

```ts
const { logs, issuances } = await verify([encode([issuer, registry, issuance])]);
issuer = logs.get(issuer.identifier);

const revoking = issuances.get(credential.said).revoke();
issuer = sign(issuer.interact({ anchors: [revoking.seal] }), key);
const revoked = revoking.addAnchor(issuer).commit(); // revoked.status is "revoked"
```

### Verify

Everything you receive goes through `verify`, and only what is verified comes out of it: logs,
registries, issuances and routed messages.

```ts
import { verify } from "keri";
import { readGrant } from "keri/ipex";

let known = await verify([stored]);

const result = await verify([known, received]);
result.logs; // key event logs, by identifier
result.pending; // events that are valid and still lack something, such as a receipt
result.registries;
result.issuances; // by the SAID of the credential, with its status
result.messages; // routed messages that are new, signed by a sender in `logs`
result.referenced; // every identifier, registry and credential that the input mentions
result.changed; // the keys in the four maps above that are new or changed since `known`: store these
result.problems; // what did not verify, as { kind, subject, detail }

const grant = result.messages.map((message) => readGrant(message, result)).find((grant) => grant !== null);
grant.issuance?.status; // "issued", and there is no issuance when the credential did not verify
known = result;
```

Anyone who has seen a credential can grant it. When it is presented to you, check that
`grant.issuance.credential.issuee` is `grant.sender`. When it is issued to you, check that the
`issuer` is. Check that you trust the issuer in both cases.

Logs and earlier results are verified already, and win over the streams and messages you receive, wherever
they are in the list. That is also why a holder cannot hide a revocation that you already know of.
Otherwise the first one wins. A pending event holds its place only against one that has come less far: a
complete event replaces it, and so does a signed one when it is not signed itself, so an event nobody
signed cannot block the real one. `verify` throws only on input that is not a stream, a message or
something from keri.

A routed message is verified with the keys of the establishment event its signatures name, so a
grant signed before its sender rotated still verifies. `message.current` says whether those keys are
still the sender's latest: keys that were rotated away may have been stolen, so refuse a message that
should have been signed just now, such as a presentation, when it is `false`.

It does not validate a credential against its JSON schema. An edge of a credential is in
`credential.edges`, and the credential it points at is in `issuances` when it was in the input.

### CESR

`keri/cesr` reads and writes streams without knowing what they mean:

```ts
import { digests, encodePrimitive, parse } from "keri/cesr";

for await (const frame of parse(stream)) {
  if (frame.type === "group" && frame.name === "SealSourceCouples") {
    console.log(frame.items[0].digest.code); // "E"
  }
}

const digest = encodePrimitive(digests, { code: "E", value: blake3(bytes) });
```

A `Frame` is a message body, a group or a genus code. `parse` reads a stream of any version, and
`Decoder` reads complete input of one version without `await`. `Encoder` writes frames, and
`encodePrimitive` and `decodePrimitive` convert one value. The module also has the code tables,
`VersionString`, and base64url and UTF-8 helpers.

## Protocol versions

`incept` makes a log in KERI v1, or in v2 with `version: 2`. The events, replies, exchanges and queries
of a log follow its version, and a receipt follows the event it receipts. A log that KERIpy moved from
v1 to v2 with a rotation is read and continued in v2. Registries, issuances and credentials are only
in v1, so `createRegistry` throws on an issuer in v2. Those that others have made with one are verified. Messages of v2 are read, verified and written back with the
groups of their own version, as long as their body is JSON. SAIDs are computed with the version string
the body declares.

A message has to have exactly the fields of its version, in order. Otherwise `parse` gives it the kind
`unknown`, with a `problem` that says why. This includes ACDC v2, which is not supported.

Tested against KERIpy 1.3.6, and for v2 against logs and messages made by KERIpy 2.1.0.dev3.

## Run a witness

`keri/witness` is a witness built on those primitives: it receipts key events, holds mailboxes and
serves OOBIs. It hands back a `fetch(request)` and reads and writes through a `Store` you supply, so
it does no I/O of its own either.

```ts
import { MemoryStore, Witness } from "keri/witness";

const witness = new Witness({
  privateKey, // 32 bytes; the witness AID is derived from it
  url: "https://witness.example.com",
  store: new MemoryStore(), // swap for something durable
});

Deno.serve(witness.fetch); // or export default witness, or wrap it in node:http
```

`MemoryStore` is for tests and for trying it out. A real deployment needs a durable `Store`: six
methods over an ordered key-value space — `get`, `put`, `create`, `delete`, `scan` and `last`.
`create` is `put` for a key that must not already exist, and must be atomic if several workers share the
store. It keeps two workers from receipting different events at the same sequence number, and two
mailbox deposits from claiming the same slot.
[`examples/witness-deno-deploy`](examples/witness-deno-deploy) is a working one, over Deno KV.

## Entry points

| Import         | Contents                                                                                             |
| -------------- | ---------------------------------------------------------------------------------------------------- |
| `keri`         | logs, the events pending on them, `verify`, and reading and writing messages                         |
| `keri/cesr`    | the byte layer: `parse`, `Decoder`, `Encoder`, the code tables, `VersionString`, base64url and UTF-8 |
| `keri/ipex`    | the arguments of IPEX exchanges, `grant` and `admit`, and `readGrant` and `readAdmit`                |
| `keri/witness` | `Witness`, the `Store` port and `MemoryStore`                                                        |

`parse` is in the first two: `keri` gives messages with their attachments, `keri/cesr` the frames they
consist of. There is no entry point per protocol: `keri/key-events` would hand out an `incept` that
does not say what it incepts.

## Development

```sh
npm install
npm run test            # Unit tests, straight off src
npm run lint            # Biome lint + import boundary check
npm run check           # TypeScript type-check
npm run build           # Emit dist

npm run test:vector     # Test vectors made by KERIpy
npm run test:interop    # Against a running KERIpy
npm run test:consumer   # Public surface, through the package name
npm run test:deno       # The same suite on Deno, straight off src
```

`test:deno` runs with `--allow-read` and nothing else. The only reads are fixture files; if a
change makes the library touch the network, the environment or the filesystem, that job fails.

`fixtures/cesr_test_vectors.json` is generated from KERIpy's primitives, `fixtures/events/` and
`fixtures/routed-events/` from its event constructors and `fixtures/credentials/` from its registry and
ACDC constructors. The last three, and `test:interop`, need a `.venv` with KERIpy from
`requirements.txt`:

```sh
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/generate-event-vectors.py fixtures/events
.venv/bin/python scripts/generate-routed-vectors.py fixtures/routed-events
.venv/bin/python scripts/generate-credential-vectors.py fixtures/credentials
```

The events of KERI v2 come from the same scripts on KERIpy 2.x, which needs Python 3.14:

```sh
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-event-vectors.py fixtures/events
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-routed-vectors.py fixtures/routed-events
```

Do **not** regenerate `cesr_test_vectors.json` (`generate-test-vector.py`) with that KERIpy. It came
from a 2.x development release, whose tables differ, so 1.3.6 would replace it with older ones.

The CESR tables in `src/cesr/tables/` are written by hand: v1 from KERIpy 1.x, v2 from the CESR spec.

`fixtures/codes/` holds the codes of several KERIpy releases, and `drift.test.ts` lists every way they
differ from our tables. To compare with another release, dump it and add it to that test. KERIpy 2.x
needs Python 3.14:

```sh
uv run --no-project --python 3.13 --with keri==1.3.6 scripts/generate-code-dump.py > fixtures/codes/keri-1.3.6.json
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-code-dump.py > fixtures/codes/keri-2.1.0.dev3.json
```

The message fields in `src/events/versions/` work the same way, with `generate-field-dump.py` and
`fixtures/fields/`.

The event and credential generators write `keri-<version>/` under the directory named, one file per
log. Each owns its directory and clears it first, so a renamed log leaves nothing stale behind. The
tests read whatever directories are there, so a second KERIpy version is a directory to drop in.

`generate-credential-vectors.py` writes a `chained` log — GLEIF issues a QVI credential to the QVI,
which issues a Legal Entity credential carrying an `e` edge back to it — and replays what it wrote
through KERIpy's own `Kevery` and `Tevery` before writing anything. A registry missing its `NB`
config trait still parses and its `iss` events still look well formed, but the registry rejects every
one of them, so the generator refuses to emit a log KERIpy will not settle. Every timestamp in it is
a constant: KERIpy would otherwise stamp `now` and the fixture would churn on each run.

One file, one key event log:

```jsonc
{
  "keripy": "1.3.6",
  "name": "backers",
  "version": "1.0",
  "controllers": [{ "seed": "<hex>", "public": "DGx7..." }, ...],
  "backers":     [{ "seed": "<hex>", "public": "BKK9..." }, ...],
  "events": [
    {
      "name": "icp",           // what the event is there to show, where `t` and `s` are not enough
      "sad": { "v": "KERI10JSON...", "t": "icp", ... },
      "raw": "{\"v\":\"KERI10JSON...\",...}",
      "attachments": "-VBa-AAB...",
    }
  ],
  "state": { "i": "...", "kt": "1", ... }   // KERIpy's key state record, minus its first-seen `dt`
}
```

Nothing here is specific to keri-js. A message is `raw + attachments`, a log's stream is those
concatenated, and the arguments an event was built from are the fields of its own `sad`. Which keys
signed is recorded only by the indices the attached signatures carry, so a 2-of-3 signed by keys 0
and 2 says so on the wire.

A delegated log carries the delegator's events too, in stream order, the way an OOBI response
delivers them. `controllers` then covers every identifier in the file, and `state` is the delegate's
— which its own `i` names.

`backers` holds the log's non-transferable keys, which is not quite the same as the `b` field of its
events: the `receipts` log also lists a receiptor that no event designates as a backer.

A seed derives both a transferable `D…` key and a non-transferable `B…` one, so each entry names the
form its log uses. Checking that a seed derives the key beside it is a cheap first test of an
implementation's key derivation, before any of the events are read.
