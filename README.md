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

Messages are made by the namespace of their protocol: `KeyEvent` (key event logs), `Registry`
(credential registries), `RoutedEvent` (`exn`, `qry`, `rpy`) and `Credential` (ACDC). Everything that
works on them is at the top level: `sign`, `parse`, `encode`, `verify`.

A message is a plain value and is never modified. `sign` and the other functions return a new one.

### Create an identifier

```ts
import { generateKeyPair, KeyEvent, KeyEventLog, sign } from "keri";

const key = generateKeyPair();
const next = generateKeyPair();

const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
  signers: [key],
});

const log = KeyEventLog.empty().append(icp);
log.state.identifier; // "E…"
```

`append` verifies the event and returns a new log. It throws if the event does not follow from the
log, or is not signed by enough keys.

`generateKeyPair()` returns a `Signer`. Use `ed25519Signer(privateKey)` for a key you already hold.

`nextKeyDigests` takes digests of the next keys, not the keys themselves. Use
`nextKeyDigest(publicKey)` for a key you already hold.

`signingThreshold` and `nextThreshold` accept a count as a hex string — ten is `"a"` — or a list of
fractional weights such as `["1/2", "1/2", "1/2"]`. Both default to every key being required, where
KERIpy defaults to a majority, so pass them to build the same event as KERIpy from the same keys.

`configTraits` writes the `c` field, from KERI's trait codes: `EO` (establishment events only),
`DND` (do not delegate). They are recorded in `KeyState.configTraits`; nothing enforces them.

A key that must be awaited — an HSM, a hardware wallet, a non-extractable WebCrypto `CryptoKey` —
is not a `Signer`, because `Signer.sign` is synchronous. Sign `message.raw` with it yourself and pass
the result as `signatures: [{ publicKey, signature }]` instead.

### Rotate keys

```ts
const following = generateKeyPair();

const rot = sign(
  KeyEvent.rotate(log.state, { signingKeys: [next.publicKey], nextKeyDigests: [following.publicKeyDigest] }),
  {
    signers: [next],
  },
);

const rotated = log.append(rot);
```

A rotation is signed by the keys it introduces. An interaction, `KeyEvent.interact`, is signed by the
current ones, so `sign` needs `state: log.state` to know which they are.

A recovery rotation, which replaces earlier interactions, is rejected, and so is a rotation to keys
that were not all committed to.

### Read and write messages

```ts
import { encode, encodeAttachments, parse } from "keri";

for await (const message of parse(response.body)) {
  if (message.kind === "key-event") {
    console.log(message.body.t, message.signatures);
  }
}

const stream = encode([icp, rot]); // bytes
const header = encodeAttachments(icp); // the CESR-ATTACHMENT header of KERIpy's HTTP requests
```

`parse` takes a stream, bytes or a string, and gives each message with what is attached to it. It
checks the form of a message, not its signatures or its SAID.

| `kind`         | Body                                | Attachments                                                          |
| -------------- | ----------------------------------- | -------------------------------------------------------------------- |
| `"key-event"`  | `icp`, `rot`, `ixn`, `dip` or `drt` | `signatures`, `witnessSignatures`, `sourceSeals`, maybe `firstSeen`  |
| `"receipt"`    | `rct`                               | `witnessSignatures`, `couples`                                       |
| `"routed"`     | `exn`, `qry` or `rpy`               | `endorsements`, `couples`, and the messages in an exchange: `embeds` |
| `"registry"`   | `vcp`, `iss` or `rev`               | `sourceSeals`                                                        |
| `"credential"` | ACDC                                | `sourceSeals`                                                        |
| `"unknown"`    | Anything else, or malformed         |                                                                      |

`message.raw` holds the bytes exactly as they were received, which is what the signatures are over.

To read the key event log of one identifier, such as an OOBI response, let `KeyEventLog` do it. It
verifies every event, and ignores other messages:

```ts
const response = await fetch(oobi);
const log = await KeyEventLog.parse(response.body);
```

### Issue a credential

A registry and its events are not signed. They count because the issuer anchors them in its key event
log, which is.

```ts
import { Credential, encode, generateKeyPair, KeyEvent, KeyEventLog, Registry, RoutedEvent, sign } from "keri";

const key = generateKeyPair();
const next = generateKeyPair();

const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
  signers: [key],
});
let issuer = KeyEventLog.empty().append(icp);

// A registry, anchored in the issuer's key event log
const vcp = Registry.incept({ ii: issuer.state.identifier });
const vcpAnchor = sign(KeyEvent.interact(issuer.state, { anchors: [vcp] }), { signers: [key], state: issuer.state });
issuer = issuer.append(vcpAnchor);
const registry = KeyEvent.attachSourceSeal(vcp, vcpAnchor);

// The credential, and its issuance, anchored the same way
const acdc = Credential.create({
  i: issuer.state.identifier,
  ri: vcp.body.i,
  s: schemaSaid,
  a: { i: holder, dt: new Date(), LEI: "5493001KJTIIGC8Y1R17" },
});
const iss = Registry.issue({ i: acdc.body.d, ri: vcp.body.i });
const issAnchor = sign(KeyEvent.interact(issuer.state, { anchors: [iss] }), { signers: [key], state: issuer.state });
issuer = issuer.append(issAnchor);
const issuance = KeyEvent.attachSourceSeal(iss, issAnchor);
const credential = KeyEvent.attachSourceSeal(acdc, iss);
```

`attachSourceSeal` tells a verifier where to look: a registry event points at the key event that
anchors it, and a credential at its issuance.

Send it to the holder in an IPEX grant, together with the logs that prove it:

```ts
const grant = sign(
  RoutedEvent.exchange({
    sender: issuer.state.identifier,
    recipient: holder,
    route: RoutedEvent.IPEX_GRANT_ROUTE,
    anchor: { m: "", i: holder },
    embeds: { acdc: credential, iss: issuance, anc: issAnchor },
  }),
  { signers: [key], state: issuer.state },
);

const stream = encode([...issuer.events, registry, grant]);
```

To revoke it later, anchor the revocation like the other two:

```ts
const rev = Registry.revoke({ i: acdc.body.d, ri: vcp.body.i, p: iss.body.d });
```

### Verify

`verify` checks every key event log, registry and credential in its input against each other,
including the ones in an exchange.

```ts
import { verify } from "keri";

const report = await verify(stream);

report.identifiers; // the key state of each identifier
report.registries; // the issuer of each registry
report.credentials; // the status of each credential, and every check made
report.problems; // everything that failed, as text
```

It does not throw on what it cannot verify: that is in the report, with `ok: false`. To verify what
arrives together with what you already hold, pass a list: `verify([stored, stream])`. It takes
streams and messages, in any order.

It does not validate a credential against its JSON schema, and does not check who sent an exchange.
For the sender of a routed message, use its key state:

```ts
const result = RoutedEvent.verify(message, senderState);
if (!result.ok) {
  console.error(result.error);
}
```

### Witness receipts

A backer receipts an event by signing it and returning an `rct`. The controller puts those signatures
on the event, which is the form a key event log travels in.

```ts
const icp = sign(
  KeyEvent.incept({
    signingKeys: [key.publicKey],
    nextKeyDigests: [next.publicKeyDigest],
    backers: [witness.publicKey],
  }),
  { signers: [key] },
);

const backers = KeyEvent.backersFor(icp, null);
const rct = KeyEvent.receipt(icp, { signers: [witness], backers });

const log = KeyEventLog.empty().append(KeyEvent.applyReceipt(icp, rct, backers));
```

`receipt` signs the event, not the receipt. With `backers`, the signature is indexed by the position
of the witness in that set. Without it, the receipt names the key instead, and `applyReceipt` looks up
the position. A signature from outside the set is dropped, since a key event has nowhere to carry it.

`backersFor` gives the set that has to receipt an event: pass `null` for an inception, which lists its
backers itself, and the key state for later events. A rotation is receipted by the set it
establishes, not the one it replaces.

`append` requires the backer threshold to be met. Pass `allowPartiallyWitnessed` for an event still
collecting receipts. `backerThreshold` defaults to KERI's fault-tolerant threshold for the number of
backers: three backers require all three.

### Delegated identifiers

A delegated event counts once the delegator has anchored it.

```ts
const dip = sign(
  KeyEvent.delegatedIncept({
    signingKeys: [key.publicKey],
    nextKeyDigests: [next.publicKeyDigest],
    delegator: delegator.state.identifier,
  }),
  { signers: [key] },
);

const anchor = sign(KeyEvent.interact(delegator.state, { anchors: [dip] }), {
  signers: [delegatorKey],
  state: delegator.state,
});

const log = KeyEventLog.empty().append(KeyEvent.attachSourceSeal(dip, anchor), {
  delegator: delegator.append(anchor),
});
```

`append` verifies the anchor only when passed the key event log of the `delegator`; without it, the
event is taken on its signatures alone. `KeyEventLog.parse` finds the delegator itself when the stream
carries both identifiers, which is what an OOBI response for a delegated identifier returns.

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

The constructors make KERI v1 messages. Messages of v2 are read, verified and written back with the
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
| `keri`         | making, signing, reading, writing and verifying messages                                             |
| `keri/cesr`    | the byte layer: `parse`, `Decoder`, `Encoder`, the code tables, `VersionString`, base64url and UTF-8 |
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
