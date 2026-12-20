# keri-js: a new north star for `keri`

Written 2026-12-20 at `3ee76d0`. Replaces `cesr-group-tables.md`.

## Status, 2026-12-20

Steps 1-6 are done. Next is the review below, then step 7.

- The old API is gone: `KeyEvent`, `KeyEventLog.append`, `sign`, `RoutedEvent.verify`, the old
  registry log and `src/signing/`. The protocol submodules only make messages, and `src/logs/` is the
  only thing that decides what they mean.
- The vector tests rebuild KERIpy's logs and credentials with the public API. 7 cases are skipped
  because the API cannot write them on purpose; the reason is in each skip, and gaps 2, 3 and the
  upgrade below list them.
- A v1 log can move to v2 in a rotation, as KERIpy's logs do. It is read, not written.
- The credential vectors are stamped on a whole millisecond, so the issuances and credentials are
  rebuilt with `createCredential` and `issue`. That found a bug, now fixed: rules or edges given with
  a `d` got a SAID computed over that `d`.
- The routed-event vectors are signed by a sender made from a seed, and rebuilt with `log.query`,
  `log.reply` and `log.exchange`, signatures included. That found two differences from KERIpy, now
  fixed: a query names no establishment event, and a v1 exchange has no attachment group.
- `createRegistry` takes a `nonce`, since a registry's identifier is made from it.
- A receipt couple from someone who is not a witness is ignored, not an error. KERIpy sends them.
- `keri/witness` uses `keri` as a consumer would, except `formatDate` from `src/events/`.
- The specs in `docs/specs/`, the README and `AGENTS.md` describe the new API.

`test:interop` needs a `.venv` with `requirements.txt`, see the README. It logs
`witness handler threw Error: Expected key, got -CAB` twice and passes. It did before step 6 too.

## Review against the north star

Rules 1, 2, 3 and 6 hold: a log and a pending event are different types, the library works out the
keys, receipts and anchor an event needs, received data goes through `verify` or `propose`, and only
`incept` takes a version. What is left:

**Gaps that KERIpy writes and `keri` cannot.** Each is a vector test that is skipped.

1. ~~Config traits.~~ Done: `establishmentOnly` and `doNotDelegate` on `incept` and `KeyState`, and
   both are enforced. Other traits, and traits in a v2 rotation, are not.
2. An `ixn` that anchors data that is not a seal.
3. A receipt with indexed witness signatures, or with more than one couple. `createReceipt` makes one
   couple; a witness only ever needs that.
4. ~~A timestamp in microseconds.~~ The fixtures are stamped on a whole millisecond instead.

Leave 2 and 3.

**Where the code and `keri.d.ts` disagreed.** All done. `keri.d.ts` goes with this plan; the surface
is `src/main.ts`.

5. A message's `kind` is `"query"`, `"reply"` or `"exchange"`, not `"routed"`, and checking it narrows
   the body.
6. `saidify` and `verifySignature` are gone from `keri`. `saidify` hashed whatever `d` it was given,
   the bug `createCredential` had. `encodeAttachments` stays, for the witness's header.
7. `encodePublicKey` makes a key from the bytes WebCrypto or a KMS gives. A consumer test signs a log
   with a WebCrypto key, and `raw` is a `Uint8Array<ArrayBuffer>` so that WebCrypto takes it.
8. `Signature` is what is added, text or bytes, and `AddedSignature` is gone. The couples in a message
   are a `Couple`.
9. `createRegistry`'s `nonce` and `encodeAttachments` are in `keri.d.ts`.

**Smaller things.** All done.

10. `KeyState.digest` is the SAID of the last event.
11. The witness reads the body only for whose keys to verify with, and the rest from the
    `SignedMessage`.
12. The witness reaches `keri` through `../main.ts` only, with its own formatter for a first-seen time.
13. The interop warning was our witness: it grouped a v1 receipt, and KERIpy's controller forwards a
    receipt to the other witnesses after stripping one count code. A v1 receipt is now not grouped, as
    KERIpy's habitat writes it, the fixtures are regenerated so, and the interop test checks that each
    witness holds both receipts.
14. `verifyMessage` takes a pending event as the sender, which `verify` never does. The witness needs
    it, since it keeps logs that are not fully receipted.

## Where we started

The CESR redesign is finished, pushed and green. `keri/cesr` converts bytes to structure without
knowing what they mean, and it does not change in this plan. `keri` has immutable messages, one `sign`,
one `parse` and a `verify`, and covers key events, registries, credentials and routed messages.

Two things are left from that plan: a witness bug and a bad fixture. They are in the steps below.

The old north star for `keri` was "enough on its own for verifiers and controllers". It is, in the
sense that everything can be done. But the API is built around messages, so the caller has to know the
protocol to put them together correctly.

## North star

> **With `keri` you hold verified logs, propose events, and add the evidence they need. Messages are
> only what goes in and out.**

Evidence is the same three things everywhere in KERI: signatures, receipts and anchors.

1. **Nothing unverified looks verified.** They have different types.
2. **The library knows what an event needs.** It never asks for something it can work out.
3. **One way in, one way forward.** Received data goes through `verify`. New events are proposed,
   completed and committed.
4. **Words in arguments.** KERI's one-letter labels are only in message bodies.
5. **Keys can be anywhere.** The caller signs and adds the signature, so signing can be async and on
   different machines. The library itself is sync. Only `parse` and `verify` are async, since they read
   streams.
6. **The version is chosen once, in `incept`.** Everything after that follows the log, and a receipt
   follows the event it receipts.

Unchanged: no network, no storage, no `node:` imports, values are never modified.

## Why

| Today | Breaks |
| --- | --- |
| `parse` and `KeyEventLog` give the same `KeyEventMessage` type, verified or not | 1 |
| `applyReceipt` accepts a forged signature without complaint. The witness bug is the same mistake | 1 |
| `KeyEvent.interact` takes any object shaped like a `KeyState` | 1 |
| `verify` reports no problem for a reply with a forged signature. Routed messages need a second call | 1, 3 |
| `sign` needs `state` for an `ixn` but not for a `rot`. `backersFor` needs `null` for an inception | 2 |
| Anchoring takes five calls: create, `interact`, `sign`, `append`, `attachSourceSeal`. Three times per credential life cycle | 2 |
| `verify` returns key states, not logs, so the caller parses the stream again to store or continue it | 3 |
| `signingThreshold: "10"` means 16, next to `backerThreshold: 10`, which means 10 | 4 |
| `Registry.issue({ i, ri })`, `Credential.create({ i, ri, s, a })`, `anchor: { m: "", i }` | 4 |
| `sign` takes the signers and calls them, so a signer that is async or remote cannot be used | 5 |
| The public constructors only make v1, and creating v2 is internal | 6 |

The old controller on `legacy` shows the effect. It decrypts its keys when it signs, so it could not
use `signers`, and worked out itself which keys and backers apply to each event. It stored credentials,
registry events and replies without verifying them, with a `TODO` for each.

## Decided in review

These replace what the sketch and rule 5 say. The API is in `keri-api/keri.d.ts`.

- One method per kind of evidence, not `add`. A co-signer's copy of an event is added with `merge`.
- A log accepts signatures and receipts that arrive after the commit.
- Nothing about registries, credentials or IPEX is on the key event log. It anchors seals, and does not
  know what they are from. A registry and an issuance are separate logs.
- IPEX is `keri/ipex`, and makes the arguments for `exchange`.
- `verify` has no callback for loading. What is known is passed in.
- `keri/witness` keeps working with several workers. It loads the log for each request, and claims the
  sequence number in the store before it signs. Holding logs in memory is the caller's choice.
- A helper that signs and commits in one call goes in the README, not in the library.

Proposed, not decided: `pending` in the result of `verify` instead of an option for missing evidence,
and the details of `keri/controller`. It is sketched in `keri-api/controller.ts`, written with only the
public API, and used in program 8:

- A controller is an application with a keystore and a store, and manages any number of identifiers whose
  keys are all in its keystore. It makes the keys itself. No multisig until groups, see "Not included".
- `incept`, `rotate` and `interact` sign and store. `receipt` and `addAnchor` add what is missing. `sign`
  is for exchanges and replies, and stores nothing. There is no `resume` until these are settled.
- One store prefix per identifier. `verify` decides on every load what is complete and what is pending.
- Its methods take an identifier and not a log, since a log that the caller holds can be old.
- KAWA is internal to it. `introduce(oobi)` stores where a witness is.
- Registries, credentials, IPEX and mailboxes stay out of it.

Next: agree on this, and then implement pending key events (step 3).

## Sketch

Names are not decided. The shape is the point.

An event that is not complete is a `PendingEvent`. It belongs to a log, so it knows which keys,
backers and delegator it needs. It checks everything that is added to it.

```ts
const pending = incept({
  version: 2,
  keys: [key.publicKey],
  next: [next.publicKeyDigest],
  witnesses: [w1, w2, w3],
});

pending.raw;     // what to sign
pending.message; // what to send
pending.missing; // { signatures, receipts, anchor }. Names the keys that can still sign

let alice = pending.add(key.sign(pending.raw)).add(receipts).commit(); // Throws if something is missing
```

- `add` is the one way to add evidence: signatures, receipts and anchors. There is no `sign` on a
  pending event. A remote key is `pending.add(await kms.sign(pending.raw))`.
- `Signer.sign` then returns the key together with the signature, so that its result can be added as it
  is. The same goes for a routed message: the log it was made from says whose signature it is.
- There is no function per event type. `delegator` decides `icp` or `dip`, and the log knows `rot` or
  `drt`.

The price is a variable for the pending event also in the simplest case. Program 1 shows if that is
acceptable.

Anchoring works the same way for registries, issuances, revocations and delegated events:

```ts
const registry = alice.createRegistry();
const anchoring = alice.interact({ anchors: [registry] });
alice = anchoring.add(key.sign(anchoring.raw)).commit();
const committed = registry.add(alice).commit(); // finds the anchor in the log and attaches the seal
```

A co-signer on another machine makes the same pending event from the message it received:

```ts
const proposed = group.propose(message);
const pending = proposed.add(myKey.sign(proposed.raw));
```

Received data has one entrance, and only verified things come out of it:

```ts
const { logs, registries, credentials, messages, problems } = await verify([stored, stream]);
```

This would remove `backersFor`, `applyReceipt`, `attachSourceSeal`, `KeyEvent.receipt`'s `backers`,
`sign`, `allowPartiallySigned` and `RoutedEvent.verify` from the public API.

## Steps

**1. Fix the witness.** `#handleReceipt` (`src/witness/witness.ts:228`) stores signatures from an `rct`
without verifying them. One unauthenticated `POST /` with a forged receipt replaces the witness's own
signature. Its OOBI then serves a log that does not verify, and the controller gets no more receipts.

- Verify each couple against `storedEvent.raw`. Drop and log the ones that fail.
- Take the index from the backers of the receipted event, not from the latest key state.
- Tests: a forged signature from another backer is not stored; one in the witness's own name does not
  replace its own; the next event is still receipted; a receipt for an event before a backer rotation
  gets the index from that event.

**2. Write the programs we want to be able to write.** Only code against the wanted API, nothing
implemented:

1. One key: create, interact, rotate
2. Three witnesses, with receipts arriving one at a time
3. 2-of-3 signers on different machines, one of them async
4. A delegated identifier, in v2
5. Issue, grant and revoke a credential
6. A verifier that receives a grant, uses what it has stored, and stores the result
7. The witness, using only `keri`, with logs in v2

The others are in v1.

They are in `keri-api/`, next to this file, with the API they need in `keri-api/keri.d.ts`. Check them
with `npx tsc -p` on that folder.

**Stop here for review.** The open questions are decided on these programs, not in the abstract.

**3. Pending key events**, with programs 1–4, in both versions. The declarations in
`src/events/versions/` and the internal `create…` functions are there for it. Then move the witness to
them. It is the first real consumer, so it is the test of the design.

**4. Registries and credentials**, with program 5.

**5. `verify`** returns logs and routed messages with a verified sender, with program 6.

**6. Remove the old API**, and rewrite the README and `AGENTS.md`. The programs become the tests in
`test_consumer/`.

**7. Release**, when everything above is done. Until then only `dev` versions are published, from `main`.
Run all suites first, since `publish.yml` only builds. A `v*` tag publishes.

**Done:** `fixtures/cesr_20.cesr` is replaced, and `verify` reads it in a test. It is `kli init`,
`incept`, `interact`, `rotate` and `export` with KERIpy 2.1.0.dev3, one key, no witnesses.

## Done when

- The seven programs run, and none of them use one-letter labels, hex numbers or a key state as an
  argument.
- `keri/witness` imports nothing that decides or signs from outside `keri`. Today it needs
  `indexSignatures`.
- No function that adds evidence accepts evidence that does not verify.
- Events are byte-identical to KERIpy's: the vector and interop suites pass with unchanged fixtures.

## Open questions

| Question | Suggestion |
| --- | --- |
| Are the message constructors (`KeyEvent.incept` and so on) still public? | No. Two ways to do it is how the checks get skipped. `parse` and `encode` stay |
| Does loading a log always replay it? | Yes to begin with. A trusted snapshot is faster, but is a way past rule 1. Decide when it is measured |
| How does a witness continue from an event that does not have all its receipts? | An explicit option on the log, as `allowPartiallyWitnessed` is today |
| What happens when invalid evidence is added? | Throw. A witness that wants to drop it catches the error |

## Not included

- Network, storage and key management: a controller is built on top of `keri`, not in it
- Groups of identifiers (`group`, `join`), as KERIpy has them, at the controller level after step 3. In
  `keri` a group is keys and a threshold
- Recovery, partial and reserve rotations, and nested weights
- ACDC v2, which gets its own plan: SAIDs over the most compact form, blinded registries, and nested
  messages in attachments
- Creating `xip`, and traits in a v2 rotation
- Schema validation

## Rules

- Commit on a branch with short conventional-commit messages when `lint`, `check`, `test`,
  `test:vector`, `test:consumer`, `test:interop` and `test:deno` pass. The user merges, publishes
  and tags.
- APIs are replaced, not deprecated.
- Tests are written out, one `test()` per case, with the assertions in the test.
- Comments only where the code cannot say it.
