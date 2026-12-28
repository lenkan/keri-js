# Design

## North star

`keri` has the building blocks for compliant and secure KERI infrastructure, and works with what KERIpy and vLEI run today. Services, wallets and deployments are built on it, somewhere else.

- **What gets in:** real data from KERIpy or vLEI needs it, or a project built on `keri` cannot do it well on its own.
- **The protocol is here, and running it is not.** How a witness answers a request is in `keri`. Hosting, durable storage, rate limits and UI are not.
- **When goals conflict:** correctness first, then compatibility, then ergonomics.
- **When the specification and KERIpy differ:** read both, and write only what both accept.

It does not have to be complete to be released. What comes next is in [`roadmap.md`](roadmap.md).

## The API

With `keri` you hold verified identifiers, propose events, and add the evidence they need. Messages are only what goes in and out.

## Rules

1. **Nothing unverified looks verified.** An `Identifier`, a `Registry` and a `Credential` are verified. A `KeyEvent` and a `RoutedEvent` say in `missing` what they lack. Until that is nothing, a `KeyEvent` cannot be committed, and a `RoutedEvent` cannot be encoded. A message from `parse` is none of these.
2. **The library works out what an event needs**: which keys sign, which witnesses receipt, who anchors it. It never asks for something it can work out.
3. **One way in, one way forward.** Received data goes through `verify`. New events are proposed, completed and committed.
4. **Words in arguments.** KERI's one-letter labels are only in message bodies.
5. **Keys can be anywhere.** `sign` takes a signature as well as a signer, so signing can be async and on another machine. Only `parse` and `verify` are async, since they read streams.
6. **The version is chosen once, in `Identifier.incept`.** What follows in a log is of its version, and a receipt is of the version of its event.
7. **No cryptography of our own.** Hashes and signatures come from `@noble/*`, and randomness from the platform. `keri` decides what is hashed and signed, and what has to match.

No network, no storage and no `node:` imports. The only dependencies are `@noble/*`, used in `core/keys`, and `cesr` has none. Two things change in place, and nothing else: `sign`, `attach` and `anchor` change an event, and `commit` changes a log, and the credential that a revocation is for. Each changes nothing when it throws.

## Decisions

- Evidence is signatures, receipts and anchors, with one method for each: `sign`, `attach` and `anchor`. `attach` takes receipts and signed copies, as they arrive in a stream. They throw on evidence that is not valid. Someone who wants to drop it catches the error.
- Everything starts from an `Identifier`. Its methods make key events, which go into its log, and routed events, which go to someone else. It never has keys.
- A registry, an issuance and a revocation are key events of the issuer: the interaction, together with what it anchors. `commit` gives the `Registry` or the `Credential`, so neither exists before it is anchored.
- `commit` of a revocation changes the log and the credential together, so that there is no `Credential` that says issued next to a log that has revoked it.
- `messages` of an issuance has only the key event log. It is what witnesses get, and a credential is not for them.
- An interaction anchors one issuance or revocation, since KERIpy 1.3.6 does not accept one that shares its interaction with another seal.
- `issue` takes the id of the registry and not a `Registry`, and looks for it in the log.
- `sign` and `attach` change an event in place, as `commit` does a log. With a new value each time, keeping the old one by mistake would lose a signature, or fork the identifier.
- The type of a `RoutedEvent` does not say whether it is signed. `complete` does, and `messages` throws, so that `encode` cannot send one that is not.
- Receipts and signatures that arrive after the commit are committed like an event: the log takes an event that it has already.
- An `Identifier` does not know about IPEX. That is one protocol of exchanges, and makes what `exchange` takes.
- `verify` keeps nothing, and does not call back to load anything. What is known is passed in, apart from what is received. An `Identifier` that is received is verified again, so what is trusted follows from where it is passed and not from its type.
- The functions that make a bare message, with nothing checked, are not public. Two ways to do it is how checks get skipped.
- Loading a log replays it. A trusted snapshot would be faster, but is a way past rule 1.
- `keri/controller` and `keri/witness` are the two sides of one protocol, and do not import each other. A witness does not ship what a controller needs, and the other way around. Both can use the `Store` of `keri/store`.
- `Controller` takes the `id` of an identifier, and loads its log for each call. An `Identifier` that the caller holds may be older than the store, and signing from it would fork the log.
- `Controller` claims the sequence number in the store before an event leaves it. An event that is not complete blocks the next one, and cannot be withdrawn, since a witness may have receipted it.
- `Controller` stores a registry, an issuance or a revocation before it claims the sequence number of the event that anchors it, so that what the log anchors cannot get lost. One that never gets anchored does no harm, since `verify` does not accept it.
- A `Keystore` signs, and never gives out a private key. It makes keys at random, and finds the next one by its digest, so nothing has to say which key belongs to which identifier.
- `Controller` believes a location only when the one who is there has signed it.
- `keri/witness` works with several workers on one store. It loads the log for each request, and claims the sequence number in the store before it signs.

## What KERIpy writes and `keri` does not

`keri` reads and verifies these:

- Data in `a` of an event that is not a seal.
- Receipts with indexed signatures, or with more than one couple.
- A v1 log that moves to v2 in a rotation, `xip`, and traits in a v2 rotation.

## Not included

- A `Keystore` and a `Store` that last. The package only has those in memory
- Groups of identifiers. In `keri` a group is keys and a threshold, and `Controller` makes identifiers with one key
- Recovery rotations, and groups of weights in a threshold
- ACDC v2: SAIDs over the most compact form, and blinded registries
- Validating claims against their schema
