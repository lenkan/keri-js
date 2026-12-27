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

1. **Nothing unverified looks verified.** They have different types: `Identifier`, a verified key event log, and `PendingEvent`. A message from `parse` is neither.
2. **The library works out what an event needs**: which keys sign, which witnesses receipt, who anchors it. It never asks for something it can work out.
3. **One way in, one way forward.** Received data goes through `verify`. New events are proposed, completed and committed.
4. **Words in arguments.** KERI's one-letter labels are only in message bodies.
5. **Keys can be anywhere.** `sign` takes a signature as well as a signer, so signing can be async and on another machine. Only `parse` and `verify` are async, since they read streams.
6. **The version is chosen once, in `Identifier.incept`.** What follows in a log is of its version, and a receipt is of the version of its event.
7. **No cryptography of our own.** Hashes and signatures come from `@noble/*`, and randomness from the platform. `keri` decides what is hashed and signed, and what has to match.

No network, no storage and no `node:` imports. The only dependencies are `@noble/*`, used in `core/keys`, and `cesr` has none. Values are never modified: only `commit` changes something, and only a log.

## Decisions

- Evidence is signatures, receipts and anchors, with one method for each: `sign`, `attach` and `anchor`. `attach` takes receipts and signed copies, as they arrive in a stream. They throw on evidence that is not valid. Someone who wants to drop it catches the error.
- A new log is made by a static method on its class, `incept` or `issue`, and `from` starts it. What continues one is a method on it: `rotate`, `revoke`.
- A registry and a credential can only lack their anchor, so `from` takes the log of the issuer. A revocation goes through `commit`, so that there is no revoked copy next to a `Credential` that says issued.
- A `Credential` is an ACDC and its log together, so one that exists is issued. `Credential.issue` takes the ids of the issuer and the registry, and needs no `Registry`.
- `commit` changes a log in place. With a new value for each event, keeping the old one by mistake would fork the identifier.
- Receipts and signatures that arrive after the commit are committed like an event: the log takes an event that it has already.
- A log does not know about registries, credentials or IPEX. It anchors seals. A registry and a credential have logs of their own.
- `verify` keeps nothing, and does not call back to load anything. What is known is passed in, apart from what is received. An `Identifier` that is received is verified again, so what is trusted follows from where it is passed and not from its type.
- The functions that make a bare message, with nothing checked, are not public. Two ways to do it is how checks get skipped.
- Loading a log replays it. A trusted snapshot would be faster, but is a way past rule 1.
- `keri/controller` and `keri/witness` are the two sides of one protocol, and do not import each other. A witness does not ship what a controller needs, and the other way around. Both can use the `Store` of `keri/store`.
- `Controller` takes the `id` of an identifier, and loads its log for each call. An `Identifier` that the caller holds may be older than the store, and signing from it would fork the log.
- `Controller` claims the sequence number in the store before an event leaves it. An event that is not complete blocks the next one, and cannot be withdrawn, since a witness may have receipted it.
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
- Registries and credentials in `Controller`. Make them with `keri`, and anchor them with `interact`
- Groups of identifiers. In `keri` a group is keys and a threshold, and `Controller` makes identifiers with one key
- Recovery rotations, and groups of weights in a threshold
- ACDC v2: SAIDs over the most compact form, and blinded registries
- Validating claims against their schema
