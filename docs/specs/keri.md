# KERI — Curated Spec Reference

> Implementation-focused reference for the **Key Event Receipt Infrastructure** (KERI) specification, as implemented in this repo.

**Upstream:** https://github.com/trustoverip/kswg-keri-specification ([spec body](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md))

The public API makes, reads and verifies **KERI v1** and v2 messages with a JSON body. `Identifier.incept` with `version: 2` makes a v2 log, and what follows in a log is of its version. Witness-agreement specifics live in [`../kawa.md`](../kawa.md).

## 1. Where things live

| Concern | File(s) |
| --- | --- |
| Event construction (`icp`/`rot`/`ixn`/`dip`/`drt`) | `src/core/identifiers/key-event.ts` |
| Receipts (`rct`) | `src/core/identifiers/receipt-event.ts` |
| Seals | `src/core/identifiers/seal.ts` |
| What may follow in a log, and the key state after it | `src/core/identifiers/key-state.ts` |
| Logs, pending events, their evidence, delegator anchors | `src/core/identifiers/identifier.ts` |
| Routed messages (`qry`/`rpy`/`exn`) | `src/core/identifiers/routed-event.ts` |
| Registry events (`vcp`/`iss`/`rev`) | `src/core/credentials/registry-event.ts`, `src/core/credentials/issuance-event.ts` |
| Credentials (ACDC) | `src/core/credentials/credential-message.ts` |
| Message types | `src/core/messages/message.ts` |
| Fields of each message: order, values, which are the SAID | `src/core/messages/versions/` |
| Body types, derived from those | `src/core/messages/body.ts` |
| Reading and writing messages with their attachments | `src/core/messages/parse.ts`, `src/core/messages/encode.ts` |
| Version string, size and SAID | `src/core/messages/encode-event.ts`, `src/core/messages/said.ts` |
| Signing routed messages, and verifying their sender | `src/core/identifiers/signed-message.ts`, `src/core/identifiers/verify-message.ts` |
| Keys and signers | `src/core/keys/key-pair.ts`, `src/core/keys/signer.ts` |
| Signatures and thresholds | `src/core/keys/verify-signature.ts`, `src/core/keys/threshold.ts` |
| Cross-protocol verification | `src/core/verify.ts` |

**Not supported:**

- Recovery rotations, which replace earlier `ixn` events.
- Nested weight lists in a threshold. A flat list of fractions works.
- Key algorithms other than Ed25519, for signing and verifying.
- Configuration traits other than `EO` (no `ixn`) and `DND` (may not delegate), which are enforced. The others are ignored, and traits are only taken at inception.

## 2. Concepts

### Tetrad

KERI permanently binds: **KEL** (key event log) ↔ **AID** (autonomic identifier) ↔ **keypairs** ↔ **controllers**. Bindings persist across rotations because each event is signed by the currently authorised keys and references the prior event's digest.

### SCID vs AID

- **SCID** — qualified primitive cryptographically derived from a public key. Authority comes from the math; no recovery if the key is compromised.
- **AID** — SCID + KEL that supports rotation. The identifier persists as keys change.

### Pre-rotation

To rotate keys safely, the controller commits at inception (and at every rotation) to **digests of the next-generation public keys** without revealing the keys themselves.

- `n` — list of digests of next keys.
- `nt` — threshold for those next keys.
- On rotation, the new `k` must hash to the values previously committed in `n`; the new event commits a fresh `n` for the next-next generation.

An attacker who compromises current signing keys can't forge a rotation because only the digests of the next keys have been published.

## 3. Event types

Compact field labels:

| Label | Meaning |
| :-: | --- |
| `v` | Version string (always first) |
| `t` | 3-char message type |
| `d` | SAID of the enclosing block |
| `i` | Identifier (AID). KERIpy and the spec also call it the prefix. |
| `s` | Sequence number (hex) |
| `p` | Prior event SAID |
| `kt` / `k` | Signing threshold / keys |
| `nt` / `n` | Next-keys threshold / digests |
| `bt` / `b` | Backer (witness) threshold / list |
| `br` / `ba` | Backers to remove / add (rotation) |
| `c` | Configuration traits (`EO`, `DND`, `NB`, `DID`, …) |
| `a` | Anchors / seals |
| `di` | Delegator AID (`dip` only) |

### Versions

`icp`, `dip`, `ixn` and `rct` have the same fields in both versions. The others differ:

| Type | v1 | v2 |
| --- | --- | --- |
| `rot`, `drt` | `… br ba a` | `… br ba c a` |
| `qry`, `rpy` | no sender | `i` after `d` |
| `exn` | `i rp p dt r q a e` | `i ri x p dt r q a`, where `x` is the SAID of the `xip` |
| `xip` | – | starts an exchange |
| `vcp`, `iss`, `rev` | yes | moved to ACDC v2, as `rip`, `bup`, `upd` |

`parse` is as strict as KERIpy: an unknown field, another order, a value of the wrong kind or a version that is not declared makes the message `unknown`, with a `problem` that says why. `verify` reports it.

A log can go from v1 to v2, since KERIpy 2 continues older logs in v2. The `c` of a v2 rotation is written empty and not applied to the key state, as in KERIpy.

Registries, issuances and credentials are only made in v1, so `Registry.incept` throws on an issuer in v2. Those that others have made with one are verified. ACDC v2 is `unknown`.

Two defaults to know when comparing with KERIpy: `Identifier.incept` and `rotate` require every key to sign, where KERIpy requires a majority, and `witnessThreshold` is the fault-tolerant one of KAWA, so three witnesses require all three.

### Inception (`icp`)

Field order: `[v, t, d, i, s, kt, k, nt, n, bt, b, c, a]` (`s = "0"`).

For self-addressing AIDs `i == d`. Both are computed by replacing them with same-length dummy values, serialising, hashing, then substituting the CESR-encoded digest back.

`Identifier.incept` makes `i` a SAID for a transferable key, and uses the key itself as `i` for a single non-transferable one. A verifier also accepts a transferable key as `i`, as long as it is the only signing key.

Every establishment event is checked as KERIpy checks it, before it is accepted, so an event that can never be complete is a problem and not a pending event:

- `kt` is a count from 1 to `len(k)`, or one weight per key whose sum is at least 1. A weight is a fraction from 0 to 1, or the whole `"0"` or `"1"`.
- `nt` is the same over `n`, or `"0"` when `n` is empty.
- No key in `k`, digest in `n` or witness in `b` is listed twice. In a rotation, `br` are all witnesses, and `ba` are not yet.
- `bt` is from 1 to the number of witnesses after the event, or `"0"` when there are none.

### Rotation (`rot`)

Field order: `[v, t, d, i, s, p, kt, k, nt, n, bt, br, ba, a]`, with `c` before `a` in v2.

Rules: `s = previous.s + 1`, `p = previous.d`. Enough of the new `k` must hash to the previous event's `n` to meet its `nt`. The rest of `k` may be new keys, and the rest of `n` may be held back, but a digest that is held back has to be in the new `n` to be used later. The signatures must meet **both** thresholds: the new `kt` over `k` by index, and the prior `nt` over the prior `n` by ondex. A signature's ondex is where its key's digest sits in the prior `n`; when that differs from its index, it takes a big code (`2A` for Ed25519). A new key has no ondex, and takes a code for the current keys only (`B` or `2B`). KERIpy (`Kever.exposeds`) counts toward the prior `nt` only signatures whose ondex names their own key's digest.

### Interaction (`ixn`)

Field order: `[v, t, d, i, s, p, a]`.

State-preserving — anchors external data via seals in `a`. Signed by current keys.

### Receipt (`rct`)

Field order: `[v, t, d, i, s]`.

Body is just a reference to a key event; the signatures are attached via CESR groups, and are over the **receipted event's** bytes, not the receipt's. A witness names itself by its position in the event's `b`, using the `WitnessIdxSigs` group (count code `B` in v1, `L` in v2); anyone else non-transferable names itself by its identifier, using `NonTransReceiptCouples` (`C` in v1, `M` in v2) carrying `(id, sig)` couples. `event.attach(receipt)` turns a couple whose `id` is in `b` into an indexed signature, and ignores the couples of anyone else. Transferable signers use a `TransIdxSigGroups` seal instead, which this codebase does not read on a receipt.

In v1 the attachments of an `rct` and an `exn` are not in an attachment group, as KERIpy's habitat writes them. KERIpy's controller depends on it for a receipt: it strips one count code off the receipt a witness returns, and forwards the rest to the other witnesses.

An exported KEL carries no `rct` at all: the witness signatures ride on the events themselves as `WitnessIdxSigs`. The standalone `rct` is the witness-to-controller hop.

### Delegation (`dip` / `drt`)

`dip` is `icp` plus a `di` field naming the delegator AID. `drt` has the same fields as `rot`, and inherits the delegator from the `dip`. The delegator's KEL must carry an event (typically an `ixn`) whose `a` field anchors the delegated event via a key-event seal `{i, s, d}` — `i` being the delegate's AID, `s`/`d` the delegated event's sequence and SAID.

Two attachment groups can carry a _hint_ about which delegator event holds the anchor:

| Group | Fields | Meaning |
| --- | --- | --- |
| `SealSourceCouples` | `(snu, digest)` | Delegator event's sequence + SAID. Used when delegator is implied. |
| `SealSourceTriples` | `(id, snu, digest)` | Same, plus the identifier of the delegator. Filtered on `id == body.di`. |

Both are `sourceSeals` on the message, where a triple has an `id` and a couple does not. A delegated event is pending until the delegator's log anchors it: `event.anchor(log)` looks for any event of the delegator that anchors it, since KERIpy does not always send a hint. `verify` does so itself when the delegator's events are in the input.

### Routed messages (`qry` / `rpy` / `exn`)

| Type | Field order in v1 |
| --- | --- |
| `qry` | `[v, t, d, dt, r, rr, q]` |
| `rpy` | `[v, t, d, dt, r, a]` |
| `exn` | `[v, t, d, i, rp, p, dt, r, q, a, e]` |

They are in no log, so a signature has to say whose keys it is made with. That is an _endorsement_: the identifier, its establishment event, and indexed signatures. A query names no event, so it is signed with the keys the sender has now. Both are as KERIpy writes them. `log.exchange`, `log.reply` and `log.query` make a pending message that is signed with the keys of the log, and `verify` checks its sender against the sender's log. A message is verified with the keys of the establishment event that its endorsement names, as KERIpy's `exchanging.py` resolves them, so a message signed before a rotation still verifies after it. A query names none, and is verified with the latest keys. `SignedMessage.current` says whether the keys were the latest: after a rotation away from stolen keys, the thief can still sign messages that name the old event, so a caller that needs a fresh signature refuses one that is not current.

`e` in an `exn` holds whole messages, such as the credential in an IPEX grant. Their attachments cannot be in the JSON, so they follow the `exn` in `PathedMaterialCouples` groups, each with the path of its message, such as `-e-acdc`. The block has its own SAID `d`, written after the labels and computed over the 44-character `#` placeholder, as KERIpy's `exchanging.exchange` does; `verify` checks it.

### Attachments

`parse` gives each message the attachments its kind has a use for, and leaves out the rest. Sequence numbers and ordinals in them are numbers, and a message with one above `Number.MAX_SAFE_INTEGER` is read as `unknown`.

| `kind` | Body | Attachments |
| --- | --- | --- |
| `key-event` | `icp`, `rot`, `ixn`, `dip`, `drt` | `signatures`, `witnessSignatures`, `sourceSeals`, maybe `firstSeen` |
| `receipt` | `rct` | `witnessSignatures`, `nonTransferableSignatures` |
| `query` | `qry` | `endorsements`, `nonTransferableSignatures` |
| `reply` | `rpy` | `endorsements`, `nonTransferableSignatures` |
| `exchange` | `exn`, or `xip` in v2 | `endorsements`, `nonTransferableSignatures`, `embeds` |
| `registry` | `vcp`, `iss`, `rev` | `sourceSeals` |
| `credential` | ACDC | `sourceSeals` |
| `unknown` | anything else, or malformed |  |

| Group | v1 | v2 | Field of the message |
| --- | :-: | :-: | --- |
| `ControllerIdxSigs` | `-A` | `-K` | `signatures` |
| `WitnessIdxSigs` | `-B` | `-L` | `witnessSignatures` |
| `NonTransReceiptCouples` | `-C` | `-M` | `nonTransferableSignatures` |
| `FirstSeenReplayCouples` | `-E` | `-O` | `firstSeen` |
| `TransIdxSigGroups` | `-F` | `-X` | `endorsements`, with `establishment` |
| `SealSourceCouples` | `-G` | `-S` | `sourceSeals`, without `identifier` |
| `TransLastIdxSigGroups` | `-H` | `-Y` | `endorsements`, without `establishment` |
| `SealSourceTriples` | `-I` | `-T` | `sourceSeals`, with `identifier` |
| `PathedMaterialCouples` | `-L` | `-P` | the attachments of an embedded message, in `embeds` |
| `AttachmentGroup` | `-V` | `-C` | holds the others |

A source seal points at the event that proves the message: a couple on a delegated event or a registry event names the key event that anchors it, and a triple on a credential names its issuance. KERIpy ignores a couple on a credential. `attachSourceSeal` in `src/core/identifiers/key-event.ts` writes the right one.

## 4. SAID

A SAID is a digest of the very block it lives in. Computation:

1. Replace SAID-bearing fields (`d`, and `i` when self-addressing) with **dummy values of the correct CESR-encoded length** so the serialised size is stable.
2. Canonically serialise (JSON / CBOR / MGPK as declared by `v`).
3. Hash (default Blake3-256). `keri` makes Blake3-256, and checks a SAID or a next key digest with the algorithm of that digest, each field on its own: KERIpy can write a SHA3 `i` next to a Blake3 `d`.
4. CESR-encode the digest.
5. Substitute back.

The version string `v` carries the body length, so it must also be size-stable before hashing. `encodeEvent` in `src/core/messages/encode-event.ts` handles this by sizing fields with `"#"` placeholders before calling `saidify`. Recomputing a SAID uses the version string of the body as it is, since it is part of what was hashed.

## 5. Seals

Seals appear in the `a` field of events and bind external data into the KEL.

| Seal | Fields | Used for |
| --- | --- | --- |
| Digest | `d` | Generic commitment |
| Merkle root | `rd` | Compact commitment to many items |
| Source event | `s`, `d` | Sequence + SAID in an implied AID's KEL (delegations, credential issuance) |
| Key event | `i`, `s`, `d` | Explicit AID + sequence + SAID in another KEL |
| Latest establishment | `i` | Reference to latest establishment event of `i` |

`a` on `ixn` events is the primary anchor for credentials and exchanges.

## 6. Per-event processing

Replaying a KEL from `icp` forward yields deterministic state. Steps 1–4 and 7 are `applyEvent` in `src/core/identifiers/key-state.ts`, and the evidence of 5 and 6 is `src/core/identifiers/identifier.ts`:

1. Validate structure and event type (`icp`/`ixn`/`rot`/`dip`/`drt`).
2. Verify SAID — recompute and compare `d`. For an inception, `i` must be either that same SAID or the event's only signing key.
3. For non-inception events, verify sequence continuity (`s == prev.s + 1`) and prior digest chaining (`p == prev.d`). Nothing may follow an event without next keys.
4. For rotations, verify that the digest of each new key is in the prior `n`.
5. Verify the signatures against the signing threshold, and those of the witnesses against the witness threshold. Both are over `raw`, and the body is read from `raw` too, so what is checked is what was signed.
6. For `dip`/`drt`, wait for the delegator's anchor (see Delegation above).
7. Apply state transition.

Resulting state shape (`KeyState`):

```ts
{
  identifier: string,
  version: 1 | 2,
  sequence: number,
  digest: string,                // the SAID of the last event
  keys: string[],
  threshold: Threshold,          // a count, or a list of fractions
  next: string[],                // digests of the next keys
  nextThreshold: Threshold,
  witnesses: string[],
  witnessThreshold: number,
  delegator: string | null,
  establishmentOnly: boolean,    // EO
  doNotDelegate: boolean,        // DND
}
```

## 7. Duplicity

Duplicity = two distinct events sharing `(i, s)`. Witnesses follow a **first-seen** policy: receipt the first verified event at a sequence number, ignore later conflicting versions. First seen holds only for an event that is accepted. `verify` keeps one pending event per sequence number and replaces it with one that has come further (complete over signed over unsigned), where KERIpy keeps every candidate in its escrows; both accept the first that is complete. The basis of KAWA — see [`../kawa.md`](../kawa.md).

A controller proven duplicitous is permanently distrusted: any verifier observing two valid-but-conflicting events at the same `(i, s)` MUST refuse the AID.

## 8. Witnesses (KAWA in brief)

- Controller designates `N` witnesses in `b` and a threshold `bt` (toad) at inception.
- For each new event, controller broadcasts to witnesses; each returns an `rct`.
- Controller re-broadcasts so every witness holds every other witness's receipt.
- Verifiers require ≥ `bt` valid witness signatures from `b` for confirmation.

Constraint for duplicity-immunity: `M > F`, `M = bt`, `F = N − M`.

Implementation notes (deviations from spec) live in [`../kawa.md`](../kawa.md).

## 9. When to consult the upstream spec

- Anything listed as not supported in section 1.
- Message types other than those in section 3.

Direct links:

- [Foundational concepts](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md#keri-foundational-overview)
- [Field labels & ordering](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md#keri-data-structures-and-labels)
- [Seals](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md#seals)
- [Key event messages](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md#key-event-messages)
- [Receipt messages](https://github.com/trustoverip/kswg-keri-specification/blob/main/spec/spec-body.md#receipt-messages)
