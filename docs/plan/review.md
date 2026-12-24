# Review, 2026-12-20

Four reviewers each read the branch with one focus: simplicity, the public API, how the specs will change, and porting to
other languages. I checked every finding marked **confirmed** myself, by running the reviewer's program or reading
KERIpy. All the programs are in the session scratchpad. Findings that more than one reviewer made are merged.

Order: what is wrong, then what to decide before release, then what the demo and the witness deployment need, then
cleanup.

## A. Wrong today

A1–A6 are fixed, each with a test that failed first. A2 and A5 also have KERIpy vectors. A6 went the way you chose: a
message verifies with the keys its signature names, and `SignedMessage.current` says whether they are still the
latest. The witness accepts only current keys, and so does the verifier program for a presentation.

A7–A12 are fixed too, with these differences from the fixes proposed below:

- A7 also made the arrays of `KeyState` `readonly`.
- A8: `SignedMessage` got no brand, since `keri` trusts it for nothing. The same argument removed the brand checks on
  results, credentials and the registry of `createCredential`.
- A11: `Credential.registry` stays a `string`. A credential without a registry parses, and `verify` reports that its
  status cannot be checked.
- A12: embeds are still compared as JSON. Both sides are parsed by JS, so comparing by SAID would change nothing.
  A KERIpy message with a whole-number key still fails its SAID check, which would take hashing the raw bytes to fix.

1. **A rotation does not check the prior next threshold.** All four reviewers found it, and it is confirmed.
   - `verifyContinuation` only checks that each new key is in the prior `n`.
   - `missingOf` only counts signatures against the new `kt`.
   - Result: one holder of a next key can rotate a 2-of-3 group to a key of their own and sign alone. `commit`, `verify`
     and the witness all accept it, and KERIpy rejects it.
   - The README says partial rotations throw, but they don't. `keri.md` says a rotation is "signed under the new keys'
     threshold", which is only half the rule.
   - Fix (`key-event-log.ts`): keep the prior `n` and `nt` on the entry. In `missingOf`, a `rot` or `drt` must also meet
     the prior `nt`, counted by each signer's position in the prior `n`.
2. **A rotation's signatures carry the wrong ondex (confirmed).**
   - `indexSignature` always writes ondex = index. When `k` is ordered differently from the prior `n` (the normal case
     for a group), the signature claims the wrong prior position, and KERIpy rejects it.
   - On reading, the ondex is ignored.
   - Fix (`keys/signer.ts`): write the prior position, using the big `2A` code when it differs from the index. Read it
     back for finding 1. Add a KERIpy vector with reordered keys.
3. **One malformed event makes `verify` throw for the whole batch (confirmed).**
   - Inputs that do it: `kt` greater than the number of keys, `kt: "0"`, `bt` greater than the number of witnesses.
   - `settle()` calls `missing` outside the try. The witness answers 500.
   - Also not checked:
     - duplicate keys or witnesses: one witness can sign twice and count twice toward the threshold;
     - `bt: "0"` with witnesses, which KERIpy rejects;
     - that `br` is a subset of the witnesses and `ba` is disjoint from them;
     - KERIpy's integer weights `"0"` and `"1"`.
   - Fix: one check in `follow`, so `incept`, `rotate`, `verify` and the witness all reject early with a message.
4. **An unsigned event blocks the real one (confirmed).**
   - `verify` treats the first event at a sequence number as first-seen even when it is only pending. So an unsigned
     `ixn` appended to a stream freezes the log at n: the signed event then "disagrees with the one that came first".
   - Fix: first-seen applies only to complete events, and a complete event replaces a pending one.
5. **The `e.d` of an exchange with embeds is wrong (confirmed against `grant.cesr`).**
   - We put `d` first and hash it empty. KERIpy puts `d` last and hashes the `#` placeholder.
   - So every grant we write differs from KERIpy's, and `verifyMessage` never checks `e.d`.
   - Fix: make `saidify` write the placeholder itself, which also removes the footgun from `said.ts`. Check `e.d` on
     read, and add a vector from `grant.cesr`.
6. **A message signed before its sender rotates can't be verified afterwards (confirmed).**
   - `verifyMessage` requires the latest establishment event. KERIpy checks an `exn` against the keys of the
     establishment event the signature names (`exchanging.py:95`).
   - Impact: a grant waiting in a mailbox dies at the sender's next rotation.
   - Fix: use the named event when it is in the log. Keep latest-only for `rpy`.
7. **`log.state` can be changed (confirmed).** For example, `log.state.keys.reverse()` in UI code makes the next event
   index its signatures wrongly. Fix: freeze it and type the arrays `readonly`.
8. **Rule 1 has holes (confirmed).**
   - A hand-built object passes `readGrant` and `admit`, since `SignedMessage` is not branded.
   - `verifyMessage` accepts a pending sender, even an unsigned inception.
   - `SignedMessage.embeds` are not verified, and the type doesn't say so.
   - Fix: brand `SignedMessage`; keep the pending-sender path internal to the witness.
9. **`verify` silently drops input it doesn't know.** An `ArrayBuffer`, a `Response` or `{}` gives an empty result with
   no problems; the README says it throws.
   - Fix: throw `TypeError` on anything unknown, and accept `ArrayBuffer`.
   - Uncertain: Safari's `ReadableStream` may lack `Symbol.asyncIterator`. Read it with `getReader()`.
10. **`missing` only describes the last pending event (confirmed).** With an incomplete `icp` followed by a complete
    `ixn`, `missing` is empty and `commit` throws. Fix: describe the first incomplete event, and name it.
11. **Interop gaps with KERIpy.** Both are things KERIpy writes and we report as malformed:
    - Credentials without `ri` or `r`: KERIpy leaves them out when they aren't given (confirmed, `proving.py:80-92`).
      `Credential.registry` would become `string | null`.
    - Digests other than Blake3, for example a SHA3 `i` or `n`.
12. **SAIDs depend on JS key order.** JS puts integer-like keys first, so the claims `{ name, "2024": … }` serialize
    with `"2024"` before `d`. Fix: reject integer-like keys in `claims`, `data` and the like. Compare embeds by SAID,
    not `JSON.stringify`.

## B. Decide before release

All of it is done, with these decisions:

- A seal is of kind `"event"`, `"digest"` or `"unknown"`, and an unknown one is given back with its fields.
- `readGrant` does not check the issuee, since the issuer grants a new credential and is not its issuee. The README says
  what to compare in each case. To find a grant, look for the message with its route, and then read it.
- `encodePublicKey` takes only `"Ed25519"` as `algorithm`. P-256 keys can not be verified yet either.
- `verify` keeps its one list, and the doc now says that known items always win. The result has `changed`.
- A problem is `{ kind, subject, detail }`.
- `Threshold` can hold groups of weights, and they throw until they are implemented.
- Claims can be any JSON. Sequence numbers stay `number`.
- `sign(by)` replaces `addSignature`, and takes a signer or a signature, so that a chain needs no variable. It takes one,
  as `receipt` and `anchor` do (they were `addReceipt` and `addAnchor`), and is called again for the next. `commit` is not async. An async signer is awaited in the argument, and `signAsync` can be added later.

Each of these is a breaking change. I recommend the first five.

- **`createRegistry({ issuer: log })`.**
  - Today it takes a string, and TEL events are always v1, which breaks rule 6.
  - A v2 issuer only finds out at `exchange(grant(…))`, the last step.
  - Taking the log gives the version once and lets it refuse early.
- **`Seal` gets a `kind`.**
  - New seal kinds are coming (source, latest establishment, registrar).
  - `"identifier" in seal` breaks when they arrive, and `sealOf` drops unknown seals silently today.
- **IPEX read side.**
  - Add `prior` to `SignedMessage`, and add `readAdmit`.
  - `readGrant(message, verification)` returns the issuance too.
  - The issuee check (`credential.issuee === grant.sender`) is easy to forget. Do it in the library, or at least spell it
    out in the README.
- **Names.**
  - `Grant.message` → `note`.
  - `Grant.credential` (a SAID) → `credentialSaid`.
  - `witness.aid` → `identifier`.
  - `WitnessOptions.dt` → `timestamp`.
- **`encodePublicKey` options.**
  - Rename `Ed25519SignerOptions` to `PublicKeyOptions` with `algorithm`, since WebCrypto keys are mostly P-256.
  - Accept `ArrayBuffer`, which is what WebCrypto returns.
- Open questions for you:
  - `verify({ known, received })` instead of one sniffed list. Today the doc says the first item wins, but in the code
    known items always win.
  - A `changed` set on the result instead of "an unchanged log is the same object". Object identity doesn't port, and it
    doesn't survive a copy.
  - Problems as `{ kind, subject, detail }` instead of strings.
  - `Threshold` able to hold multi-clause weights (`string[][]`), even if they aren't implemented yet.
  - `CredentialSubject` values as any JSON, not only `string`.
  - Sequence numbers stay `number`, documented as safe up to 2^53.

## C. For the demo page and the witness deployment

C1–C6 are done. C7, the performance, waits until after the demo. Differences from the text below:

- `collect` sends earlier events to any witness that lacks them, also one that was down, and not only to one that a
  rotation adds. KERIpy only takes events that it is a witness of on `/receipts`, so those go there.
- `createRequest(url, message)` and `readMailbox(response)` are exported for the rest: deposits, roles and polls.
- `log.events` also has what each event lacks. The witness needed it: it receipted an event signed by too few keys while
  an earlier event lacked receipts.
- `POST /` stores key events of any identifier, when they have all their signatures and receipts. A witness cannot know
  beforehand who will add it. `/receipts` was open to anyone already, so a public witness needs a limit in front of both.

1. **CORS in the witness.** A preflight gets 405 today, and `Keri-Aid` is not exposed. This blocks a browser page
   outright. Any origin is allowed, with no option for it: there are no cookies, and polls are signed.
2. **Reasons in rejections.** Every rejection is `400 {"error":"Bad Request"}`. Return the `WitnessError` message, and
   show `logger: console` in the example.
3. **A witness client in `keri/witness`.**
   - Today the caller has to know the receipt POST and the `CESR-ATTACHMENT` header.
   - KAWA's second pass, giving each witness the other witnesses' receipts, is left out silently. A fresh verifier then
     sees the old keys after a rotation, with no problem reported (confirmed).
   - Reading a mailbox means parsing SSE by hand.
   - Fix: `createReceiptor({ fetch, witnesses, timeout })`, where the timeout is for each request. `collect(event)` gives
     `{ receipts, failures }` and shares the receipts itself. The caller adds them to the event.
   - **A witness cannot be added in a rotation** (confirmed). It never gets the earlier events: `POST /` ignores key
     events, and `/receipts` refuses events from before it was a witness. KERIpy sends them to `POST /`. Fix this first.
4. **A log view.** Rendering history today needs `body.t/s/k/a`. Add `log.events`: type, sequence, said, state, anchors,
   signatures, receipts.
5. **The deploy example.**
   - It signs new `/loc/scheme` and `/end/role/add` replies in each isolate, so the OOBI is not stable. Take `timestamp`
     from an env var.
   - Add a `witness.oobi` getter.
6. **README recipes, not code.**
   - Save and restore: `encode` then `verify`. Pending events are included.
   - Resolve an OOBI: `fetch` then `verify([res.body])`. Pick the newest reply.
7. **Witness performance.** The witness replays the whole log on every request, and `bodyOf` re-parses `raw` on every
   access. That is O(n²) per replay. Fine for a demo; cache `bodyOf` before real load.

## D. Cleanup, do it in passing

- The protocol submodules keep the old argument layers (`signingKeys`, `backers`, the `legacy` objects in `logs`), plus
  `query`/`queryV2` and their pairs.
  - Fix: one `build(version, type, fields)` that reads the declarations. A new version is then just a declaration file.
- Message types are hard-coded in 10 files (`t !== "ixn"`, `"ii" in body`, everything else is `"exchange"`).
  - Fix: add `establishment`, `inception` and `delegated` flags to the declarations, and derive the rest from them.
- Brands: use private fields with `#x in y` in place of the WeakMap, WeakSet and `instanceof` checks.
- `keys`:
  - `verifySignatures` is only ever called with one signature.
  - Two different types are both called `Threshold`.
  - Ed25519 is hard-coded in five places. One algorithm table would cover them.
- Dead code:
  - `SaidArgs`, `serialize` exported from `events`, `WitnessStorage.digestsAt`.
  - The unreachable fallback in `speakerOf`, and indexed codes that can't be reached.
  - Credential `u`, and the string `dt` paths.
- The witness converts first-seen four times.
- Credentials are read in two places (`RESERVED` vs `ATTRIBUTE_METADATA`).
- Docs:
  - `keri.md:7` still says the API only makes v1.
  - `keri.md:107` has the rotation rule wrong.
- For a port to other languages: write `docs/specs/api-model.md`, a language-neutral model. It should cover:
  - pending to committed, and late evidence;
  - first-seen and escrow;
  - what is thrown and what is ignored;
  - the `referenced` loop.

## My order

1. A1–A6: rotation, thresholds, first-seen, `e.d`, old messages. These are security and interop. Each gets a test that
   fails first, plus KERIpy vectors for A2 and A5.
2. A7–A12 and the B items you agree with, since they break the API.
3. C1–C5, which is the demo work itself.
4. D in passing. Delete the plan when B is settled.
