# KERI witness on Deno Deploy

One file. Deno KV backs the `Store`, `Deno.serve` takes the witness's `fetch`, and there is no build
step — the `deno` export condition points at the TypeScript source.

Deno Deploy runs isolates in several regions at once, so there is no single writer. That is what
`Store.create` is for, and the KV adapter implements it with an atomic `check({ versionstamp: null })`.
The witness uses it to claim a sequence number before it signs a receipt, so that two isolates cannot
receipt different events there, and to claim a slot for each mailbox deposit.

## Run it

```sh
WITNESS_SEED=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=') \
WITNESS_URL=http://localhost:8000 \
WITNESS_TIMESTAMP=2026-01-01T00:00:00Z \
deno task dev
```

It prints the OOBI of the witness, which ends with its AID. Point a controller at it:

```sh
kli oobi resolve --name ctrl --oobi-alias wit --oobi <witness-oobi>
kli incept --name ctrl --alias ctrl --wits <witness-aid> --toad 1 --receipt-endpoint \
  --icount 1 --isith 1 --ncount 1 --nsith 1 --transferable
```

## Deploy it

Set `WITNESS_SEED`, `WITNESS_URL` and `WITNESS_TIMESTAMP` in the project's environment, then `deno deploy`.

`WITNESS_SEED` is the witness: the AID is the public key derived from it, so losing it leaves every
controller that lists it as a backer stuck below its threshold. `WITNESS_URL` is signed into those
controllers' KELs through `/loc/scheme`, so it has to stay reachable for as long as they do.

`WITNESS_TIMESTAMP` is when the witness announced that URL. Change it only when the URL changes: the newest
announcement is the one that counts.

## Copying this out

`deno.json` maps `keri/witness` to this repository's source. Point it at `npm:keri/witness` instead.
