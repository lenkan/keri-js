# Fixtures

| Path | Made by | With |
| --- | --- | --- |
| `events/` | `generate-event-vectors.py` | KERIpy 1.3.6 and 2.1.0.dev3 |
| `routed-events/` | `generate-routed-vectors.py` | KERIpy 1.3.6 and 2.1.0.dev3 |
| `credentials/` | `generate-credential-vectors.py` | KERIpy 1.3.6 |
| `codes/` | `generate-code-dump.py` | KERIpy 1.3.6 and 2.1.0.dev3 |
| `fields/` | `generate-field-dump.py` | KERIpy 1.3.6 and 2.1.0.dev3 |
| `cesr_test_vectors.json` | `generate-test-vector.py` | a 2.x development release |
| `gleif/` | `fetch-gleif.ts` | GLEIF's public witnesses, on the date in `fetched.json` |
| `*.cesr` | captured by hand from a running KERIpy |  |

Do **not** regenerate `cesr_test_vectors.json` with the pinned KERIpy. Its tables are older than those of the 2.x release that made the file.

## Regenerate

KERIpy 1.3.6 comes from `requirements.txt`. `npm run test:interop` uses the same `.venv`:

```sh
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/generate-event-vectors.py fixtures/events
.venv/bin/python scripts/generate-routed-vectors.py fixtures/routed-events
.venv/bin/python scripts/generate-credential-vectors.py fixtures/credentials
```

KERIpy 2.x needs Python 3.14:

```sh
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-event-vectors.py fixtures/events
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-routed-vectors.py fixtures/routed-events
```

Each generator writes `keri-<version>` in the directory it is given, and replaces what was there for that version. The tests read every version they find.

`gleif/` has the live logs of GLEIF Root, External and Internal. A new copy usually has more events, so update the sequence numbers in `src/core/logs/verify.test.ts`. The timeline on the demo page shows the same files:

```sh
node scripts/fetch-gleif.ts
```

`codes/` and `fields/` are for comparing our tables with KERIpy's. `drift.test.ts` lists every difference. To compare with another release, dump it and add it to that test:

```sh
uv run --no-project --python 3.13 --with keri==1.3.6 scripts/generate-code-dump.py > fixtures/codes/keri-1.3.6.json
uv run --no-project --python 3.14 --with keri==2.1.0.dev3 scripts/generate-code-dump.py > fixtures/codes/keri-2.1.0.dev3.json
```

## Format of the logs

Nothing in them is specific to keri-js. There is one log in each file of `events/`:

```jsonc
{
  "keripy": "1.3.6",
  "name": "backers",
  "version": "1.0",
  "controllers": [{ "seed": "<hex>", "public": "DGx7..." }],
  "backers": [{ "seed": "<hex>", "public": "BKK9..." }],
  "events": [
    {
      "name": "icp", // what the event is there to show
      "sad": { "v": "KERI10JSON...", "t": "icp" },
      "raw": "{\"v\":\"KERI10JSON...\"}",
      "attachments": "-VBa-AAB..."
    }
  ],
  "state": { "i": "...", "kt": "1" } // KERIpy's key state record, without its first-seen `dt`
}
```

- A message is `raw + attachments`, and the stream of a log is those concatenated.
- Which keys signed is only in the indices of the signatures.
- A delegated log has the events of its delegator too, in stream order. `state` is that of the delegate.
- `backers` are the non-transferable keys of the log. In `receipts`, one of them is not a witness of any event.
- A seed gives both a transferable `D…` key and a non-transferable `B…` one. `public` is the one the log uses.

`generate-credential-vectors.py` writes a `chained` log, where GLEIF issues a QVI credential and the QVI issues a Legal Entity credential with an edge back to it. KERIpy verifies the log before it is written: a registry without its `NB` trait parses, but every issuance in it is rejected. Timestamps are constants, so that the files do not change on each run.
