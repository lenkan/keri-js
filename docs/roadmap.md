# Roadmap

Where `keri` is going, and what is likely to change. Bugs and work that is ready to start are GitHub issues. What is decided and built is in [`design.md`](design.md).

Remove an entry when it is done or dropped. If it left a decision behind, put that in `design.md`.

## Refactors

### `keri/mailbox`

The service side of a mailbox, taken out of `Witness`: it stores what `/fwd` brings, answers `mbx` queries, and keeps the mailbox role. `keri/witness` uses it. `readMailbox` stays in `keri/controller`, since the two sides of a protocol do not import each other.

Do it when a mailbox has to run without a witness. Until then it has one user. To decide first:

- Who it accepts. `Witness` only serves identifiers that it is a witness of, and a mailbox on its own needs another rule. The one on the `legacy` branch has an enrolment step.
- Where it gets the logs of those identifiers. A witness has them from receipting.
- Where the code that reads a request goes, since both services need it.

## Before a witness gets real load

- It replays the whole log on every request, and `signedBody` parses `raw` again on every access, so the time for a request grows with the log. Cache `signedBody` first.
- `POST /` and `/receipts` take events of any identifier, since a witness cannot know who will add it. A public witness needs a rate limit in front of both.
