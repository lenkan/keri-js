# Roadmap

What moves `keri` towards its [north star](design.md), and nothing else. Bugs and small improvements are GitHub issues. What is decided and built is in `design.md`.

## Now

At most three.

## Planned

These go in, in this order. At most five.

1. **Documentation for agents.** Done when an agent that has only the published package or `llms.txt` can issue, revoke and verify a credential, and run a controller with witnesses. `llms.txt` is generated from the README and the tested examples.
2. **Chained credentials.** `verify` reads the edges of a credential, but does not enforce their operators, such as `I2I`. Done when a chain with a broken link is refused.
3. **vLEI demo.** Done when the vLEI page issues a chain of credentials that uses the vLEI schemas, from a root down to a role, and verifies it.

## Maybe

Ideas, with what would make us do them. Drop one when that is no longer likely.

- **Mailboxes for identifiers that the witness is not a witness of.** An option of `Witness` that says who else may have one, since anyone can make an identifier for free. When someone wants to host a mailbox that is not a witness.
- **Evidence that two logs conflict.** `verify` reports a conflict like any other problem, in text. When someone builds a watcher.
- **Native CESR.** A log that is made, sent and verified without JSON. When real data or a project built on `keri` needs it.
- **CBOR.** Reading and verifying messages from KERIpy in CBOR. When someone has to read such data.
- **Field names that are whole numbers.** JavaScript moves a key like `"2024"` first, so a valid message from KERIpy that has one after another field is refused with a SAID mismatch, and the same content made here and in KERIpy gets different SAIDs. The digest has to be over the bytes as they were received. When real data has such a field.

## Not here

These are projects of their own, built on `keri`:

- A hosted witness: durable storage, accounts, rate limits and monitoring
- Wallets
- A vLEI sandbox: a hosted root chain, where anyone can make a QVI or a legal entity
- A Signify client. Signify is the API of KERIA and not part of KERI, so it shows whether `keri` is easy to extend
