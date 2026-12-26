# Roadmap

What moves `keri` towards its [north star](design.md), and nothing else. Bugs and small improvements are GitHub issues. What is decided and built is in `design.md`.

## Now

At most three.

1. **Augmented rotation.** A rotation may add new keys, if the keys that were committed to meet the prior next threshold. `keri` refuses it, so the log of GLEIF Internal does not verify after event 30. Done when the logs of GLEIF Root, External and Internal verify, and are fixtures.
2. **Release.** Done when `0.2.0` is `latest` on npm.

## Planned

These go in, in this order. At most five.

1. **Chained credentials.** `verify` reads the edges of a credential, but does not enforce their operators, such as `I2I`. Done when a chain with a broken link is refused.
2. **vLEI demo.** Done when the demo page verifies a chain of credentials that uses the vLEI schemas, from the root down to a role.
3. **Native CESR.** Done when a log can be made, sent and verified without JSON.
4. **CBOR.** Done when messages from KERIpy in CBOR are read and verified.

## Maybe

Ideas, with what would make us do them. Drop one when that is no longer likely.

- **Mailboxes for identifiers that the witness is not a witness of.** An option of `Witness` that says who else may have one, since anyone can make an identifier for free. When someone wants to host a mailbox that is not a witness.
- **Evidence that two logs conflict.** `verify` reports a conflict like any other problem, in text. When someone builds a watcher.

## Not here

These are projects of their own, built on `keri`:

- A hosted witness: durable storage, accounts, rate limits and monitoring
- Wallets
- A Signify client. Signify is the API of KERIA and not part of KERI, so it shows whether `keri` is easy to extend
