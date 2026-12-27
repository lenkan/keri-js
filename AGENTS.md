# CLAUDE.md

## Project Overview

KERI-JS is a TypeScript implementation of KERI (Key Event Receipt Infrastructure), a cryptographic key management and identity framework. It is a single published package, `keri`. Its core is primitives: pure over bytes, no transport, no storage, no platform.

`src/witness/` and `src/controller/` are built on top of them, and are the two sides of one protocol. They do no I/O of their own either. `keri/witness` hands back a `fetch(request)` and reads through the `Store` of `keri/store`, which the caller supplies, but it owns a wire format, a storage layout and a retention policy, none of which belong on the `keri` surface. `keri/controller` has `Controller`, which makes identifiers and gets their receipts, over a `Keystore`, a `Store` and a `fetch` that the caller supplies. The two never import each other, except in tests.

The verifier and mailbox-service implementations and the apps that composed them are **not** in this repository. They live on the `legacy` branch.

Each folder in `src/` is one entry point of the package. `cesr` is bytes, `core` is `keri` itself and is built on it, `store` is an interface that uses nothing, and the others are built on `core/main.ts` the way a consumer would be. The design, and why, is in `docs/design.md`.

The north star is at the top of `docs/design.md`. Question what does not lead towards it, also when the user asks for it.

What is planned is in `docs/roadmap.md`. It is short on purpose:

- Remove an entry in the same change that finishes it. If it left a decision behind, put that in `docs/design.md`.
- Only the user adds, moves or drops an entry. Suggest it, and wait for an answer.
- An entry in Now or Planned says what is true when it is done. One in Maybe says what would make us do it.
- A list that is full takes a new entry only when another one leaves.
- Read the whole roadmap against the north star each time you change it, and say what no longer fits.

`src/core/` is split by subject, and not by layer: `keys`, then `messages` (the fields of every message, and reading and writing them), then `identifiers` (key events, seals, receipts, signed messages, and `Identifier`), then `credentials` (`Registry`, `Issuance`, `Credential`). Each uses only those before it. What makes a bare event is next to the class that uses it. `verify.ts` is next to `main.ts`, since it needs all of them.

Each submodule has a `main.ts` that defines what it shows the others. `cesr` also has an `internal.ts`, since `keri/cesr` publishes its `main.ts`, and an import of `internal.ts` says at its own call site that it reaches past that. Every import crossing between submodules must target one of those two, never another submodule's other files. `src/core/main.ts` may only use `main.ts`, since the package surface is assembled from it. Which submodule may use which is the table `USES` in `scripts/check-imports.ts`.

`test_consumer/` is the exception in the other direction: it consumes the library through the package name (`keri`, `keri/cesr`) the way a dependent would, which is what makes it a test of the published surface. It is a private npm workspace of its own, with the tests in `test_consumer/tests/`. `test_browser/` is another, with a few happy paths that depend on what a browser has. Unit tests under `src/` may also reach `test_utils/`, which never ships. All of this is enforced by `scripts/check-imports.ts`, run as part of `npm run lint`.

`demo/` is two pages in React, Mantine and React Router, in `demo/src/pages/`, that also reach the library through the package name: the examples, and the vLEI as a use case. `demo/src/routes/` gives each its title and description, and `PAGES` in `demo/src/site.ts` lists them for the routes and the sitemap. Links between them are relative. They show the programs in `demo/src/examples/` in an editor, and `demo/src/runner/` runs them in a Web Worker. The browser runs those files as they are, so they are JavaScript without types in a `.ts` file, and `examples.test.ts` runs them on Node. Write them to be read. The text around each program in `demo/src/pages/` names lines to change, so keep the two in step. `demo/src/gleif/` makes the timeline from `fixtures/gleif/`. The worker has the origin of the page: never run code that comes from a link. The build puts each page in its HTML, so that search engines find the text: the first render cannot read anything from the browser, or hydration fails. `.github/workflows/pages.yaml` tests and builds it on every pull request, and also deploys it to GitHub Pages on every push to `main`. It is a private npm workspace with its dependencies in `demo/package.json`, and it depends on `keri` as `file:..`, not `*`, which could fetch the published one. `scripts/prepare-publish.ts` removes `workspaces` from the published manifest.

The package has six entry points: `keri`, `keri/cesr`, `keri/ipex`, `keri/store`, `keri/controller` and `keri/witness`. There are no per-protocol subpaths. The last four publish names that appear nowhere in `keri`: IPEX is one protocol of exchanges that most consumers do not need, `Store` is shared by what needs storage, and the witness brings a router, an SSE encoder and a storage layout that do not belong in every consumer's bundle.

`node:` builtins may not be imported from `src/` at all; `*.test.ts` files are exempt. This keeps the package runnable on Deno and in the browser.

Which packages `src/` may import is set by the `overrides` in `biome.json`: none, except `@noble/*` in `src/core/keys`. A later override replaces the options of a rule, and does not add to them. Biome also rejects an import that is not a declared dependency, which npm hoisting would otherwise hide until someone installs the published package. `npm run knip` rejects a dependency that nothing imports. It does not catch one that only tests or scripts import, which belongs in `devDependencies`.

Unit tests and vector tests run directly off `src/` with no build step, since Node strips types natively. The demo does too: it resolves `keri` with the `deno` export condition, which points at `src/`. `test:consumer` is the exception: it tests `dist`, so its `pretest:consumer` hook builds first.

`tsconfig.json` only references the projects, so that editors find the right one, and `tsc -b` checks them all. `tsconfig.build.json` builds `dist`, and checks that `src/` runs everywhere: it has no Node types, and only the ECMAScript and web APIs that all the runtimes have. `tsconfig.node.json` is for tests and scripts, and each workspace has its own.

The tests in `demo/` run on Vitest, since Node cannot load JSX, CSS modules or `?raw`. All other tests run on `node:test`.

## Commands

```sh
npm run test            # Everything below that needs only `npm install`
npm run test:unit       # Unit tests, no build needed
npm run test:vector     # CESR test vectors and KERIpy interop vectors
npm run test:consumer   # Public surface through the package name
npm run test:browser    # A few scenarios in Chromium, Firefox and WebKit
npm run test:demo       # The demo pages, and the programs on them
npm run demo            # The demo pages, on a local server
npm run lint            # Biome + import boundary check
npm run check           # tsc -b: build, and type check everything
npm run knip            # Unused files, exports and dependencies
```

## Changelog

A PR that changes something for users of the package adds a line to `Unreleased` in `CHANGELOG.md`, under `### Breaking`, `### Added` or `### Fixed`. Not for the demo, or for a fix of something that was never released.

Merging the PR from `npm run release` publishes that version, and then creates its tag and GitHub release. Do not push a `v*` tag by hand.

## Comments

Default to none. A name and a type usually carry the intent already, and a comment that restates them is noise that goes stale. Write one only for something the code cannot say: a footgun, an ordering dependency, an invariant enforced elsewhere, a deliberate deviation from an obvious alternative. One line beats three. Never preface a function with a sentence that paraphrases its signature.

Write for a reader who has only the code in front of them. Do not record what changed, what was discussed, or what something is not, unless a reader would get it wrong without being told. The reason for a change goes in the commit message. After a round of feedback, reread the comments you added, and delete those that answer the feedback.

- Bad: `/** By the SAID of the credential. Not one that its issuer has revoked in a log without the revocation itself. */` The second sentence is the bug that was just fixed.
- Good: `/** By the SAID of the credential */`
- Bad: `/** The load, not its result. […] which caching the resolved value could not do. */` It argues against an alternative that is not in the code.
- Good: `/** Holds the promise, so that a write also drops a load in flight. */`

A "not" is right when it warns of a trap: `// Not event.missing, which is about the first incomplete event`.

## Markdown

One line per paragraph or list item. No manual word wrapping.

## TypeScript & Code Style

- Cryptography uses `@noble/*` exclusively, and only in `src/core/keys`
- `npm run lint` enforces what a tool can check, with `biome.json` and the patterns in `scripts/style.grit`. What follows is what it cannot.
- Name functions for what they do
- One required value goes first, and what is optional in an object after it, named `…Options`: `revoke(issuance, { timestamp })`. Two or more required values go in one object, named `…Args`. `exchange` takes one object although only `route` is required, so that `log.exchange(grant(…))` works.
- Take no more than what is needed, and give back everything that is known
- A check throws, and does not return a result for the caller to turn into an error
- A module with functions that others use has its own test file, next to it
- Tests are written out, one `test()` per case, and not generated in a loop. The vector tests are the exception, since their cases are the fixtures.
- Pass dependencies in, as an argument or a prop, so that a test can pass its own. Do not mock modules, with `vi.mock` or `mock.module`.
- Keep assertions in the test. A helper builds input or returns a result, like `chunk(bytes, 7)`; it does not assert.
- The package ships `dist` **and** `src`, and its `exports` carry a `deno` condition pointing at the TypeScript source:

  ```json
  ".": {
    "deno": "./src/core/main.ts",
    "types": "./dist/core/main.d.ts",
    "default": "./dist/core/main.js"
  }
  ```

  Deno therefore reads the source and never touches the emitted output, which sidesteps the fact that `rewriteRelativeImportExtensions` leaves declarations pointing at `.ts` ([microsoft/TypeScript#61037](https://github.com/microsoft/TypeScript/issues/61037), open) and that Deno does not pick up a sibling `.d.ts` on its own. Node and bundlers fall through to `default` and get `dist`. Condition order matters: `deno` must come first.

- `src/cesr/tables/` holds the CESR tables, edited by hand. KERIpy is what they are checked against, not what they are made from: see [`docs/specs/cesr.md`](docs/specs/cesr.md).
- `src/core/messages/versions/` declares the fields of every message, one file per protocol version, also by hand: the order, the values, and which are the SAID. The body types, `parse`, `encodeEvent` and `verifyEventSaid` all follow them.
- `fixtures/cesr_test_vectors.json`, `fixtures/codes/`, `fixtures/fields/`, `fixtures/events/`, `fixtures/routed-events/` and `fixtures/credentials/` are generated by `scripts/generate-*.py`. Do not edit them by hand, and do not regenerate the first with the pinned KERIpy: it came from a 2.x release. `fixtures/gleif/` is fetched by `scripts/fetch-gleif.ts`. The loose `.cesr` files at the top of `fixtures/` are not generated: they are streams captured by hand from a running KERIpy, and there is no script that reproduces them. `fixtures/` is excluded from Biome — its JSON comes from Python's `json.dumps`, so formatting it would make every regeneration produce a diff.

## Spec references

Curated, implementation-focused summaries of the protocols this codebase implements live under `docs/specs/`. Consult them before diving into upstream specs — they cover field labels, code tables, parsing logic, and cross-references to the source:

- [`docs/specs/cesr.md`](docs/specs/cesr.md) — CESR encoding, code tables, stream parsing (v1 + v2)
- [`docs/specs/keri.md`](docs/specs/keri.md) — KERI events, SAIDs, seals, witnesses (v1)
- [`docs/specs/acdc.md`](docs/specs/acdc.md) — ACDC body, schema/attribute/edge/rule sections, IPEX, TEL registries (v1)
- [`docs/kawa.md`](docs/kawa.md) — KAWA witness-agreement protocol detail

For anything not covered in the curated docs, fall back to the upstream specs linked at the top of each file.
