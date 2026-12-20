import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { parse } from "../events/main.ts";
import { EventIndex } from "./event-index.ts";
import { collect } from "./report.ts";

const ISSUER = "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w";
const REGISTRY = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const CREDENTIAL = "EKBG6wNsN9iT_gujAjOytqAyQdwtA24qc5C96xgu6Qy9";
const GRANT_CREDENTIAL = "EL5jmZNF5iYBz6h_M6TKXKlMkItcWcG2xyvqukWxBCbk";

async function fixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../../fixtures/${name}`, import.meta.url)));
}

async function messages(name: string) {
  return Array.fromAsync(parse(await fixture(name)));
}

describe(basename(import.meta.url), () => {
  test("should index the credential fixture by identifier and registry", async () => {
    const index = await collect(await fixture("credential.cesr"));

    assert.deepEqual(index.identifiers, [ISSUER]);
    assert.deepEqual(index.registries, [REGISTRY]);
    assert.deepEqual(
      index.credentials.map((c) => c.body.d),
      [CREDENTIAL],
    );
  });

  test("should group key events and registry events under their identifiers", async () => {
    const index = await collect(await fixture("credential.cesr"));

    assert.deepEqual(
      index.keyEvents(ISSUER).map((event) => event.body.t),
      ["icp", "ixn", "ixn"],
    );
    assert.deepEqual(
      index.registryEvents(REGISTRY).map((event) => event.body.t),
      ["vcp", "iss"],
    );
  });

  test("should look up a credential by said", async () => {
    const index = await collect(await fixture("credential.cesr"));

    assert.equal(index.credential(CREDENTIAL)?.body.i, ISSUER);
    assert.equal(index.credential("EUnknown"), null);
  });

  test("should return empty results for unknown identifiers", async () => {
    const index = await collect(await fixture("credential.cesr"));

    assert.deepEqual(index.keyEvents("EUnknown"), []);
    assert.deepEqual(index.registryEvents("EUnknown"), []);
  });

  test("should ignore duplicate events when messages are replayed", async () => {
    const parsed = await messages("credential.cesr");
    const index = new EventIndex([...parsed, ...parsed]);

    assert.equal(index.keyEvents(ISSUER).length, 3);
    assert.equal(index.registryEvents(REGISTRY).length, 2);
    assert.equal(index.credentials.length, 1);
  });

  // KeyEventLog rejects a stream carrying two unrelated AIDs, so key events are
  // kept apart per identifier.
  test("should keep unrelated key event logs separate", async () => {
    const index = new EventIndex([...(await messages("credential.cesr")), ...(await messages("alice.cesr"))]);

    assert.equal(index.identifiers.length, 2);
    assert.equal(index.keyEvents(ISSUER).length, 3);
    assert.ok(index.keyEvents(ISSUER).every((event) => event.body.i === ISSUER));
  });

  test("should sort key events by sequence number regardless of stream order", async () => {
    const index = new EventIndex((await messages("credential.cesr")).toReversed());

    assert.deepEqual(
      index.keyEvents(ISSUER).map((event) => event.body.s),
      ["0", "1", "2"],
    );
  });

  // grant.cesr is a mailbox-forwarded grant, so reaching the ACDC means
  // unwrapping /fwd and then /ipex/grant.
  test("should index the credential embedded in an IPEX grant stream", async () => {
    const index = await collect(await fixture("grant.cesr"));

    assert.equal(index.credentials.length, 1);
    assert.equal(index.credentials[0].body.d, GRANT_CREDENTIAL);
  });

  test("should carry the embedded issuance seal through unwrapping", async () => {
    const index = await collect(await fixture("grant.cesr"));
    const credential = index.credential(GRANT_CREDENTIAL);

    assert.ok(credential);
    assert.equal(credential.sourceSeals.length, 1);
    assert.ok(credential.sourceSeals[0].i);
  });

  // Embeds are unwrapped after every top-level message, so a bare copy is
  // always encountered first no matter where in the stream it sits.
  test("should keep the embedded issuance seal when the same credential also arrives bare", async () => {
    const grant = await messages("grant.cesr");
    const embedded = new EventIndex(grant).credential(GRANT_CREDENTIAL);
    assert.ok(embedded);
    const bare = { ...embedded, sourceSeals: [] };

    for (const stream of [
      [bare, ...grant],
      [...grant, bare],
    ]) {
      const credential = new EventIndex(stream).credential(GRANT_CREDENTIAL);

      assert.ok(credential);
      assert.deepEqual(credential.sourceSeals, embedded.sourceSeals);
    }
  });

  test("should merge signatures when the same key event arrives bare and signed", async () => {
    const parsed = await messages("credential.cesr");
    const signed = parsed.find((message) => message.kind === "key-event" && message.body.t === "icp");
    assert.ok(signed?.kind === "key-event");

    const index = new EventIndex([{ ...signed, signatures: [], witnessSignatures: [] }, ...parsed]);

    assert.deepEqual(index.keyEvents(ISSUER)[0].signatures, signed.signatures);
    assert.deepEqual(index.keyEvents(ISSUER)[0].witnessSignatures, signed.witnessSignatures);
  });

  // findSealAnchor fails an event unless every attached hint resolves, so a
  // duplicate carrying a bogus one must not be able to invalidate an event the
  // genuine copy anchors correctly.
  test("should not take seal hints from a duplicate when the first copy carries its own", async () => {
    const parsed = await messages("credential.cesr");
    const iss = parsed.find((message) => message.kind === "registry" && message.body.t === "iss");
    assert.ok(iss?.kind === "registry");
    assert.ok(iss.sourceSeals.length > 0);

    const forged = { ...iss, sourceSeals: [{ s: "9", d: "EBogusAnchorDigest" }] };
    const index = new EventIndex([...parsed, forged]);
    const indexed = index.registryEvents(REGISTRY).find((event) => event.body.t === "iss");

    assert.ok(indexed);
    assert.deepEqual(indexed.sourceSeals, iss.sourceSeals);
  });

  test("should not double attachments when messages are replayed", async () => {
    const parsed = await messages("credential.cesr");
    const once = new EventIndex(parsed).keyEvents(ISSUER)[0];
    const twice = new EventIndex([...parsed, ...parsed]).keyEvents(ISSUER)[0];

    assert.ok(once.signatures.length > 0);
    assert.deepEqual(twice.signatures, once.signatures);
  });

  test("should list messages of a type it verifies that are not well formed", async () => {
    const parsed = await messages("credential.cesr");
    const icp = parsed.find((message) => message.kind === "key-event" && message.body.t === "icp");
    assert.ok(icp);
    const broken = {
      kind: "unknown" as const,
      body: { ...icp.body, k: "nonsense" },
      raw: icp.raw,
      problem: "Invalid value of field k",
    };

    const index = new EventIndex([broken, ...parsed.filter((message) => message !== icp)]);

    assert.deepEqual(
      index.malformed.map((message) => message.body.t),
      ["icp"],
    );
    assert.equal(index.keyEvents(ISSUER).length, 2);
  });

  test("should leave other messages alone", () => {
    const index = new EventIndex([
      { kind: "unknown", body: { v: "KERI10JSON000000_", t: "xyz", d: "E" }, raw: new Uint8Array(), problem: "" },
    ]);

    assert.deepEqual(index.malformed, []);
  });
});
