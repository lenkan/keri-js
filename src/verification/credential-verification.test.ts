import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signWith } from "../../test_utils/signing.ts";
import { type CredentialBody, create as createCredential } from "../credentials/main.ts";
import {
  type CredentialMessage,
  credentialMessage,
  type IssueEventBody,
  type KeriMessage,
  parse,
  type RegistryMessage,
  registryMessage,
} from "../events/main.ts";
import { type Anchorable, incept, interact, KeyEventLog } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import { issue, incept as registry, revoke } from "../registries/main.ts";
import { verifyCredential, verifyCredentials } from "./credential-verification.ts";
import { EventIndex } from "./event-index.ts";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const OTHER_SCHEMA = "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY";
const DT = "2026-01-01T00:00:00.000000+00:00";
const CREDENTIAL = "EKBG6wNsN9iT_gujAjOytqAyQdwtA24qc5C96xgu6Qy9";

function typeOf(message: KeriMessage): string | undefined {
  return (message.body as { t?: string }).t;
}

async function fixtureMessages(name: string): Promise<KeriMessage[]> {
  const bytes = new Uint8Array(await readFile(new URL(`../../fixtures/${name}`, import.meta.url)));
  return Array.fromAsync(parse(bytes));
}

/** The fixture index, optionally with its ACDC body rewritten in place. */
async function fixtureIndex(mutate?: (body: CredentialBody) => CredentialBody): Promise<EventIndex> {
  const messages = await fixtureMessages("credential.cesr");
  if (!mutate) {
    return new EventIndex(messages);
  }

  return new EventIndex(
    messages.map((message) =>
      message.kind === "credential"
        ? { ...credentialMessage(mutate(structuredClone(message.body))), sourceSeals: message.sourceSeals }
        : message,
    ),
  );
}

/**
 * An issuer with a registry, able to issue chained and revoked credentials.
 * keripy has never produced a `rev` or edge fixture for this repo, so those
 * paths are covered for self-consistency only.
 */
function newIssuer() {
  const key = generateKeyPair();
  const next = generateKeyPair();
  const icp = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });
  const icpMessage = { ...icp, signatures: signWith(icp, [key]) };
  const messages: KeriMessage[] = [icpMessage];
  let log = KeyEventLog.empty().append(icpMessage);

  function anchor(event: Anchorable) {
    const ixn = interact(log.state, { anchors: [event] });
    const message = { ...ixn, signatures: signWith(ixn, [key]) };
    log = log.append(message);
    messages.push(message);
    return { s: ixn.body.s, d: ixn.body.d };
  }

  const vcp = registry({ ii: log.state.identifier });
  messages.push({ ...vcp, sourceSeals: [anchor(vcp)] });

  return {
    aid: log.state.identifier,
    registry: vcp.body.i,
    messages,

    issue(args: { schema?: string; edges?: Record<string, unknown> } = {}) {
      const credential = createCredential({
        i: log.state.identifier,
        ri: vcp.body.i,
        s: args.schema ?? SCHEMA,
        a: { i: log.state.identifier, dt: DT, LEI: "123123123" },
        r: {},
        ...(args.edges && { e: args.edges }),
      });

      const iss = issue({ i: credential.body.d, ri: vcp.body.i, dt: new Date(DT) });
      messages.push(credential, { ...iss, sourceSeals: [anchor(iss)] });

      return { credential, iss };
    },

    revoke(credential: CredentialMessage, iss: RegistryMessage<IssueEventBody>) {
      const rev = revoke({ i: credential.body.d, ri: vcp.body.i, p: iss.body.d });
      messages.push({ ...rev, sourceSeals: [anchor(rev)] });
      return rev;
    },
  };
}

describe(basename(import.meta.url), () => {
  test("should verify a keripy issued credential end to end", async () => {
    const result = verifyCredential(await fixtureIndex(), CREDENTIAL);

    assert.equal(result.checks.length, 10);
    assert.partialDeepStrictEqual(result.checks, [
      { id: "acdc-said", status: "passed" },
      { id: "acdc-section-saids", status: "passed" },
      { id: "issuer-kel", status: "passed" },
      { id: "registry-inception", status: "passed" },
      { id: "registry-anchor", status: "passed" },
      { id: "issuance", status: "passed" },
      { id: "issuance-anchor", status: "passed" },
      { id: "revocation-anchor", status: "not-applicable" },
      { id: "edges", status: "not-applicable" },
      { id: "schema", status: "unchecked" },
    ]);
    assert.equal(result.ok, true);
    assert.equal(result.status, "issued");
    assert.equal(result.issuedAt, "2025-04-17T21:53:17.019676+00:00");
    assert.equal(result.revokedAt, null);
    assert.equal(result.issuee, "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A");
    assert.deepEqual(result.edges, []);
  });

  // The schema document cannot be resolved offline, so this must never read as passed.
  test("should never report the schema check as passed", async () => {
    const result = verifyCredential(await fixtureIndex(), CREDENTIAL);

    assert.partialDeepStrictEqual(result.checks, [{ id: "schema", status: "unchecked" }]);
    assert.equal(result.ok, true);
  });

  test("should verify every credential in the index", async () => {
    const results = verifyCredentials(await fixtureIndex());

    assert.equal(results.length, 1);
    assert.equal(results[0].said, CREDENTIAL);
  });

  test("should throw for a said that is not in the index", async () => {
    const index = await fixtureIndex();

    assert.throws(() => verifyCredential(index, "EUnknown"), TypeError);
  });

  test("should fail both said checks when an attribute is altered", async () => {
    const index = await fixtureIndex((body) => {
      (body.a as Record<string, unknown>).LEI = "999999999";
      return body;
    });

    const result = verifyCredential(index, CREDENTIAL);

    assert.equal(result.ok, false);
    assert.partialDeepStrictEqual(result.checks, [
      { id: "acdc-said", status: "failed" },
      { id: "acdc-section-saids", status: "failed" },
    ]);

    const sections = result.checks.find((check) => check.id === "acdc-section-saids");
    assert.match(sections?.detail ?? "", /Section 'a' SAID mismatch/);
  });

  test("should fail only the body said when a top level field is altered", async () => {
    const index = await fixtureIndex((body) => ({ ...body, s: OTHER_SCHEMA }));

    const result = verifyCredential(index, CREDENTIAL);

    assert.partialDeepStrictEqual(result.checks, [
      { id: "acdc-said", status: "failed" },
      { id: "acdc-section-saids", status: "passed" },
    ]);
  });

  test("should skip the anchor checks when the issuer kel does not verify", async () => {
    const messages = await fixtureMessages("credential.cesr");
    const index = new EventIndex(
      messages.map((message) =>
        typeOf(message) === "icp" ? { ...message, signatures: [], witnessSignatures: [] } : message,
      ),
    );

    const result = verifyCredential(index, CREDENTIAL);

    assert.equal(result.ok, false);
    assert.equal(result.status, "unknown");
    assert.equal(result.issuerState, null);
    assert.partialDeepStrictEqual(result.checks, [
      { id: "issuer-kel", status: "failed" },
      { id: "registry-anchor", status: "skipped" },
      { id: "issuance-anchor", status: "skipped" },
    ]);
  });

  test("should fail when the issuer has no key events in the index", async () => {
    const messages = await fixtureMessages("credential.cesr");
    const index = new EventIndex(messages.filter((message) => typeOf(message) !== "icp" && typeOf(message) !== "ixn"));

    const result = verifyCredential(index, CREDENTIAL);

    const issuerKel = result.checks.find((check) => check.id === "issuer-kel");
    assert.equal(issuerKel?.status, "failed");
    assert.match(issuerKel.detail ?? "", /No key events for issuer/);
  });

  // A stream that simply omits the issuance must not compute as verified.
  test("should fail when no registry events are present", async () => {
    const messages = await fixtureMessages("credential.cesr");
    const index = new EventIndex(
      messages.filter(
        (message) => message.kind === "credential" || typeOf(message) === "icp" || typeOf(message) === "ixn",
      ),
    );

    const result = verifyCredential(index, CREDENTIAL);

    assert.equal(result.ok, false);
    assert.equal(result.status, "unknown");
    assert.partialDeepStrictEqual(result.checks, [
      { id: "registry-inception", status: "failed" },
      { id: "issuance", status: "failed" },
      { id: "issuance-anchor", status: "skipped" },
    ]);
  });

  test("should not throw on tampered input", async () => {
    const tampered = await fixtureIndex((body) => {
      (body.a as Record<string, unknown>).LEI = "999999999";
      return body;
    });
    const bare = new EventIndex((await fixtureMessages("credential.cesr")).filter((m) => m.kind === "credential"));

    assert.doesNotThrow(() => verifyCredential(tampered, CREDENTIAL));
    assert.doesNotThrow(() => verifyCredential(bare, CREDENTIAL));
  });

  test("should report a revoked credential as authentic but revoked", () => {
    const issuer = newIssuer();
    const { credential, iss } = issuer.issue();
    issuer.revoke(credential, iss);

    const result = verifyCredential(new EventIndex(issuer.messages), credential.body.d);

    assert.partialDeepStrictEqual(result.checks, [{ id: "revocation-anchor", status: "passed" }]);
    assert.equal(result.status, "revoked");
    assert.equal(result.ok, true);
    assert.ok(result.revokedAt);
  });

  test("should fail the revocation when it chains to the wrong issuance", () => {
    const issuer = newIssuer();
    const { credential, iss } = issuer.issue();
    const rev = issuer.revoke(credential, iss);

    const messages = issuer.messages.map((message) =>
      message.body.d === rev.body.d
        ? { ...registryMessage({ ...rev.body, p: iss.body.i }), sourceSeals: rev.sourceSeals }
        : message,
    );
    const result = verifyCredential(new EventIndex(messages), credential.body.d);

    assert.partialDeepStrictEqual(result.checks, [{ id: "revocation-anchor", status: "failed" }]);
    assert.equal(result.status, "revoked");
    assert.equal(result.ok, false);
  });

  describe("edges", () => {
    test("should resolve a chained credential against the same index", () => {
      const issuer = newIssuer();
      const { credential: qvi } = issuer.issue({ schema: SCHEMA });
      const { credential: le } = issuer.issue({
        schema: OTHER_SCHEMA,
        edges: { qvi: { n: qvi.body.d, s: SCHEMA } },
      });

      const results = verifyCredentials(new EventIndex(issuer.messages));
      assert.equal(results.length, 2);

      const qviResult = results.find((result) => result.said === qvi.body.d);
      assert.equal(qviResult?.ok, true);
      assert.partialDeepStrictEqual(qviResult.checks, [{ id: "edges", status: "not-applicable" }]);

      const leResult = results.find((result) => result.said === le.body.d);
      assert.equal(leResult?.ok, true);
      assert.partialDeepStrictEqual(leResult.checks, [{ id: "edges", status: "passed" }]);
      assert.deepEqual(leResult.edges, [{ label: "qvi", said: qvi.body.d, ok: true }]);
    });

    test("should fail when an edge references a credential outside the index", () => {
      const issuer = newIssuer();
      const { credential: qvi } = issuer.issue();
      const { credential: le } = issuer.issue({ edges: { qvi: { n: qvi.body.d } } });

      // Drop the referenced credential from the stream.
      const messages = issuer.messages.filter((message) => message.body.d !== qvi.body.d);
      const result = verifyCredential(new EventIndex(messages), le.body.d);

      assert.equal(result.ok, false);
      const edges = result.checks.find((check) => check.id === "edges");
      assert.equal(edges?.status, "failed");
      assert.match(edges.detail ?? "", /not in the stream/);
      assert.deepEqual(result.edges, [{ label: "qvi", said: qvi.body.d, ok: false }]);
    });

    test("should fail when an edge declares a different schema than the credential it names", () => {
      const issuer = newIssuer();
      const { credential: qvi } = issuer.issue({ schema: SCHEMA });
      const { credential: le } = issuer.issue({ edges: { qvi: { n: qvi.body.d, s: OTHER_SCHEMA } } });

      const result = verifyCredential(new EventIndex(issuer.messages), le.body.d);

      const edges = result.checks.find((check) => check.id === "edges");
      assert.equal(edges?.status, "failed");
      assert.match(edges.detail ?? "", /declares schema/);
    });

    test("should fail when an edge references a revoked credential", () => {
      const issuer = newIssuer();
      const { credential: qvi, iss } = issuer.issue();
      const { credential: le } = issuer.issue({ edges: { qvi: { n: qvi.body.d } } });
      issuer.revoke(qvi, iss);

      const result = verifyCredential(new EventIndex(issuer.messages), le.body.d);

      const edges = result.checks.find((check) => check.id === "edges");
      assert.equal(edges?.status, "failed");
      assert.match(edges.detail ?? "", /revoked/);
    });

    test("should fail when an edge references a credential that does not verify", () => {
      const issuer = newIssuer();
      const { credential: qvi } = issuer.issue();
      const { credential: le } = issuer.issue({ edges: { qvi: { n: qvi.body.d } } });

      // Break the referenced credential without changing the SAID it is indexed by.
      const messages = issuer.messages.map((message) =>
        message.body.d === qvi.body.d
          ? { ...credentialMessage({ ...qvi.body, ri: OTHER_SCHEMA }), sourceSeals: qvi.sourceSeals }
          : message,
      );
      const result = verifyCredential(new EventIndex(messages), le.body.d);

      const edges = result.checks.find((check) => check.id === "edges");
      assert.equal(edges?.status, "failed");
      assert.match(edges.detail ?? "", /did not verify/);
    });

    // Real SAIDs cannot form a cycle, but hand-crafted input can; this proves the
    // walk terminates rather than recursing forever.
    test("should fail rather than recurse when edges form a cycle", () => {
      const issuer = newIssuer();
      const { credential: first } = issuer.issue();
      const { credential: second } = issuer.issue({ edges: { back: { n: first.body.d } } });
      const { r, ...rest } = first.body;

      const messages = issuer.messages.map((message) =>
        message.body.d === first.body.d
          ? {
              ...credentialMessage({ ...rest, e: { d: "x", fwd: { n: second.body.d } }, r }),
              sourceSeals: first.sourceSeals,
            }
          : message,
      );
      const result = verifyCredential(new EventIndex(messages), second.body.d);

      const edges = result.checks.find((check) => check.id === "edges");
      assert.equal(edges?.status, "failed");
      assert.match(edges.detail ?? "", /did not verify|cycle/);
    });
  });
});
