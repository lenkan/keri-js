import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import {
  bodyOf,
  type IssueEventBody,
  parse,
  type RegistryInceptEventBody,
  type RegistryMessage,
  registryMessage,
} from "../events/main.ts";
import { KeyEventLog } from "../key-events/internal.ts";
import { isTelEventType, resolveCredentialTel, verifyRegistryEventAnchor, verifyRegistryEventSaid } from "./log.ts";

const REGISTRY = "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa";
const CREDENTIAL = "EKBG6wNsN9iT_gujAjOytqAyQdwtA24qc5C96xgu6Qy9";

interface Fixture {
  issuer: KeyEventLog;
  vcp: RegistryMessage<RegistryInceptEventBody>;
  iss: RegistryMessage<IssueEventBody>;
}

async function loadFixture(): Promise<Fixture> {
  const bytes = new Uint8Array(await readFile(new URL("../../fixtures/credential.cesr", import.meta.url)));
  const messages = await Array.fromAsync(parse(bytes));

  const keyEvents = messages.filter((message) => message.kind === "key-event");
  const registry = messages.filter((message) => message.kind === "registry");
  const vcp = registry.find((message) => message.body.t === "vcp") as RegistryMessage<RegistryInceptEventBody>;
  const iss = registry.find((message) => message.body.t === "iss") as RegistryMessage<IssueEventBody>;

  return { issuer: KeyEventLog.fromMessages(keyEvents), vcp, iss };
}

describe(basename(import.meta.url), () => {
  test("should identify registry event types", () => {
    assert.ok(isTelEventType("vcp"));
    assert.ok(isTelEventType("iss"));
    assert.ok(isTelEventType("rev"));
    assert.equal(isTelEventType("ixn"), false);
    assert.equal(isTelEventType(undefined), false);
  });

  test("should verify the said of a keripy vcp over both d and i", async () => {
    const { vcp } = await loadFixture();
    assert.deepEqual(verifyRegistryEventSaid(bodyOf(vcp)), { ok: true });
  });

  test("should verify the said of a keripy iss", async () => {
    const { iss } = await loadFixture();
    assert.deepEqual(verifyRegistryEventSaid(bodyOf(iss)), { ok: true });
  });

  test("should reject a vcp whose nonce was altered", async () => {
    const { vcp } = await loadFixture();
    const tampered = { ...vcp.body, n: "0AAr75cmjijU8_h_MYwJAwuX" };

    const result = verifyRegistryEventSaid(tampered);
    assert.equal(result.ok, false);
    assert.match(result.error ?? "", /SAID mismatch on 'd' for vcp/);
  });

  test("should reject an iss whose timestamp was altered", async () => {
    const { iss } = await loadFixture();
    const tampered = { ...iss.body, dt: "2026-01-01T00:00:00.000000+00:00" };

    const result = verifyRegistryEventSaid(tampered);
    assert.equal(result.ok, false);
  });

  test("should not mutate the event it verifies", async () => {
    const { iss } = await loadFixture();
    const before = JSON.stringify(iss.body);

    verifyRegistryEventSaid(iss.body);

    assert.equal(JSON.stringify(iss.body), before);
  });

  test("should verify the anchors of a keripy vcp and iss", async () => {
    const { issuer, vcp, iss } = await loadFixture();

    assert.deepEqual(verifyRegistryEventAnchor(vcp, issuer), { ok: true });
    assert.deepEqual(verifyRegistryEventAnchor(iss, issuer), { ok: true });
  });

  test("should reject an anchor hint pointing at an event outside the issuer kel", async () => {
    const { issuer, iss } = await loadFixture();
    const tampered = { ...iss, sourceSeals: [{ s: "2", d: "EJIHL_dGqxLeLVHg8gFTpbiQ15VoUjUGR6t0hI3ffWaX" }] };

    const result = verifyRegistryEventAnchor(tampered, issuer);
    assert.equal(result.ok, false);
    assert.match(result.error ?? "", /Anchoring event not in issuer KEL/);
  });

  test("should reject an anchor hint pointing at the wrong issuer event", async () => {
    const { issuer, iss, vcp } = await loadFixture();
    // The ixn that anchors the vcp does not anchor the iss.
    const tampered = { ...iss, sourceSeals: [vcp.sourceSeals[0]] };

    const result = verifyRegistryEventAnchor(tampered, issuer);
    assert.equal(result.ok, false);
    assert.match(result.error ?? "", /does not anchor iss/);
  });

  // keripy does not always transmit the couple, so the anchor must still be
  // found by scanning the issuer's KEL.
  test("should find the anchor by scanning when no hint is attached", async () => {
    const { issuer, iss } = await loadFixture();
    const stripped = { ...iss, sourceSeals: [] };

    assert.deepEqual(verifyRegistryEventAnchor(stripped, issuer), { ok: true });
  });

  test("should report a missing anchor when no issuer event carries the seal", async () => {
    const { issuer, iss } = await loadFixture();
    const unanchored = {
      ...registryMessage({ ...iss.body, d: "EEUs6vfVMrXAwWmJAKX1yWtQTJ6AhCIEQF1K_HEXdNLX" }),
      sourceSeals: [],
    };

    const result = verifyRegistryEventAnchor(unanchored, issuer);
    assert.equal(result.ok, false);
    assert.match(result.error ?? "", /No anchoring event in issuer KEL/);
  });

  test("should resolve the tel for the fixture credential", async () => {
    const { vcp, iss } = await loadFixture();
    const events: RegistryMessage[] = [vcp, iss];

    const tel = resolveCredentialTel(events, { credential: CREDENTIAL, registry: REGISTRY });

    assert.equal(tel.registry?.body.d, vcp.body.d);
    assert.equal(tel.issuance?.body.d, iss.body.d);
    assert.equal(tel.revocation, null);
    assert.equal(tel.status, "issued");
  });

  test("should report unknown status for a credential with no issuance", async () => {
    const { vcp, iss } = await loadFixture();
    const events: RegistryMessage[] = [vcp, iss];

    const tel = resolveCredentialTel(events, { credential: "EOther", registry: REGISTRY });

    assert.equal(tel.issuance, null);
    assert.equal(tel.status, "unknown");
  });
});
