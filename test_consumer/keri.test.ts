import assert from "node:assert";
import { describe, test } from "node:test";
import * as surface from "keri";
import {
  Credential,
  ed25519Signer,
  encode,
  encodeAttachments,
  generateKeyPair,
  KeyEvent,
  KeyEventLog,
  parse,
  RoutedEvent,
  sign,
  verify,
  verifySignature,
} from "keri";

describe("keri", () => {
  test("builds and verifies a key event log without storage or transport", () => {
    const current = generateKeyPair();
    const next = generateKeyPair();

    const icp = sign(KeyEvent.incept({ signingKeys: [current.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
      signers: [current],
    });

    const log = KeyEventLog.empty().append(icp);

    assert.equal(log.state.identifier, icp.body.i);
    assert.deepEqual(log.state.signingKeys, [current.publicKey]);

    const detached = current.sign(icp.raw);
    assert.deepEqual(verifySignature(icp.raw, current.publicKey, detached.signature), { ok: true });
  });

  // The root's verbs compose, so a signed inception reaches its log in one expression.
  test("chains construction, signing and append", () => {
    const key = generateKeyPair();
    const next = generateKeyPair();

    const log = KeyEventLog.empty().append(
      sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
        signers: [key],
      }),
    );

    assert.equal(log.state.lastEvent.s, "0");
  });

  test("adopts a private key held elsewhere", () => {
    const key = generateKeyPair();
    const adopted = ed25519Signer(key.privateKey);
    const payload = new TextEncoder().encode("payload");

    assert.equal(adopted.publicKey, key.publicKey);
    assert.deepEqual(verifySignature(payload, key.publicKey, adopted.sign(payload).signature), { ok: true });
  });

  test("builds an ACDC and reads back its disclosed claims", () => {
    const issuer = generateKeyPair();

    const acdc = Credential.create({
      i: issuer.publicKey,
      ri: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
      s: "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY",
      a: { i: issuer.publicKey, LEI: "5493001KJTIIGC8Y1R17" },
      r: {},
    });

    assert.equal(acdc.kind, "credential");
    assert.deepEqual(Credential.disclosedAttributes(acdc.body), [["LEI", "5493001KJTIIGC8Y1R17"]]);
  });

  test("writes a stream that parses back, and verifies", async () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
      signers: [key],
    });

    const stream = encode([icp]);
    const [read, ...rest] = await Array.fromAsync(parse(stream));

    assert.equal(rest.length, 0);
    assert.deepEqual(read, icp);
    assert.ok(encodeAttachments(icp).startsWith("-V"));

    const report = await verify(stream);
    assert.deepEqual(report.problems, []);
    assert.deepEqual(
      report.identifiers.map(({ aid, ok }) => ({ aid, ok })),
      [{ aid: icp.body.i, ok: true }],
    );
  });

  test("endorses a reply as the identifier that speaks for it", () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
      signers: [key],
    });
    const { state } = KeyEventLog.from([icp]);

    const rpy = sign(RoutedEvent.reply({ r: "/end/role/add", a: { cid: state.identifier } }), {
      signers: [key],
      state,
    });

    assert.deepEqual(RoutedEvent.verify(rpy, state), { ok: true });
  });

  // Anything added here ships to consumers forever. Infrastructure — witness, mailbox, controller,
  // transports, storage — belongs in @keri-js/infra, so a new name showing up must be deliberate.
  //
  // Namespaces are nouns, the top level is verbs and the state they act on. The byte layer lives at
  // `keri/cesr`, and nothing here needs it: messages are read and written with `parse` and `encode`.
  test("exports exactly the toolbox surface", () => {
    assert.deepEqual(Object.keys(surface).sort(), [
      "Credential",
      "KeyEvent",
      "KeyEventLog",
      "Registry",
      "RoutedEvent",
      "ed25519Signer",
      "encode",
      "encodeAttachments",
      "generateKeyPair",
      "nextKeyDigest",
      "parse",
      "saidify",
      "sign",
      "verify",
      "verifySignature",
    ]);
  });

  test("groups every constructor under its protocol namespace", () => {
    assert.deepEqual(Object.keys(KeyEvent).sort(), [
      "KeyEventLog",
      "applyReceipt",
      "attachSourceSeal",
      "backersFor",
      "delegatedIncept",
      "delegatedRotate",
      "incept",
      "interact",
      "receipt",
      "rotate",
    ]);

    assert.deepEqual(Object.keys(surface.Registry).sort(), ["incept", "issue", "revoke"]);

    assert.deepEqual(Object.keys(surface.RoutedEvent).sort(), [
      "CHALLENGE_RESPONSE_ROUTE",
      "IPEX_GRANT_ROUTE",
      "exchange",
      "query",
      "reply",
      "verify",
    ]);

    assert.deepEqual(Object.keys(Credential).sort(), ["create", "disclosedAttributes"]);
  });

  test("namespace members and top-level verbs are the same function", () => {
    assert.equal(KeyEvent.KeyEventLog, KeyEventLog);

    // The two inceptions are distinct functions told apart by their namespace.
    assert.notEqual(KeyEvent.incept, surface.Registry.incept);
  });

  // The namespaces are ES module namespaces, not classes: `KeyEvent.incept` returns a message, so a
  // class would promise an instance type it can never produce.
  test("namespaces are module namespaces, not constructible", () => {
    for (const ns of [KeyEvent, surface.Registry, surface.RoutedEvent, Credential]) {
      assert.equal(typeof ns, "object");
      assert.throws(() => new (ns as unknown as new () => unknown)());
    }
  });

  // No per-protocol subpath: it would hand out `incept` with the namespace stripped off, the one
  // thing the grouping exists to prevent. `keri/witness` is not one — it publishes an application
  // over the primitives, not a slice of them.
  test("exposes no per-protocol entry points", async () => {
    for (const subpath of [
      "keri/key-events",
      "keri/registries",
      "keri/routed-events",
      "keri/credentials",
      "keri/encoding",
      "keri/sqlite-storage",
    ]) {
      await assert.rejects(() => import(subpath), `${subpath} must not resolve`);
    }
  });
});
