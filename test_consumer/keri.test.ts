import assert from "node:assert";
import { describe, test } from "node:test";
import * as surface from "keri";
import {
  ed25519Signer,
  encode,
  encodeAttachments,
  generateKeyPair,
  incept,
  parse,
  propose,
  verify,
  verifySignature,
} from "keri";

describe("keri", () => {
  test("adopts a private key held elsewhere", () => {
    const key = generateKeyPair();
    const adopted = ed25519Signer(key.privateKey);
    const payload = new TextEncoder().encode("payload");

    assert.equal(adopted.publicKey, key.publicKey);
    assert.deepEqual(adopted.sign(payload), key.sign(payload));
    assert.deepEqual(verifySignature(payload, key.publicKey, adopted.sign(payload).signature), { ok: true });
  });

  test("writes a log that parses back, and verifies", async () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
    const log = inception.addSignature(key.sign(inception.raw)).commit();

    const stream = encode(log.messages);
    const [read, ...rest] = await Array.fromAsync(parse(stream));

    assert.equal(rest.length, 0);
    assert.ok(read.kind === "key-event");
    assert.deepEqual(propose(read).commit().state, log.state);
    assert.ok(encodeAttachments(read).startsWith("-V"));

    const report = await verify(stream);
    assert.deepEqual(report.problems, []);
    assert.deepEqual(
      report.identifiers.map(({ aid, ok }) => ({ aid, ok })),
      [{ aid: log.identifier, ok: true }],
    );
  });

  // Anything added here ships to consumers forever. Infrastructure — witness, mailbox, controller,
  // transports, storage — does not belong here, so a new name showing up must be deliberate.
  //
  // The byte layer lives at `keri/cesr`, and nothing here needs it: messages are read and written with
  // `parse` and `encode`.
  test("exports exactly the toolbox surface", () => {
    assert.deepEqual(Object.keys(surface).sort(), [
      "createCredential",
      "createReceipt",
      "createRegistry",
      "digest",
      "ed25519Signer",
      "encode",
      "encodeAttachments",
      "generateKeyPair",
      "incept",
      "issue",
      "parse",
      "propose",
      "saidify",
      "verify",
      "verifyMessage",
      "verifySignature",
    ]);
  });

  test("makes the arguments of an IPEX exchange in keri/ipex", async () => {
    assert.deepEqual(Object.keys(await import("keri/ipex")).sort(), ["grant"]);
  });

  // No per-protocol subpath: it would hand out `incept` with the namespace stripped off, the one
  // thing the grouping exists to prevent. `keri/witness` is not one — it publishes an application
  // over the primitives, not a slice of them.
  test("exposes no per-protocol entry points", async () => {
    for (const subpath of [
      "keri/key-events",
      "keri/logs",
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
