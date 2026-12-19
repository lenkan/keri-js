import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive } from "../cesr/internal.ts";
import { indexedSignatures } from "../cesr/main.ts";
import { generateKeyPair, type KeyPair, verifyThreshold } from "../keys/main.ts";
import { incept, interact } from "./key-event.ts";
import { KeyEventLog } from "./log.ts";
import { signKeyEvent } from "./sign.ts";

describe(basename(import.meta.url), () => {
  /** A signed inception plus the log it opens, so `state` is available. */
  function inceptLog(keys: KeyPair[], options?: { nonTransferable?: boolean }) {
    const next = generateKeyPair();
    const event = signKeyEvent(
      incept({
        signingKeys: keys.map((key) => key.publicKey),
        nextKeyDigests: options?.nonTransferable ? [] : [next.publicKeyDigest],
      }),
      { signers: keys },
    );

    return { event, log: KeyEventLog.from([event]) };
  }

  describe("signKeyEvent", () => {
    test("should attach one indexed signature per signer", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const { event } = inceptLog([key0, key1]);

      assert.equal(event.signatures.length, 2);
      const result = verifyThreshold(event.raw, {
        keys: [key0.publicKey, key1.publicKey],
        sigs: event.signatures,
        threshold: "2",
      });
      assert.deepEqual(result, { ok: true });
    });

    // Argument order carries no meaning: the index comes from where the key sits
    // in `k`, which is the position `verifyThreshold` resolves it back from.
    test("should index by key position, not by argument order", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const next = generateKeyPair();

      const event = signKeyEvent(
        incept({ signingKeys: [key0.publicKey, key1.publicKey], nextKeyDigests: [next.publicKeyDigest] }),
        { signers: [key1, key0] },
      );

      const result = verifyThreshold(event.raw, {
        keys: [key0.publicKey, key1.publicKey],
        sigs: event.signatures,
        threshold: "2",
      });
      assert.deepEqual(result, { ok: true });
    });

    test("should index a subset of the signing keys correctly", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const next = generateKeyPair();

      const event = signKeyEvent(
        incept({ signingKeys: [key0.publicKey, key1.publicKey], nextKeyDigests: [next.publicKeyDigest] }),
        { signers: [key1] },
      );

      assert.equal(decodePrimitive(indexedSignatures, event.signatures[0]).index, 1);
      const result = verifyThreshold(event.raw, {
        keys: [key0.publicKey, key1.publicKey],
        sigs: event.signatures,
        threshold: "1",
      });
      assert.deepEqual(result, { ok: true });
    });

    test("should accept signatures produced elsewhere", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });

      const signed = signKeyEvent(event, {
        signatures: [{ publicKey: key.publicKey, signature: key.sign(event.raw) }],
      });

      const result = verifyThreshold(event.raw, {
        keys: [key.publicKey],
        sigs: signed.signatures,
        threshold: "1",
      });
      assert.deepEqual(result, { ok: true });
    });

    test("should take the signing keys from the state for an interaction", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const ixn = signKeyEvent(interact(log.state), { signers: [key], state: log.state });

      const result = verifyThreshold(ixn.raw, {
        keys: log.state.signingKeys,
        sigs: ixn.signatures,
        threshold: "1",
      });
      assert.deepEqual(result, { ok: true });
    });

    test("should not duplicate a signature already attached", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });

      const twice = signKeyEvent(signKeyEvent(event, { signers: [key] }), { signers: [key] });

      assert.equal(twice.signatures.length, 1);
    });

    test("should leave the event it is given as it was", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });

      const signed = signKeyEvent(event, { signers: [key] });

      assert.notEqual(signed, event);
      assert.deepEqual(event.signatures, []);
      assert.equal(signed.raw, event.raw);
    });

    test("should keep what the event already carries", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = {
        ...incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }),
        witnessSignatures: ["witness"],
        sourceSeals: [{ s: "0", d: "seal" }],
      };

      const signed = signKeyEvent(event, { signers: [key] });

      assert.deepEqual(signed.witnessSignatures, ["witness"]);
      assert.deepEqual(signed.sourceSeals, [{ s: "0", d: "seal" }]);
    });

    test("should reject a key that is not one of the signing keys", () => {
      const key = generateKeyPair();
      const stranger = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });

      assert.throws(() => signKeyEvent(event, { signers: [stranger] }), /is not one of the signing keys/);
    });

    test("should reject an interaction without the signer's key state", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const ixn = interact(log.state);

      assert.throws(() => signKeyEvent(ixn, { signers: [key] }), /needs the signer's key state/);
    });

    test("should reject a state belonging to another identifier", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const other = inceptLog([generateKeyPair()]);

      assert.throws(() => signKeyEvent(other.event, { signers: [key], state: log.state }), /not/);
    });

    test("should reject signing with nothing", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });

      assert.throws(() => signKeyEvent(event, {}), /Nothing to sign with/);
    });

    test("should sign the bytes of the event, whatever its body says now", () => {
      const key = generateKeyPair();
      const next = generateKeyPair();
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });
      const changed = { ...event, body: { ...event.body, k: [next.publicKey] } };

      assert.throws(() => signKeyEvent(changed, { signers: [next] }), /is not one of the signing keys/);
    });
  });
});
