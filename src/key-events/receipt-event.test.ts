import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive } from "../cesr/internal.ts";
import { indexedSignatures, signatures } from "../cesr/main.ts";
import { generateKeyPair, verifySignature } from "../keys/main.ts";
import { incept } from "./key-event.ts";
import { applyReceipt, receipt } from "./receipt-event.ts";
import { signKeyEvent } from "./sign.ts";

describe(basename(import.meta.url), () => {
  function witnessedEvent() {
    const controller = generateKeyPair();
    const next = generateKeyPair();
    const witnesses = [generateKeyPair({ nonTransferable: true }), generateKeyPair({ nonTransferable: true })];

    const event = signKeyEvent(
      incept({
        signingKeys: [controller.publicKey],
        nextKeyDigests: [next.publicKeyDigest],
        backers: witnesses.map((witness) => witness.publicKey),
      }),
      { signers: [controller] },
    );

    return { event, witnesses, backers: witnesses.map((witness) => witness.publicKey) };
  }

  describe("receipt", () => {
    test("should copy d, i and s from the event it receipts", () => {
      const { event } = witnessedEvent();
      const rct = receipt(event);

      assert.equal(rct.body.t, "rct");
      assert.deepEqual(Object.keys(rct.body), ["v", "t", "d", "i", "s"]);
      assert.equal(rct.body.d, event.body.d);
      assert.equal(rct.body.i, event.body.i);
      assert.equal(rct.body.s, event.body.s);
    });

    test("should attach nothing without arguments", () => {
      const { event } = witnessedEvent();
      const rct = receipt(event);

      assert.equal(rct.witnessSignatures.length, 0);
      assert.equal(rct.couples.length, 0);
    });

    test("should throw when asked to sign with nothing", () => {
      const { event } = witnessedEvent();
      assert.throws(() => receipt(event, {}), { message: /Nothing to sign with/ });
    });

    // The whole point: a receipt endorses the event, so a signature over the receipt itself would
    // verify against nothing.
    test("should sign over the event, not over the receipt", () => {
      const { event, witnesses } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[0]] });
      const { signature: sig } = rct.couples[0];

      assert.deepEqual(verifySignature(event.raw, witnesses[0].publicKey, sig), { ok: true });
      assert.equal(verifySignature(rct.raw, witnesses[0].publicKey, sig).ok, false);
    });

    test("should index a witness signature by its position in the backer set", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[1]], backers });

      assert.equal(rct.couples.length, 0);
      assert.equal(decodePrimitive(indexedSignatures, rct.witnessSignatures[0]).index, 1);
    });

    test("should write a bare couple for a signer outside the backer set", () => {
      const { event, backers } = witnessedEvent();
      const watcher = generateKeyPair({ nonTransferable: true });
      const rct = receipt(event, { signers: [watcher], backers });

      assert.equal(rct.witnessSignatures.length, 0);
      assert.equal(rct.couples[0].publicKey, watcher.publicKey);
    });

    // Passing `backers` is the choice to receipt as a witness, which is how keripy splits
    // `Hab.witness` from `Hab.receipt`.
    test("should write a bare couple for a backer that does not name the backer set", () => {
      const { event, witnesses } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[1]] });

      assert.equal(rct.witnessSignatures.length, 0);
      assert.equal(rct.couples[0].publicKey, witnesses[1].publicKey);
    });

    test("should carry both groups when one signer is a backer and one is not", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const watcher = generateKeyPair({ nonTransferable: true });
      const rct = receipt(event, { signers: [witnesses[0], watcher], backers });

      assert.equal(rct.witnessSignatures.length, 1);
      assert.equal(rct.couples.length, 1);
    });

    test("should throw for a transferable signer", () => {
      const { event, backers } = witnessedEvent();
      assert.throws(() => receipt(event, { signers: [generateKeyPair()], backers }), {
        message: /transferable.*sign\(\)/,
      });
    });
  });

  describe("applyReceipt", () => {
    test("should carry an indexed signature across as it is", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[0]], backers });

      const applied = applyReceipt(event, rct, backers);

      assert.deepEqual(applied.witnessSignatures, rct.witnessSignatures);
    });

    // What keripy's `Kevery.processReceipt` does: a couple whose prefix is in the witness list
    // becomes an indexed signature over the same bytes.
    test("should promote a couple naming a backer to an indexed signature", () => {
      const { event, witnesses, backers } = witnessedEvent();

      const applied = applyReceipt(event, receipt(event, { signers: [witnesses[1]] }), backers);

      const [sig] = applied.witnessSignatures;
      assert.equal(decodePrimitive(indexedSignatures, sig).index, 1);
      assert.deepEqual(
        decodePrimitive(indexedSignatures, sig).value,
        decodePrimitive(signatures, witnesses[1].sign(event.raw)).value,
      );
    });

    test("should drop a couple from outside the backer set", () => {
      const { event, backers } = witnessedEvent();
      const watcher = generateKeyPair({ nonTransferable: true });

      const applied = applyReceipt(event, receipt(event, { signers: [watcher] }), backers);

      assert.equal(applied.witnessSignatures.length, 0);
    });

    test("should accumulate receipts from every backer", () => {
      const { event, witnesses, backers } = witnessedEvent();

      const first = applyReceipt(event, receipt(event, { signers: [witnesses[0]], backers }), backers);
      const both = applyReceipt(first, receipt(event, { signers: [witnesses[1]] }), backers);

      assert.deepEqual(
        both.witnessSignatures.map((sig) => decodePrimitive(indexedSignatures, sig).index),
        [0, 1],
      );
    });

    test("should not attach the same signature twice", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[0]], backers });

      const twice = applyReceipt(applyReceipt(event, rct, backers), rct, backers);

      assert.equal(twice.witnessSignatures.length, 1);
    });

    test("should leave the event it is given as it was", () => {
      const { event, witnesses, backers } = witnessedEvent();

      applyReceipt(event, receipt(event, { signers: [witnesses[0]], backers }), backers);

      assert.deepEqual(event.witnessSignatures, []);
    });

    test("should throw when the receipt names a different event", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const other = witnessedEvent();

      assert.throws(() => applyReceipt(event, receipt(other.event, { signers: [witnesses[0]], backers }), backers), {
        message: /Receipt is for /,
      });
    });

    test("should throw when a signature is indexed past the backer set", () => {
      const { event, witnesses, backers } = witnessedEvent();
      const rct = receipt(event, { signers: [witnesses[1]], backers });

      assert.throws(() => applyReceipt(event, rct, backers.slice(0, 1)), { message: /past the 1 backers/ });
    });
  });
});
