import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { incept, KeyEventLog, rotate } from "../key-events/main.ts";
import { signKeyEvent } from "../key-events/internal.ts";
import { generateKeyPair, type KeyPair } from "../keys/main.ts";
import { endorse } from "./endorse.ts";
import { reply } from "./routed-event.ts";
import { verify } from "./verification.ts";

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

  describe("endorse", () => {
    test("should attach an endorsement naming the signer's last establishment event", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const rpy = endorse(reply({ r: "/end/role/add", a: { cid: log.state.identifier } }), {
        signers: [key],
        state: log.state,
      });

      const [endorsement] = rpy.endorsements;
      assert.equal(endorsement.i, log.state.identifier);
      assert.deepEqual(endorsement.establishment, {
        s: log.state.lastEstablishment.s,
        d: log.state.lastEstablishment.d,
      });
      assert.deepEqual(verify(rpy, log.state), { ok: true });
    });

    test("should leave out the establishment event when latest is set", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const rpy = endorse(reply({ r: "/end/role/add", a: { cid: log.state.identifier } }), {
        signers: [key],
        state: log.state,
        latest: true,
      });

      assert.equal(rpy.endorsements.length, 1);
      assert.equal(rpy.endorsements[0].i, log.state.identifier);
      assert.equal(rpy.endorsements[0].establishment, undefined);
      assert.deepEqual(verify(rpy, log.state), { ok: true });
    });

    test("should attach a bare couple for a non-transferable identifier", () => {
      const key = generateKeyPair({ nonTransferable: true });
      const { log } = inceptLog([key], { nonTransferable: true });
      const unsigned = reply({ r: "/loc/scheme", a: { eid: log.state.identifier } });

      const rpy = endorse(unsigned, { signers: [key], state: log.state });

      assert.deepEqual(rpy.endorsements, []);
      assert.deepEqual(rpy.couples, [{ publicKey: log.state.identifier, signature: key.sign(rpy.raw) }]);
    });

    test("should leave the message it is given as it was", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const unsigned = reply({ r: "/end/role/add", a: { cid: log.state.identifier } });

      const rpy = endorse(unsigned, { signers: [key], state: log.state });

      assert.notEqual(rpy, unsigned);
      assert.deepEqual(unsigned.endorsements, []);
      assert.equal(rpy.raw, unsigned.raw);
    });

    // Two endorsements for one identifier would silently lose signatures: verify reads only the
    // first that matches.
    test("should fold a second endorsement into the one already present", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const { log } = inceptLog([key0, key1]);
      const state = log.state;
      const unsigned = reply({ r: "/end/role/add", a: { cid: state.identifier } });

      const rpy = endorse(endorse(unsigned, { signers: [key0], state }), { signers: [key1], state });

      assert.equal(rpy.endorsements.length, 1);
      assert.equal(rpy.endorsements[0].signatures.length, 2);
      assert.deepEqual(verify(rpy, state), { ok: true });
    });

    test("should not duplicate a signature already attached", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const state = log.state;
      const unsigned = reply({ r: "/end/role/add", a: { cid: state.identifier } });

      const rpy = endorse(endorse(unsigned, { signers: [key], state }), { signers: [key], state });

      assert.equal(rpy.endorsements[0].signatures.length, 1);
    });

    test("should keep the endorsements of other identifiers where they are", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const first = inceptLog([key0]).log.state;
      const second = inceptLog([key1]).log.state;
      const unsigned = reply({ r: "/end/role/add", a: {} });

      const rpy = endorse(
        endorse(endorse(unsigned, { signers: [key0], state: first }), { signers: [key1], state: second }),
        { signers: [key0], state: first, latest: true },
      );

      assert.deepEqual(
        rpy.endorsements.map((endorsement) => endorsement.i),
        [first.identifier, second.identifier],
      );
    });

    test("should replace an endorsement left by a superseded establishment event", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair();
      const icp = signKeyEvent(incept({ signingKeys: [key0.publicKey], nextKeyDigests: [key1.publicKeyDigest] }), {
        signers: [key0],
      });
      const log = KeyEventLog.from([icp]);

      const unsigned = reply({ r: "/end/role/add", a: { cid: log.state.identifier } });
      const first = endorse(unsigned, { signers: [key0], state: log.state });

      const rot = signKeyEvent(
        rotate(log.state, { signingKeys: [key1.publicKey], nextKeyDigests: [key0.publicKeyDigest] }),
        { signers: [key1] },
      );
      const rotated = log.append(rot);

      const rpy = endorse(first, { signers: [key1], state: rotated.state });

      assert.equal(rpy.endorsements.length, 1);
      assert.equal(rpy.endorsements[0].establishment?.d, rotated.state.lastEstablishment.d);
      assert.equal(rpy.endorsements[0].signatures.length, 1);
      assert.deepEqual(verify(rpy, rotated.state), { ok: true });
    });

    test("should replace a pinned endorsement when endorsed again with latest", () => {
      const key = generateKeyPair();
      const { log } = inceptLog([key]);
      const state = log.state;
      const unsigned = reply({ r: "/end/role/add", a: { cid: state.identifier } });

      const rpy = endorse(endorse(unsigned, { signers: [key], state }), { signers: [key], state, latest: true });

      assert.equal(rpy.endorsements.length, 1);
      assert.equal(rpy.endorsements[0].establishment, undefined);
      assert.deepEqual(verify(rpy, state), { ok: true });
    });

    // The prefix decides the endorsement, not the current keys: a transferable AID stays
    // transferable however it rotates.
    test("should sign as transferable after rotating to a non-transferable key", () => {
      const key0 = generateKeyPair();
      const key1 = generateKeyPair({ nonTransferable: true });
      const icp = signKeyEvent(incept({ signingKeys: [key0.publicKey], nextKeyDigests: [key1.publicKeyDigest] }), {
        signers: [key0],
      });
      const log = KeyEventLog.from([icp]);

      const rot = signKeyEvent(
        rotate(log.state, { signingKeys: [key1.publicKey], nextKeyDigests: [key0.publicKeyDigest] }),
        { signers: [key1] },
      );
      const rotated = log.append(rot);

      const rpy = endorse(reply({ r: "/end/role/add", a: { cid: rotated.state.identifier } }), {
        signers: [key1],
        state: rotated.state,
      });

      assert.deepEqual(rpy.couples, []);
      assert.equal(rpy.endorsements.length, 1);
      assert.deepEqual(verify(rpy, rotated.state), { ok: true });
    });

    test("should reject latest for a non-transferable identifier", () => {
      const key = generateKeyPair({ nonTransferable: true });
      const { log } = inceptLog([key], { nonTransferable: true });
      const rpy = reply({ r: "/loc/scheme", a: { eid: log.state.identifier } });

      assert.throws(() => endorse(rpy, { signers: [key], state: log.state, latest: true }), /can never rotate/);
    });

    test("should reject a signer other than a non-transferable identifier", () => {
      const key = generateKeyPair({ nonTransferable: true });
      const { log } = inceptLog([key], { nonTransferable: true });
      const rpy = reply({ r: "/loc/scheme", a: { eid: log.state.identifier } });

      assert.throws(
        () => endorse(rpy, { signers: [generateKeyPair({ nonTransferable: true })], state: log.state }),
        /signs only with/,
      );
    });
  });
});
