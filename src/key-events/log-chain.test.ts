import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signWith } from "../../test_utils/signing.ts";
import { decodeUtf8 } from "../cesr/main.ts";
import { DUMMY_SAID, type KeyEventBody, type KeyEventMessage, keyEventMessage, saidify } from "../events/main.ts";
import { generateKeyPair, type KeyPair } from "../keys/main.ts";
import { delegatedIncept, delegatedRotate, incept, interact, type KeyState, rotate } from "./key-event.ts";
import { KeyEventLog } from "./log.ts";

function sign(event: KeyEventMessage, ...keys: KeyPair[]): KeyEventMessage {
  return { ...event, signatures: signWith(event, keys) };
}

/** Changes fields of an event, with a correct SAID unless it is one of the changes. */
function alter(event: KeyEventMessage, changes: Record<string, unknown>): KeyEventMessage {
  const body = { ...event.body, ...changes } as KeyEventBody;
  if ("d" in changes) {
    return keyEventMessage(body);
  }
  // Not `encodeEvent`, which would correct an identifier that is changed to another digest.
  const { raw } = keyEventMessage({ ...body, d: DUMMY_SAID });
  return keyEventMessage(saidify(JSON.parse(decodeUtf8(raw)), ["d"]));
}

function makeInception(key: KeyPair, next = generateKeyPair()) {
  return incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] });
}

describe(basename(import.meta.url), () => {
  describe("inception", () => {
    const key = generateKeyPair();
    const icp = makeInception(key);

    function append(event: KeyEventMessage): KeyEventLog {
      return KeyEventLog.empty().append(sign(event, key));
    }

    test("should reject an identifier that belongs to someone else", () => {
      const { i } = makeInception(generateKeyPair()).body;
      assert.throws(() => append(alter(icp, { i })), /SAID mismatch on '[di]' for icp/);
      assert.throws(() => append(alter(icp, { i, d: i })), /SAID mismatch on 'd' for icp/);
      assert.throws(() => append(alter(icp, { i, d: icp.body.d })), /SAID mismatch on 'i' for icp/);
    });

    test("should reject the identifier of someone else's key", () => {
      for (const nonTransferable of [true, false]) {
        const { publicKey } = generateKeyPair({ nonTransferable });
        assert.throws(() => append(alter(icp, { i: publicKey })), /must be the only signing key/);
      }
    });

    test("should reject a key as identifier beside other keys", () => {
      const other = generateKeyPair();
      const event = alter(icp, { i: key.publicKey, k: [key.publicKey, other.publicKey], kt: "1" });
      assert.throws(() => append(event), /must be the only signing key/);
    });

    test("should accept a transferable key as identifier", () => {
      assert.equal(append(alter(icp, { i: key.publicKey })).state.identifier, key.publicKey);
    });

    test("should reject a wrong SAID or sequence number", () => {
      assert.throws(() => append(alter(icp, { d: makeInception(key).body.d })), /SAID mismatch on 'd'/);
      assert.throws(() => append(alter(icp, { s: "1" })), /must have sequence number 0, got 1/);
    });

    test("should reject content that was changed and signed again", () => {
      assert.throws(() => append(alter(icp, { c: ["DND"], d: icp.body.d })), /SAID mismatch/);
    });

    test("should reject a non-transferable identifier with next keys", () => {
      const witness = generateKeyPair({ nonTransferable: true });
      const event = incept({ signingKeys: [witness.publicKey], nextKeyDigests: [] });
      assert.equal(KeyEventLog.empty().append(sign(event, witness)).state.identifier, witness.publicKey);

      const altered = alter(event, { n: [key.publicKeyDigest], nt: "1" });
      assert.throws(() => KeyEventLog.empty().append(sign(altered, witness)), /cannot have next keys/);
    });

    test("should reject a delegated identifier that is a key", () => {
      const dip = delegatedIncept({
        signingKeys: [key.publicKey],
        nextKeyDigests: [generateKeyPair().publicKeyDigest],
        delegator: icp.body.i,
      });
      assert.throws(() => append(alter(dip, { i: key.publicKey })), /Invalid value of field i, the identifier/);
    });

    test("should reject a forged identifier in a partially signed log", () => {
      const { i } = makeInception(generateKeyPair()).body;
      assert.throws(
        () => KeyEventLog.empty().append(alter(icp, { i }), { allowPartiallySigned: true }),
        /SAID mismatch/,
      );
    });
  });

  describe("later events", () => {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const log = KeyEventLog.empty().append(sign(makeInception(key, next), key));
    const ixn = interact(log.state, {});
    const rot = rotate(log.state, { signingKeys: [next.publicKey], nextKeyDigests: [key.publicKeyDigest] });

    test("should reject an event that is already in the log", () => {
      const extended = log.append(sign(ixn, key));
      assert.throws(() => extended.append(sign(ixn, key)), /Expected sequence number 2, got 1/);
    });

    for (const [name, event, signer] of [
      ["ixn", ixn, key],
      ["rot", rot, next],
    ] as const) {
      test(`should reject an ${name} that does not continue the log`, () => {
        const other = makeInception(generateKeyPair()).body;
        for (const [changes, error] of [
          [{ s: "2" }, /Expected sequence number 1, got 2/],
          [{ s: "0" }, /Expected sequence number 1, got 0/],
          [{ s: "01" }, /Expected sequence number 1, got 01/],
          [{ p: other.d }, /Expected prior event/],
          [{ i: other.i }, /Event belongs to/],
          [{ d: other.d }, /SAID mismatch on 'd'/],
        ] as const) {
          assert.throws(() => log.append(sign(alter(event, changes), signer)), error);
        }
        assert.equal(log.append(sign(event, signer)).events.length, 2);
      });
    }

    test("should count sequence numbers in hex", () => {
      let long = log;
      for (let i = 0; i < 17; i++) {
        long = long.append(sign(interact(long.state, {}), key));
      }
      assert.equal(long.state.lastEvent.s, "11");
    });

    test("should reject anything after an identifier without next keys", () => {
      const event = incept({ signingKeys: [key.publicKey], nextKeyDigests: [] });
      const final = KeyEventLog.empty().append(sign(event, key));
      assert.throws(() => final.append(sign(interact(final.state, {}), key)), /has no next keys/);
    });

    test("should keep rot and drt to their own kind of identifier", () => {
      const asDelegated: KeyState = { ...log.state, delegator: "E" };
      const keys = { signingKeys: [next.publicKey], nextKeyDigests: [key.publicKeyDigest] };
      const drt = delegatedRotate(asDelegated, keys);
      assert.throws(() => log.append(sign(drt, next)), /Cannot apply drt to an undelegated identifier/);

      const dip = delegatedIncept({
        signingKeys: [key.publicKey],
        nextKeyDigests: [next.publicKeyDigest],
        delegator: log.state.identifier,
      });
      const delegated = KeyEventLog.empty().append(sign(dip, key));
      assert.throws(
        () => delegated.append(sign(rotate(delegated.state, keys), next)),
        /Cannot apply rot to a delegated identifier/,
      );
    });
  });
});
