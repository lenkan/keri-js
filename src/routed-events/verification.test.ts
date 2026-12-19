import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { signWith as sign, signRaw } from "../../test_utils/signing.ts";
import { type RoutedMessage, routedMessage } from "../events/main.ts";
import { incept, KeyEventLog, type KeyState, rotate } from "../key-events/main.ts";
import { generateKeyPair, type KeyPair } from "../keys/main.ts";
import { CHALLENGE_RESPONSE_ROUTE, type ExchangeEventBody, exchange, reply } from "./routed-event.ts";
import { verify } from "./verification.ts";

const WORDS = ["abandon", "ability", "able", "about", "above", "absent"];

function inceptLog(keys: KeyPair[], nextKey: KeyPair, threshold?: string): KeyEventLog {
  const event = incept({
    signingKeys: keys.map((key) => key.publicKey),
    signingThreshold: threshold,
    nextKeyDigests: [nextKey.publicKeyDigest],
  });
  return KeyEventLog.empty().append({ ...event, signatures: sign(event, keys) });
}

function rotateLog(log: KeyEventLog, newKey: KeyPair, nextKey: KeyPair): KeyEventLog {
  const event = rotate(log.state, { signingKeys: [newKey.publicKey], nextKeyDigests: [nextKey.publicKeyDigest] });
  return log.append({ ...event, signatures: sign(event, [newKey]) });
}

function challengeExn(
  state: KeyState,
  signers: KeyPair[],
  seal: { s: string; d: string } = state.lastEstablishment,
): RoutedMessage<ExchangeEventBody> {
  const exn = exchange({
    sender: state.identifier,
    route: CHALLENGE_RESPONSE_ROUTE,
    anchor: { i: state.identifier, words: WORDS },
  });

  return {
    ...exn,
    endorsements: [
      {
        i: state.identifier,
        establishment: { s: seal.s, d: seal.d },
        signatures: signers.map((key, index) => signRaw(exn.raw, key.privateKey, index)),
      },
    ],
  };
}

describe(basename(import.meta.url), () => {
  test("should accept a response signed with the current key", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const result = verify(challengeExn(log.state, [key0]), log.state);
    assert.deepEqual(result, { ok: true });
  });

  test("should accept a response signed after a rotation", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const key2 = generateKeyPair();
    const log = rotateLog(inceptLog([key0], key1), key1, key2);

    const result = verify(challengeExn(log.state, [key1]), log.state);
    assert.deepEqual(result, { ok: true });
  });

  test("should reject a signature from the wrong key", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const result = verify(challengeExn(log.state, [key1]), log.state);
    assert.equal(result.ok, false);
    assert.equal(result.kind, "invalid-signature");
  });

  test("should reject a seal naming a superseded establishment event", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const key2 = generateKeyPair();
    const before = inceptLog([key0], key1);
    const after = rotateLog(before, key1, key2);

    // The exact post-rotation replay: signed with the old key, sealed to the icp.
    const exn = challengeExn(after.state, [key0], before.state.lastEstablishment);
    const result = verify(exn, after.state);
    assert.equal(result.ok, false);
    assert.equal(result.kind, "stale-establishment");
  });

  test("should enforce the signing threshold", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const key2 = generateKeyPair();
    const log = inceptLog([key0, key1], key2, "2");

    const short = verify(challengeExn(log.state, [key0]), log.state);
    assert.equal(short.ok, false);
    assert.equal(short.kind, "invalid-signature");

    const full = verify(challengeExn(log.state, [key0, key1]), log.state);
    assert.deepEqual(full, { ok: true });
  });

  test("should reject a tampered body", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const exn = challengeExn(log.state, [key0]);
    const tampered = {
      ...routedMessage({ ...exn.body, a: { i: log.state.identifier, words: [...WORDS, "extra"] } }),
      endorsements: exn.endorsements,
    };

    const result = verify(tampered, log.state);
    assert.equal(result.ok, false);
    assert.equal(result.kind, "said-mismatch");
  });

  // What is signed is the raw bytes, so a body that says something else decides nothing.
  test("should decide from the bytes of a message, not from its body", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const exn = challengeExn(log.state, [key0]);
    const claimed = { ...exn, body: { ...exn.body, a: { words: ["something else"] } } };

    assert.deepEqual(verify(claimed, log.state), { ok: true });
    assert.throws(() => verify({ ...exn, raw: new Uint8Array(exn.raw.length) }, log.state));
  });

  test("should reject a message without a signature group for the identifier", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);
    const other = inceptLog([key1], key0);

    const unsigned = exchange({
      sender: log.state.identifier,
      route: CHALLENGE_RESPONSE_ROUTE,
      anchor: { i: log.state.identifier, words: WORDS },
    });
    const missing = verify(unsigned, log.state);
    assert.equal(missing.ok, false);
    assert.equal(missing.kind, "no-signature");

    const foreign = verify(challengeExn(other.state, [key1]), log.state);
    assert.equal(foreign.ok, false);
    assert.equal(foreign.kind, "no-signature");
  });

  test("should accept a TransLastIdxSigGroup against the current keys", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const exn = exchange({
      sender: log.state.identifier,
      route: CHALLENGE_RESPONSE_ROUTE,
      anchor: { i: log.state.identifier, words: WORDS },
    });
    const signed = {
      ...exn,
      endorsements: [{ i: log.state.identifier, signatures: [signRaw(exn.raw, key0.privateKey, 0)] }],
    };

    assert.deepEqual(verify(signed, log.state), { ok: true });
  });

  test("should verify a signed rpy the same way", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    const rpy = reply({
      r: "/end/role/add",
      a: { cid: log.state.identifier, role: "mailbox", eid: "EMAILBOX" },
    });
    const signed = {
      ...rpy,
      endorsements: [
        {
          i: log.state.identifier,
          establishment: { s: log.state.lastEstablishment.s, d: log.state.lastEstablishment.d },
          signatures: [signRaw(rpy.raw, key0.privateKey, 0)],
        },
      ],
    };

    assert.deepEqual(verify(signed, log.state), { ok: true });

    const tampered = {
      ...routedMessage({ ...rpy.body, a: { cid: log.state.identifier, role: "mailbox", eid: "EINTRUDER" } }),
      endorsements: signed.endorsements,
    };
    const result = verify(tampered, log.state);
    assert.equal(result.ok, false);
    assert.equal(result.kind, "said-mismatch");
  });

  test("should compare seal sequence numbers numerically, not textually", () => {
    const key0 = generateKeyPair();
    const key1 = generateKeyPair();
    const log = inceptLog([key0], key1);

    // The attachments reader emits padded hex ("0a") while event `s` fields are
    // unpadded ("a") — fabricate a state at sn 10 to cover the normalization.
    const state: KeyState = { ...log.state, lastEstablishment: { ...log.state.lastEstablishment, s: "a" } };
    const exn = challengeExn(state, [key0], { s: "0a", d: state.lastEstablishment.d });

    assert.deepEqual(verify(exn, state), { ok: true });
  });
});
