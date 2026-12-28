import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { generateKeyPair } from "../keys/main.ts";
import {
  type DelegatedInceptionEventBody,
  type DelegatedRotationEventBody,
  encodeEvent,
  type InceptionEventBody,
} from "../messages/main.ts";
import { createInception, createInteraction, createRotation } from "./key-event.ts";
import { applyEvent, type KeyState } from "./key-state.ts";

const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
const fixed = generateKeyPair({ nonTransferable: true });

function inception(): InceptionEventBody {
  return createInception({ keys: [first.publicKey], next: [second.publicKeyDigest] }).body as InceptionEventBody;
}

function incepted(): KeyState {
  return applyEvent(inception(), null);
}

describe(basename(import.meta.url), () => {
  describe("inception", () => {
    test("should throw on a sequence number that is not zero", () => {
      const body = encodeEvent({ ...inception(), d: "", i: "", s: "1" });

      assert.throws(() => applyEvent(body, null), /must have sequence number 0, got 1/);
    });

    test("should throw on a second one", () => {
      assert.throws(() => applyEvent(inception(), incepted()), /is incepted already/);
    });

    test("should throw on an identifier that is a key other than the signing key", () => {
      const body = encodeEvent({ ...inception(), d: "", i: third.publicKey });

      assert.throws(() => applyEvent(body, null), /must be the only signing key/);
    });

    test("should throw on next keys for an identifier that is not transferable", () => {
      const { body } = createInception({ keys: [fixed.publicKey], next: [second.publicKeyDigest] });

      assert.throws(() => applyEvent(body, null), /cannot have next keys/);
    });
  });

  describe("continuation", () => {
    test("should throw on an event of another identifier", () => {
      const { body } = createInteraction({ ...incepted(), id: third.publicKeyDigest }, []);

      assert.throws(() => applyEvent(body, incepted()), /Event belongs to/);
    });

    test("should throw on a sequence number that is skipped", () => {
      const { body } = createInteraction({ ...incepted(), sequence: 1 }, []);

      assert.throws(() => applyEvent(body, incepted()), /Expected sequence number 1, got 2/);
    });

    test("should throw on an event that follows another one", () => {
      const { body } = createInteraction({ ...incepted(), digest: third.publicKeyDigest }, []);

      assert.throws(() => applyEvent(body, incepted()), /Expected prior event/);
    });

    test("should throw when there are no next keys", () => {
      const last = applyEvent(createInception({ keys: [first.publicKey], next: [] }).body, null);
      const { body } = createInteraction(last, []);

      assert.throws(() => applyEvent(body, last), /has no next keys/);
    });

    test("should throw on a delegated rotation of a log that is not delegated", () => {
      const { body } = createRotation(incepted(), { keys: [second.publicKey], next: [third.publicKeyDigest] });
      const delegated = encodeEvent({ ...body, t: "drt", d: "" } as DelegatedRotationEventBody);

      assert.throws(() => applyEvent(delegated, incepted()), /Cannot apply drt to an undelegated log/);
    });

    test("should throw on a plain rotation of a log that is delegated", () => {
      const args = { keys: [first.publicKey], next: [second.publicKeyDigest], delegator: third.publicKeyDigest };
      const state = applyEvent(createInception(args).body as DelegatedInceptionEventBody, null);
      const rotation = createRotation({ ...state, delegator: null }, { keys: [second.publicKey], next: [] });

      assert.throws(() => applyEvent(rotation.body, state), /Cannot apply rot to a delegated log/);
    });
  });
});
