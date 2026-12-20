import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, bodies, SAID } from "../../test_utils/samples.ts";
import { encodeEvent, KERI_VERSION_STRINGS, timestamp, verifyEventSaid } from "./encode.ts";

describe(basename(import.meta.url), () => {
  // KERI writes microseconds and a `Date` holds milliseconds, so a timestamp off the wire has to
  // travel as text. Rounding `…019676` to `…019000` would change the digest of the event carrying it.
  test("should keep a timestamp given as a string", () => {
    assert.equal(timestamp("2025-04-17T21:53:17.019676+00:00"), "2025-04-17T21:53:17.019676+00:00");
  });

  test("should format a timestamp given as a Date", () => {
    assert.equal(timestamp(new Date("2025-04-17T21:53:17.019Z")), "2025-04-17T21:53:17.019000+00:00");
  });

  describe("encodeEvent", () => {
    test("should write the size of the body in its version string", () => {
      const result = encodeEvent({ ...bodies().ixn, d: "" });
      assert.equal(result.v, `KERI10JSON${JSON.stringify(result).length.toString(16).padStart(6, "0")}_`);
    });

    test("should keep the form of the version string", () => {
      assert.match(encodeEvent({ ...bodies().ixn, v: "KERICAACAAJSONAAAA." }).v, /^KERICAACAAJSON.{4}\.$/);
      assert.match(encodeEvent({ ...bodies().ixn, v: "KERICAAJSONAAAA." }).v, /^KERICAAJSON.{4}\.$/);
    });

    test("should compute the SAID, and leave the other fields as they are", () => {
      const result = encodeEvent({ ...bodies().ixn, d: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.notEqual(result.d, SAID);
      assert.deepEqual({ ...result, v: "", d: "" }, { ...bodies().ixn, v: "", d: "" });
    });

    test("should compute the identifier of an inception when it is empty", () => {
      const result = encodeEvent({ ...bodies().icp, i: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.equal(result.i, result.d);
    });

    test("should keep the identifier of an inception when it is a key", () => {
      assert.equal(encodeEvent({ ...bodies().icp, i: AID }).i, AID);
    });

    test("should not change the digest in a receipt, which is that of another event", () => {
      assert.equal(encodeEvent(bodies().rct).d, SAID);
    });

    test("should compute the SAID of a credential, which has no type", () => {
      const result = encodeEvent({ ...bodies().acdc, d: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.ok(result.v.startsWith("ACDC10JSON"));
    });

    test("should throw on fields that the version does not have", () => {
      const { rot } = bodies();
      const { a, ...rest } = rot;
      const withTraits = { ...rest, c: [], a };

      assert.throws(() => encodeEvent(withTraits), /Unexpected field c/);
      assert.throws(
        () => encodeEvent({ ...rot, v: KERI_VERSION_STRINGS[2] }),
        /Missing field c, the configuration traits/,
      );
      assert.doesNotThrow(() => encodeEvent({ ...withTraits, v: KERI_VERSION_STRINGS[2] }));
    });

    test("should throw on a value that the field cannot hold", () => {
      assert.throws(() => encodeEvent({ ...bodies().icp, n: [AID] }), /Invalid value of field n, the next key digests/);
    });
  });

  describe("verifyEventSaid", () => {
    test("should accept what encodeEvent made", () => {
      assert.deepEqual(verifyEventSaid(encodeEvent(bodies().icp)), { ok: true });
      assert.deepEqual(verifyEventSaid(encodeEvent({ ...bodies().icp, v: KERI_VERSION_STRINGS[2] })), { ok: true });
    });

    test("should reject a changed body", () => {
      const result = verifyEventSaid({ ...encodeEvent(bodies().ixn), s: "3" });
      assert.ok(!result.ok);
      assert.match(result.error, /SAID mismatch on 'd' for ixn/);
    });

    test("should return an error for a version that is not supported", () => {
      const result = verifyEventSaid({ ...bodies().ixn, v: "KERI90JSON000000_" });
      assert.deepEqual(result, { ok: false, error: "KERI version 9 is not supported" });
    });
  });
});
