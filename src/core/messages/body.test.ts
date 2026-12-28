import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { AID, bodies, SAID } from "../../../test_utils/samples.ts";
import { VersionString } from "../../cesr/main.ts";
import { saidifyBody, verifyBodySaid } from "./body.ts";

describe(basename(import.meta.url), () => {
  describe("saidifyBody", () => {
    test("should write the size of the body in its version string", () => {
      const result = saidifyBody({ ...bodies().ixn, d: "" });
      assert.equal(result.v, `KERI10JSON${JSON.stringify(result).length.toString(16).padStart(6, "0")}_`);
    });

    test("should keep the form of the version string", () => {
      assert.match(saidifyBody({ ...bodies().ixn, v: "KERICAACAAJSONAAAA." }).v, /^KERICAACAAJSON.{4}\.$/);
      assert.match(saidifyBody({ ...bodies().ixn, v: "KERICAABAAJSONAAAA." }).v, /^KERICAABAAJSON.{4}\.$/);
    });

    test("should compute the SAID, and leave the other fields as they are", () => {
      const result = saidifyBody({ ...bodies().ixn, d: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.notEqual(result.d, SAID);
      assert.deepEqual({ ...result, v: "", d: "" }, { ...bodies().ixn, v: "", d: "" });
    });

    test("should compute the identifier of an inception when it is empty", () => {
      const result = saidifyBody({ ...bodies().icp, i: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.equal(result.i, result.d);
    });

    test("should keep the identifier of an inception when it is a key", () => {
      assert.equal(saidifyBody({ ...bodies().icp, i: AID }).i, AID);
    });

    test("should not change the digest in a receipt, which is that of another event", () => {
      assert.equal(saidifyBody(bodies().rct).d, SAID);
    });

    test("should compute the SAID of a credential, which has no type", () => {
      const result = saidifyBody({ ...bodies().acdc, d: "" });
      assert.match(result.d, /^E.{43}$/);
      assert.ok(result.v.startsWith("ACDC10JSON"));
    });

    test("should throw on fields that the version does not have", () => {
      const { rot } = bodies();
      const { a, ...rest } = rot;
      const withTraits = { ...rest, c: [], a };

      assert.throws(() => saidifyBody(withTraits), /Unexpected field c/);
      assert.throws(() => saidifyBody({ ...rot, v: VersionString.KERI }), /Missing field c, the configuration traits/);
      assert.doesNotThrow(() => saidifyBody({ ...withTraits, v: VersionString.KERI }));
    });

    test("should throw on a value that the field cannot hold", () => {
      assert.throws(() => saidifyBody({ ...bodies().icp, n: [AID] }), /Invalid value of field n, the next key digests/);
    });
  });

  describe("verifyBodySaid", () => {
    test("should accept what saidifyBody made", () => {
      assert.doesNotThrow(() => verifyBodySaid(saidifyBody(bodies().icp)));
      assert.doesNotThrow(() => verifyBodySaid(saidifyBody({ ...bodies().icp, v: VersionString.KERI })));
    });

    test("should throw on a changed body", () => {
      const changed = { ...saidifyBody(bodies().ixn), s: "3" };
      assert.throws(() => verifyBodySaid(changed), /SAID mismatch on 'd' for ixn/);
    });

    test("should throw on a version that is not supported", () => {
      const body = { ...bodies().ixn, v: "KERI90JSON000000_" };
      assert.throws(() => verifyBodySaid(body), { message: "KERI version 9 is not supported" });
    });
  });
});
