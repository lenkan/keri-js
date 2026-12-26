import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { nativeEvents } from "../../../test_utils/native-events.ts";
import { bodiesV2, SAID } from "../../../test_utils/samples.ts";
import { decodeBase64Url, encodeBase64Int, encodeBase64Url } from "../../cesr/main.ts";
import { digest } from "../keys/main.ts";
import { decodeNative, encodeNative } from "./native.ts";

const { icp, ixn, dip, rot, drt } = nativeEvents;
const COUNT_CODE = 4;

/** What is in the group of a native message */
function content(text: string): Uint8Array {
  return decodeBase64Url(text.slice(COUNT_CODE));
}

/** The digest over a native message, with the placeholder wherever its SAID is */
function computeSaid(text: string, said: string): string {
  return digest(text.replaceAll(said, "#".repeat(said.length)));
}

const V = "KERICAACAACESRAAAA.";
const samples = bodiesV2();
const inception = { ...samples.icp, v: V };
const interaction = { ...samples.ixn, v: V };

type Encodable = Parameters<typeof encodeNative>[0];

function encodeText(body: Encodable): string {
  return encodeBase64Url(encodeNative(body));
}

/** Encodes and decodes a body, without the version string, since that gets a size. */
function roundTrip(body: Encodable): Record<string, unknown> {
  const { v, ...fields } = decodeNative(encodeNative(body));
  return fields;
}

describe(basename(import.meta.url), () => {
  describe("examples of the specification", () => {
    test("should decode an inception", () => {
      assert.deepEqual(decodeNative(content(icp.text)), icp.body);
    });

    test("should decode an interaction", () => {
      assert.deepEqual(decodeNative(content(ixn.text)), ixn.body);
    });

    test("should decode a delegated inception", () => {
      assert.deepEqual(decodeNative(content(dip.text)), dip.body);
    });

    test("should decode a rotation", () => {
      assert.deepEqual(decodeNative(content(rot.text)), rot.body);
    });

    test("should decode a delegated rotation", () => {
      assert.deepEqual(decodeNative(content(drt.text)), drt.body);
    });

    test("should encode an inception", () => {
      assert.deepEqual(encodeNative(icp.body), content(icp.text));
    });

    test("should encode an interaction", () => {
      assert.deepEqual(encodeNative(ixn.body), content(ixn.text));
    });

    test("should encode a delegated inception", () => {
      assert.deepEqual(encodeNative(dip.body), content(dip.text));
    });

    test("should encode a rotation", () => {
      assert.deepEqual(encodeNative(rot.body), content(rot.text));
    });

    test("should encode a delegated rotation", () => {
      assert.deepEqual(encodeNative(drt.body), content(drt.text));
    });

    test("should have the SAID of an inception over its text", () => {
      assert.equal(computeSaid(icp.text, icp.body.d), icp.body.d);
    });

    test("should have the SAID of an interaction over its text", () => {
      assert.equal(computeSaid(ixn.text, ixn.body.d), ixn.body.d);
    });

    test("should have the SAID of a delegated inception over its text", () => {
      assert.equal(computeSaid(dip.text, dip.body.d), dip.body.d);
    });

    test("should have the SAID of a rotation over its text", () => {
      assert.equal(computeSaid(rot.text, rot.body.d), rot.body.d);
    });

    test("should have the SAID of a delegated rotation over its text", () => {
      assert.equal(computeSaid(drt.text, drt.body.d), drt.body.d);
    });
  });

  describe("values", () => {
    test("should write a number in the smallest code that KERIpy uses", () => {
      assert.ok(encodeText({ ...interaction, s: "ffff" }).includes("MP__"));
      assert.ok(encodeText({ ...interaction, s: "10000" }).includes("RAAAAQAA"));
      assert.ok(encodeText({ ...interaction, s: "10000000000" }).includes("NAAAAQAAAAAA"));
      assert.ok(encodeText({ ...interaction, s: "10000000000000000" }).includes("SAAAAQAAAAAAAAAA"));
    });

    test("should keep a number that is above the safe integers", () => {
      const body = { ...interaction, s: "123456789abcdef0123456789" };
      const { v, ...fields } = body;
      assert.deepEqual(roundTrip(body), fields);
    });

    test("should keep weights that are whole", () => {
      const body = { ...inception, kt: ["1", "0"], nt: ["1"] };
      const { v, ...fields } = body;
      assert.ok(encodeText(body).includes("4AABA1c0"));
      assert.ok(encodeText(body).includes("6AABAAA1"));
      assert.deepEqual(roundTrip(body), fields);
    });

    test("should write configuration traits as tags of their length", () => {
      const body = { ...inception, c: ["EO", "DND"] };
      const { v, ...fields } = body;
      assert.ok(encodeText(body).includes("-JAC0KEOXDND"));
      assert.deepEqual(roundTrip(body), fields);
    });

    test("should write consecutive seals in one group", () => {
      const seal = { i: SAID, s: "1", d: SAID };
      const body = { ...interaction, a: [seal, { ...seal, s: "2" }] };
      const { v, ...fields } = body;
      assert.ok(encodeText(body).endsWith(`-JAv-TAu${SAID}MAAB${SAID}${SAID}MAAC${SAID}`));
      assert.deepEqual(roundTrip(body), fields);
    });

    test("should count the characters of a large body in its version string", () => {
      const seal = { i: SAID, s: "1", d: SAID };
      const raw = encodeNative({ ...interaction, a: Array.from({ length: 200 }, () => seal) });
      const body = decodeNative(raw);

      assert.equal(body.a.length, 200);
      assert.equal(body.v, `KERICAACAACESR${encodeBase64Int(encodeBase64Url(raw).length + 8, 4)}.`);
    });
  });

  describe("invalid bodies", () => {
    test("should throw on a version string that is not of native CESR", () => {
      assert.throws(() => encodeNative(samples.ixn), /Expected a version string of KERI version 2 in CESR/);
    });

    test("should throw on a message that is not a key event", () => {
      assert.throws(() => encodeNative({ ...samples.rct, v: V }), /Expected a key event, got a message of type rct/);
    });

    test("should throw on a field that is missing", () => {
      const { a, ...rest } = interaction;
      assert.throws(() => encodeNative(rest), /Missing field a/);
    });

    test("should throw on a number with leading zeros", () => {
      assert.throws(() => encodeNative({ ...interaction, s: "01" }), /without leading zeros/);
    });

    test("should throw on a threshold without weights", () => {
      assert.throws(() => encodeNative({ ...inception, kt: [] }), /Expected a list of weights/);
    });

    test("should throw on a weight that is not a fraction", () => {
      assert.throws(() => encodeNative({ ...inception, kt: ["1c1"] }), /Expected a list of weights/);
    });

    test("should throw on a seal that is not of an event", () => {
      assert.throws(() => encodeNative({ ...interaction, a: [{ d: SAID }] }), /Only seals of an event/);
      assert.throws(() => encodeNative({ ...interaction, a: [{ i: SAID, s: "0", d: SAID, x: "" }] }), /Only seals/);
    });
  });

  describe("invalid content", () => {
    test("should throw on content that is cut off", () => {
      const raw = content(ixn.text);
      assert.throws(() => decodeNative(raw.slice(0, -3)), /Expected \d+ characters/);
      assert.throws(() => decodeNative(raw.slice(0, 60)), /Expected \d+ characters/);
    });

    test("should throw on content after the last field", () => {
      assert.throws(() => decodeNative(content(`${ixn.text}MAAA`)), /Unexpected content after the last field/);
    });

    test("should throw on a message that is not a key event", () => {
      assert.throws(() => decodeNative(content(ixn.text.replace("Xixn", "Xrct"))), /Expected a key event/);
    });

    test("should throw on another protocol", () => {
      const text = ixn.text.replace("0OKERICAACAA", "0OACDCCAACAA");
      assert.throws(() => decodeNative(content(text)), /Expected a version string of KERI version 2/);
    });

    test("should throw on another code than that of the field", () => {
      const text = ixn.text.replace("MAAB", "XAAB");
      assert.throws(() => decodeNative(content(text)), /Expected number, got XAAB/);
    });

    test("should throw on a key where a digest is expected", () => {
      const text = ixn.text.replace(ixn.body.d, `D${ixn.body.d.slice(1)}`);
      assert.throws(() => decodeNative(content(text)), /Invalid value of field d/);
    });

    test("should throw on a number in a larger code than it needs", () => {
      const text = ixn.text.replace("MAAB", "RAAAAAAB");
      assert.throws(() => decodeNative(content(text)), /not in the encoding that they should have/);
    });

    test("should throw on seals of another kind", () => {
      const text = ixn.text.replace(/-JAY.*$/, `-JAM-QAL${SAID}`);
      assert.throws(() => decodeNative(content(text)), /Only seals of an event are supported, got DigestSealSingles/);
    });

    test("should throw on a threshold with groups of weights", () => {
      const text = dip.text.replace("4AADA1s2c1s2c1s2", "4AADA1s2c1s2a1s2");
      assert.throws(() => decodeNative(content(text)), /Expected a list of weights/);
    });
  });
});
