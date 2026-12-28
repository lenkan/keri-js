import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodePrimitive, salts } from "../../cesr/main.ts";
import { createIssuance, createRegistryInception } from "./registry-event.ts";

describe(basename(import.meta.url), () => {
  test("should create issuance event", () => {
    const event = createIssuance({
      credential: "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS",
      registry: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
      timestamp: new Date("2025-04-17T21:53:17.019Z"),
    });

    assert.deepEqual(Object.keys(event.body), ["v", "t", "d", "i", "s", "ri", "dt"]);
    assert.partialDeepStrictEqual(event.body, {
      v: "KERI10JSON0000ed_",
      t: "iss",
      i: "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS",
      ri: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
      dt: "2025-04-17T21:53:17.019000+00:00",
    });
  });

  test("should create registry incept event", () => {
    const event = createRegistryInception({
      issuer: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
    });

    assert.partialDeepStrictEqual(event.body, {
      v: "KERI10JSON0000ff_",
      t: "vcp",
      ii: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
    });

    assert.deepEqual(Object.keys(event.body), ["v", "t", "d", "i", "ii", "s", "c", "bt", "b", "n"]);
    assert.equal(event.body.i, event.body.d);
    assert.equal(event.body.n.slice(0, 2), "0A");
  });

  test("should set NB (no backer) configuration", () => {
    const event = createRegistryInception({
      issuer: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
    });

    assert.deepEqual(event.body.c, ["NB"]);
  });

  test("should generate salt for registry event", () => {
    const event = createRegistryInception({
      issuer: "EGpWO66krJQ5KqdGbB35e_V_vF0BfHR8APf__IkZEkI3",
    });

    const salt = decodePrimitive(salts, event.body.n);

    assert.strictEqual(salt.code, "0A");
  });
});
