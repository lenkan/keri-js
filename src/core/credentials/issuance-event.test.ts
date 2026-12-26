import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { createIssuance } from "./issuance-event.ts";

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
});
