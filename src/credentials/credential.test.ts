import assert from "node:assert";
import { basename } from "node:path";
import test, { describe } from "node:test";
import { saidify } from "../events/main.ts";
import { createCredential, verifyCredentialSaid } from "./credential.ts";

const args = {
  issuer: "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w",
  registry: "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa",
  schema: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
  timestamp: new Date("2025-04-17T21:53:17.019Z"),
};

describe(basename(import.meta.url), () => {
  test("should create credential event", () => {
    const { body } = createCredential({
      ...args,
      issuee: "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A",
      claims: { name: "John Doe" },
      rules: { usageDisclaimer: { l: "Usage disclaimer" } },
    });

    assert.deepStrictEqual(Object.keys(body), ["v", "d", "i", "ri", "s", "a", "r"]);
    assert.partialDeepStrictEqual(body, {
      i: args.issuer,
      ri: args.registry,
      s: args.schema,
      a: {
        i: "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A",
        dt: "2025-04-17T21:53:17.019000+00:00",
        name: "John Doe",
      },
      r: { usageDisclaimer: { l: "Usage disclaimer" } },
    });
    assert.deepStrictEqual(Object.keys(body.a), ["d", "i", "dt", "name"]);
    assert.deepStrictEqual(verifyCredentialSaid(body), { body: { ok: true }, sections: { ok: true } });
  });

  test("should write a claim that is a date with microseconds", () => {
    const { body } = createCredential({ ...args, claims: { born: new Date("2000-01-01T00:00:00Z") } });

    assert.partialDeepStrictEqual(body.a, { born: "2000-01-01T00:00:00.000000+00:00" });
  });

  test("should check the SAID of a section with the algorithm it was made with", () => {
    const { body } = createCredential({ ...args, claims: {} });
    const a = saidify({ d: "", name: "John Doe" }, ["d"], { d: "H" });

    assert.deepEqual(verifyCredentialSaid({ ...body, a }).sections, { ok: true });
  });
});
