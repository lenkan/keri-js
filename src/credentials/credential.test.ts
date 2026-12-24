import assert from "node:assert";
import { basename } from "node:path";
import test, { describe } from "node:test";
import { saidify } from "../events/main.ts";
import { createCredential, verifyCredentialSaid } from "./credential.ts";

describe(basename(import.meta.url), () => {
  test("should create credential event", () => {
    const event = createCredential({
      i: "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w",
      ri: "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa",
      s: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
      a: {
        i: "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A",
        dt: "2025-04-17T21:53:17.019676+00:00",
        name: "John Doe",
      },
      r: {
        usageDisclaimer: {
          l: "Usage disclaimer",
        },
        issuanceDisclaimer: {
          l: "Issuance disclaimer",
        },
      },
    });

    assert.deepStrictEqual(Object.keys(event.body), ["v", "d", "i", "ri", "s", "a", "r"]);
    assert.deepStrictEqual(event.body, {
      v: "ACDC10JSON000221_",
      d: "EFkmdBxaS4m0IfUCtx8Lq2Ikk3xk_g0IPZbVLR7YwT5C",
      i: "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w",
      ri: "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa",
      s: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
      a: {
        d: "EPHGIjOSzWt8Uus-3jjWMgGG-2k_5sShSHRW3XVpYYBf",
        i: "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A",
        dt: "2025-04-17T21:53:17.019676+00:00",
        name: "John Doe",
      },
      r: {
        d: "EDw7zqfJv_f4XdMyw5nHd7trK3PqAu-JMRThxGBxpccQ",
        usageDisclaimer: {
          l: "Usage disclaimer",
        },
        issuanceDisclaimer: {
          l: "Issuance disclaimer",
        },
      },
    });
  });

  test("should write a date with microseconds", () => {
    const args = {
      i: "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w",
      ri: "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa",
      s: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
    };
    const fromDate = createCredential({ ...args, a: { dt: new Date("2025-04-17T21:53:17.019Z"), name: "John Doe" } });
    const fromText = createCredential({ ...args, a: { dt: "2025-04-17T21:53:17.019000+00:00", name: "John Doe" } });

    assert.deepEqual(fromDate.body, fromText.body);
  });

  test("should check the SAID of a section with the algorithm it was made with", () => {
    const said = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
    const { body } = createCredential({ i: said, ri: said, s: said, a: {} });
    const a = saidify({ d: "", name: "John Doe" }, ["d"], { d: "H" });

    assert.deepEqual(verifyCredentialSaid({ ...body, a }).sections, { ok: true });
  });
});
