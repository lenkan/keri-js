import assert from "node:assert/strict";
import { basename } from "node:path";
import test, { describe } from "node:test";
import { decodeUtf8, encodeUtf8 } from "../../cesr/main.ts";
import type { CredentialSubject } from "./body.ts";
import { createCredential, readCredential, readEdges, verifyCredentialSaid } from "./credential-message.ts";
import { encodeEvent } from "./encode-event.ts";
import { saidify } from "./said.ts";

const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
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
    assert.doesNotThrow(() => verifyCredentialSaid(body));
  });

  test("should write a claim that is a date with microseconds", () => {
    const { body } = createCredential({ ...args, claims: { born: new Date("2000-01-01T00:00:00Z") } });

    assert.partialDeepStrictEqual(body.a, { born: "2000-01-01T00:00:00.000000+00:00" });
  });

  test("should check the SAID of a section with the algorithm it was made with", () => {
    const { body } = createCredential({ ...args, claims: {} });
    const a = saidify({ d: "", name: "John Doe" }, ["d"], { d: "H" });

    assert.doesNotThrow(() => verifyCredentialSaid(encodeEvent({ ...body, a })));
  });

  test("should name the section whose SAID is wrong", () => {
    const { body } = createCredential({ ...args, claims: { name: "John Doe" } });
    const a = { ...(body.a as CredentialSubject), name: "Jane Doe" };

    assert.throws(() => verifyCredentialSaid(encodeEvent({ ...body, a })), /SAID mismatch on section 'a'/);
  });

  test("should throw on a section without a SAID", () => {
    const { body } = createCredential({ ...args, claims: {} });
    const a = { name: "John Doe" } as unknown as CredentialSubject;

    assert.throws(() => verifyCredentialSaid(encodeEvent({ ...body, a })), /Section 'a' has no SAID/);
  });

  test("should accept a section that is only its SAID", () => {
    const { body } = createCredential({ ...args, claims: { name: "John Doe" } });
    const { d: a } = body.a as CredentialSubject;

    assert.doesNotThrow(() => verifyCredentialSaid(encodeEvent({ ...body, a })));
  });

  test("should throw on an issuee that is not a string", () => {
    const issuee = { id: args.issuer } as unknown as string;

    assert.throws(() => createCredential({ ...args, issuee, claims: {} }), /The issuee is not a string/);
  });

  test("should throw on a body that was changed outside its sections", () => {
    const { body } = createCredential({ ...args, claims: {} });

    assert.throws(() => verifyCredentialSaid({ ...body, i: args.registry }), /SAID mismatch on 'd'/);
  });

  test("should throw on an issuer that is not a string", () => {
    const issuer = { id: args.issuer } as unknown as string;

    assert.throws(() => createCredential({ ...args, issuer, claims: {} }), /The issuer is not a string/);
  });

  test("should throw on a registry that is not a string", () => {
    const registry = { id: args.registry } as unknown as string;

    assert.throws(() => createCredential({ ...args, registry, claims: {} }), /The registry is not a string/);
  });

  describe("readCredential", () => {
    test("should read back the claims, without the fields of the attribute section", () => {
      const message = createCredential({ ...args, issuee: HOLDER, claims: { LEI: "1" } });

      const credential = readCredential(message);

      assert.equal(credential.said, message.body.d);
      assert.deepEqual(credential.claims, { LEI: "1" });
      assert.equal(credential.issuee, HOLDER);
      assert.equal(credential.issuer, args.issuer);
      assert.equal(credential.registry, args.registry);
    });

    test("should read back the time, the rules and the edges", () => {
      const rules = { usageDisclaimer: { l: "None" } };
      const edges = { qvi: { n: HOLDER, s: args.schema } };

      const credential = readCredential(createCredential({ ...args, claims: {}, rules, edges }));

      assert.deepEqual(credential.timestamp, args.timestamp);
      assert.deepEqual(credential.rules, rules);
      assert.deepEqual(credential.edges, { qvi: HOLDER });
    });

    test("should read the claims from the signed bytes, and not from the body of a copy", () => {
      const message = createCredential({ ...args, claims: { role: "guest" } });
      const body = { ...message.body, a: { d: args.schema, role: "admin" } };

      assert.deepEqual(readCredential({ ...message, body }).claims, { role: "guest" });
    });

    test("should throw on a message that does not have its SAID", () => {
      const message = createCredential({ ...args, claims: { role: "guest" } });
      const raw = encodeUtf8(decodeUtf8(message.raw).replace("guest", "admin"));

      assert.throws(() => readCredential({ ...message, raw }), /SAID mismatch/);
    });
  });

  describe("readEdges", () => {
    test("should leave out what does not point at a credential", () => {
      const edges = { o: "AND", qvi: { n: HOLDER, s: args.schema } };
      const { body } = createCredential({ ...args, claims: {}, edges });

      assert.deepEqual(readEdges(body), { qvi: HOLDER });
    });
  });
});
