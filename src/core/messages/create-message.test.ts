import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { indexedSig, readAll } from "../../../test_utils/samples.ts";
import { decodePrimitive, salts } from "../../cesr/main.ts";
import { createCredential, createExchange, createIssuance, createRegistryInception } from "./create-message.ts";
import { verifyCredentialSaid } from "./credential-message.ts";

const identifier = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
const sender = { id: identifier, version: 1 } as const;

const credentialArgs = {
  issuer: "EAK1H-RJM-mRzgNa7oNTv71FBvJERCHLunYI9ja9KW7w",
  registry: "EEXV71avZSL6fKJnQky_oxHqRPlNYR3zNGD-OpJe0DJa",
  schema: "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
  timestamp: new Date("2025-04-17T21:53:17.019Z"),
};

describe(basename(import.meta.url), () => {
  describe("createExchange", () => {
    test("should create exchange event", () => {
      const event = createExchange(sender, { route: "/fwd", timestamp: new Date("2025-04-17T21:53:17.019Z") });

      assert.partialDeepStrictEqual(event.body, { t: "exn", dt: "2025-04-17T21:53:17.019000+00:00" });
      assert.ok("e" in event.body);
      assert.deepStrictEqual(event.body.e, {});
    });

    test("should create exchange event with embedded message", () => {
      const event = createExchange(sender, {
        route: "/fwd",
        embeds: { foo: createExchange(sender, { route: "/embedded" }) },
      });

      assert.partialDeepStrictEqual(event.body, {
        i: identifier,
        r: "/fwd",
        e: {
          foo: {
            i: identifier,
            r: "/embedded",
            e: {},
          },
        },
      });
    });

    test("should throw on embedded messages in version 2", () => {
      const embeds = { foo: createExchange(sender, { route: "/embedded" }) };

      assert.throws(
        () => createExchange({ id: identifier, version: 2 }, { route: "/fwd", embeds }),
        /not supported yet/,
      );
    });

    test("should keep the embedded messages, with what they carry", () => {
      const embedded = { ...createExchange(sender, { route: "/embedded" }), signatures: [indexedSig(0)] };

      const event = createExchange(sender, { route: "/fwd", embeds: { foo: embedded } });

      assert.deepEqual(Object.keys(event.embeds), ["foo"]);
      assert.equal(event.embeds.foo, embedded);
    });

    test("should embed the body of the message, so that it reads back the same", async () => {
      const embedded = createExchange(sender, { route: "/embedded" });
      const event = createExchange(sender, { route: "/fwd", embeds: { foo: embedded } });

      const [read] = await readAll(event.raw);

      assert.ok(read.kind === "exchange");
      assert.deepEqual(read.embeds.foo.raw, embedded.raw);
    });

    test("should throw on a recipient that is not a string", () => {
      const recipient = { id: identifier } as unknown as string;

      assert.throws(() => createExchange(sender, { route: "/fwd", recipient }), /The recipient is not a string/);
    });
  });

  describe("createRegistryInception", () => {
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

  describe("createIssuance", () => {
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

  describe("createCredential", () => {
    test("should create credential event", () => {
      const { body } = createCredential({
        ...credentialArgs,
        issuee: "EOdUAG4xgTpDeV8eMf1aZuFmaSOjMvDRcdpvAO48TM9A",
        claims: { name: "John Doe" },
        rules: { usageDisclaimer: { l: "Usage disclaimer" } },
      });

      assert.deepStrictEqual(Object.keys(body), ["v", "d", "i", "ri", "s", "a", "r"]);
      assert.partialDeepStrictEqual(body, {
        i: credentialArgs.issuer,
        ri: credentialArgs.registry,
        s: credentialArgs.schema,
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
      const { body } = createCredential({ ...credentialArgs, claims: { born: new Date("2000-01-01T00:00:00Z") } });

      assert.partialDeepStrictEqual(body.a, { born: "2000-01-01T00:00:00.000000+00:00" });
    });

    test("should throw on an issuee that is not a string", () => {
      const issuee = { id: credentialArgs.issuer } as unknown as string;

      assert.throws(() => createCredential({ ...credentialArgs, issuee, claims: {} }), /The issuee is not a string/);
    });

    test("should throw on an issuer that is not a string", () => {
      const issuer = { id: credentialArgs.issuer } as unknown as string;

      assert.throws(() => createCredential({ ...credentialArgs, issuer, claims: {} }), /The issuer is not a string/);
    });

    test("should throw on a registry that is not a string", () => {
      const registry = { id: credentialArgs.registry } as unknown as string;

      assert.throws(
        () => createCredential({ ...credentialArgs, registry, claims: {} }),
        /The registry is not a string/,
      );
    });
  });
});
