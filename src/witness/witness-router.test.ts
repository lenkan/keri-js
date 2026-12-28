import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { signRaw } from "../../test_utils/signing.ts";
import { decodePrimitive, decodeUtf8, keys, signatures } from "../cesr/main.ts";
import {
  createReceipt,
  encodeAttachments,
  generateKeyPair,
  Identifier,
  type KeyEventMessage,
  type PendingEvent,
  parse,
} from "../core/main.ts";
import { MemoryStore } from "../store/main.ts";
import { Witness } from "./witness.ts";

function request(path: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost${path}`, init);
}

function makeWitness(): Witness {
  return new Witness({
    privateKey: generateKeyPair().privateKey,
    url: "http://localhost:5631",
    store: new MemoryStore(),
  });
}

class TestContext {
  readonly witness = makeWitness();
  readonly fetch = this.witness.fetch;
  inception: PendingEvent;
  icp: KeyEventMessage;
  sigs: string[];

  constructor() {
    this.inception = Identifier.incept({ keys: [pubKey0], next: [nextDigest], witnesses: [this.witness.id] });
    this.icp = this.inception.message;
    this.sigs = [signRaw(this.icp.raw, privateKey0, 0)];
  }

  async receipt(event: KeyEventMessage, sigs: string[]): Promise<Response> {
    return this.fetch(
      request("/receipts", {
        method: "POST",
        body: decodeUtf8(event.raw),
        headers: {
          "Content-Type": "application/json",
          "CESR-ATTACHMENT": encodeAttachments({ ...event, signatures: sigs }),
        },
      }),
    );
  }
}

const { privateKey: privateKey0, publicKey: pubKey0 } = generateKeyPair();
const { publicKeyDigest: nextDigest } = generateKeyPair();

describe(basename(import.meta.url), () => {
  describe("oobi request", () => {
    test("should reply with status 200", async () => {
      const context = new TestContext();
      const response = await context.fetch(request("/oobi", { method: "GET" }));
      assert.strictEqual(response.status, 200);
      assert.strictEqual(response.headers.get("Content-Type"), "application/json+cesr");
    });

    test("should reply with incept event", async () => {
      const context = new TestContext();
      const response = await context.fetch(request("/oobi", { method: "GET" }));
      const messages = await Array.fromAsync(parse(response.body ?? new Uint8Array()));

      assert(messages.length > 0);
      assert.ok(messages[0].kind === "key-event");
      assert.strictEqual(messages[0].body.t, "icp");
      assert.strictEqual(messages[0].body.i, context.witness.id);
    });

    test("should reply with location record", async () => {
      const context = new TestContext();
      const response = await context.fetch(request("/oobi", { method: "GET" }));
      const messages = await Array.fromAsync(parse(response.body ?? new Uint8Array()));

      const message = messages.find((m) => m.kind === "reply" && m.body.r === "/loc/scheme");
      assert.partialDeepStrictEqual(message?.body, {
        t: "rpy",
        r: "/loc/scheme",
      });
    });

    test("should reply with end role", async () => {
      const context = new TestContext();
      const response = await context.fetch(request("/oobi", { method: "GET" }));

      const messages = await Array.fromAsync(parse(response.body ?? new Uint8Array()));

      const message = messages.find((m) => m.kind === "reply" && m.body.r === "/end/role/add");
      assert.ok(message?.kind === "reply");
      assert.strictEqual(message.body.t, "rpy");
      assert.strictEqual(message.body.r, "/end/role/add");
    });
  });

  describe("cors", () => {
    test("should answer a preflight for a request with an attachment and a destination", async () => {
      const response = await makeWitness().fetch(
        request("/receipts", {
          method: "OPTIONS",
          headers: {
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "cesr-attachment,cesr-destination",
          },
        }),
      );

      assert.strictEqual(response.status, 204);
      assert.strictEqual(response.headers.get("Access-Control-Allow-Origin"), "*");
      assert.strictEqual(response.headers.get("Access-Control-Allow-Methods"), "GET, POST");
      assert.strictEqual(
        response.headers.get("Access-Control-Allow-Headers"),
        "Content-Type, CESR-ATTACHMENT, CESR-DESTINATION",
      );
    });

    test("should let a page read an OOBI and whom it is about", async () => {
      const response = await makeWitness().fetch(request("/oobi"));

      assert.strictEqual(response.headers.get("Access-Control-Allow-Origin"), "*");
      assert.strictEqual(response.headers.get("Access-Control-Expose-Headers"), "Keri-Aid");
    });

    test("should let a page read why it was rejected", async () => {
      const response = await makeWitness().fetch(request("/receipts", { method: "POST" }));

      assert.strictEqual(response.status, 400);
      assert.strictEqual(response.headers.get("Access-Control-Allow-Origin"), "*");
    });
  });

  describe("rejection", () => {
    test("should say that the attachments are missing", async () => {
      const response = await makeWitness().fetch(request("/receipts", { method: "POST" }));

      assert.strictEqual(response.status, 400);
      assert.deepEqual(await response.json(), { error: "Missing the CESR-ATTACHMENT header" });
    });

    test("should say why there is no receipt", async () => {
      const context = new TestContext();
      const response = await makeWitness().fetch(
        request("/receipts", {
          method: "POST",
          body: decodeUtf8(context.icp.raw),
          headers: { "CESR-ATTACHMENT": encodeAttachments({ ...context.icp, signatures: context.sigs }) },
        }),
      );

      assert.strictEqual(response.status, 400);
      assert.deepEqual(await response.json(), { error: "Witness is not a backer for this identifier" });
    });

    test("should say that the body cannot be read", async () => {
      const response = await makeWitness().fetch(
        request("/receipts", { method: "POST", body: "hello", headers: { "CESR-ATTACHMENT": "-AAB" } }),
      );

      assert.strictEqual(response.status, 400);
      const { error } = (await response.json()) as { error: string };
      assert.match(error, /^Malformed message: /);
    });
  });

  describe("message request", () => {
    test("should return 400 when CESR-ATTACHMENT header is missing", async () => {
      const context = new TestContext();
      const response = await context.fetch(
        request("/", {
          method: "POST",
          body: new TextDecoder().decode(context.icp.raw),
          headers: { "Content-Type": "application/json" },
        }),
      );
      assert.strictEqual(response.status, 400);
    });

    test("should return 200 for a valid rct message", async () => {
      const context = new TestContext();
      await context.receipt(context.icp, context.sigs);

      const watcher = generateKeyPair({ nonTransferable: true });
      const rct = createReceipt(context.inception, watcher);

      const response = await context.fetch(
        request("/", {
          method: "POST",
          body: decodeUtf8(rct.raw),
          headers: { "CESR-ATTACHMENT": encodeAttachments(rct) },
        }),
      );

      assert.strictEqual(response.status, 200);
    });

    test("should merge witness receipt signatures into stored event", async () => {
      const context1 = new TestContext();
      const context2 = new TestContext();

      const icpWithWitnesses = Identifier.incept({
        keys: [pubKey0],
        next: [nextDigest],
        witnesses: [context1.witness.id, context2.witness.id],
        witnessThreshold: 1,
      }).message;
      const icpSigs = [signRaw(icpWithWitnesses.raw, privateKey0, 0)];

      await context1.receipt(icpWithWitnesses, icpSigs);
      const rctResponse = await context2.receipt(icpWithWitnesses, icpSigs);
      const [rctMessage] = await Array.fromAsync(parse(rctResponse.body ?? new Uint8Array()));

      assert.ok(rctMessage.kind === "receipt");
      const rct = rctMessage;

      const response = await context1.fetch(
        request("/", {
          method: "POST",
          body: decodeUtf8(rct.raw),
          headers: { "CESR-ATTACHMENT": encodeAttachments(rct) },
        }),
      );

      assert.strictEqual(response.status, 200);

      const oobiResponse = await context1.fetch(request(`/oobi/${icpWithWitnesses.body.i}`, { method: "GET" }));
      const messages = await Array.fromAsync(parse(oobiResponse.body ?? new Uint8Array()));
      assert(messages.length > 0);
      assert.ok(messages[0].kind === "key-event");
      assert.strictEqual(messages[0].witnessSignatures.length, 2);
    });
  });

  describe("receipt request", () => {
    test("should reply with valid http response", async () => {
      const context = new TestContext();

      const response = await context.receipt(context.icp, context.sigs);

      assert.strictEqual(response.status, 200);
      assert.strictEqual(response.headers.get("Content-Type"), "application/json+cesr");
    });

    test("should reply with valid witness receipt", async () => {
      const context = new TestContext();
      const response = await context.receipt(context.icp, context.sigs);

      const messages = await Array.fromAsync(parse(response.body ?? new Uint8Array()));

      assert(messages.length > 0);
      assert.ok(messages[0].kind === "receipt");
      assert.strictEqual(messages[0].body.t, "rct");
      assert.strictEqual(messages[0].body.d, context.icp.body.d);

      const { nonTransferableSignatures } = messages[0];
      assert.strictEqual(nonTransferableSignatures.length, 1);

      const [{ publicKey, signature }] = nonTransferableSignatures;
      const sig = decodePrimitive(signatures, signature);
      const key = decodePrimitive(keys, publicKey);
      assert(ed25519.verify(sig.value, context.icp.raw, key.value));
    });

    test("should respond on oobi request for the new identifier", async () => {
      const context = new TestContext();
      await context.receipt(context.icp, context.sigs);
      const oobiResponse = await context.fetch(request(`/oobi/${context.icp.body.i}`, { method: "GET" }));
      assert.strictEqual(oobiResponse.status, 200);
      assert.strictEqual(oobiResponse.headers.get("Content-Type"), "application/json+cesr");

      const messages = await Array.fromAsync(parse(oobiResponse.body ?? new Uint8Array()));

      assert(messages.length > 0);
      assert.ok(messages[0].kind === "key-event");
      assert.partialDeepStrictEqual(messages[0].body, {
        t: "icp",
        i: context.icp.body.i,
        s: "0",
      });

      assert.strictEqual(messages[0].signatures.length, 1);
    });
  });
});
