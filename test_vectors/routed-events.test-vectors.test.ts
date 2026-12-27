import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8 } from "../src/cesr/main.ts";
import {
  digest,
  ed25519Signer,
  encodeAttachments,
  Identifier,
  type KeriMessage,
  type PendingMessage,
  parse,
  SignedMessage,
  verify,
} from "../src/core/main.ts";

interface Vector {
  // biome-ignore lint/suspicious/noExplicitAny: whatever KERIpy wrote
  sad: any;
  raw: string;
  attachments: string;
}

interface Vectors {
  sender: { seed: string; next: string };
  icp: Vector;
  qry: Vector;
  rpy: Vector;
  exn: Vector;
  /** An exchange that embeds the inception of the sender, in version 1 only */
  fwd?: Vector;
}

function load(keripy: string): Vectors {
  return JSON.parse(readFileSync(new URL(`../fixtures/routed-events/keri-${keripy}.json`, import.meta.url), "utf8"));
}

function signer(seed: string) {
  return ed25519Signer(Uint8Array.fromHex(seed));
}

/** The sender, made from its seeds */
function sender(vectors: Vectors, version: 1 | 2): Identifier {
  const key = signer(vectors.sender.seed);
  const inception = Identifier.incept({
    version,
    keys: [key.publicKey],
    next: [digest(signer(vectors.sender.next).publicKey)],
  });
  return Identifier.from(inception.sign(key));
}

function signed(vectors: Vectors, pending: PendingMessage): KeriMessage {
  const [message] = SignedMessage.from(pending.sign(signer(vectors.sender.seed))).messages;
  return message;
}

function written(message: KeriMessage): Vector {
  return { sad: message.body, raw: decodeUtf8(message.raw), attachments: encodeAttachments(message) };
}

function timestamp(vector: Vector): Date {
  return new Date(vector.sad.dt);
}

async function readKind({ raw, attachments }: Vector): Promise<string> {
  const [message] = await Array.fromAsync(parse(raw + attachments));
  return message.kind;
}

describe(basename(import.meta.url), () => {
  describe("keripy 1.3.6", () => {
    const vectors = load("1.3.6");
    const { icp, qry, rpy, exn, fwd } = vectors;
    const alice = sender(vectors, 1);

    test("reads the messages", async () => {
      assert.equal(await readKind(qry), "query");
      assert.equal(await readKind(rpy), "reply");
      assert.equal(await readKind(exn), "exchange");
    });

    test("writes the inception of the sender", () => {
      assert.deepEqual(written(alice.messages[0]), icp);
    });

    test("writes the query", () => {
      const { r, q } = qry.sad;
      assert.deepEqual(written(signed(vectors, alice.query({ route: r, query: q, timestamp: timestamp(qry) }))), qry);
    });

    test("writes the reply", () => {
      const { r, a } = rpy.sad;
      assert.deepEqual(written(signed(vectors, alice.reply({ route: r, data: a, timestamp: timestamp(rpy) }))), rpy);
    });

    test("writes the exchange", () => {
      const { rp, p, r, q, a } = exn.sad;
      const pending = alice.exchange({
        route: r,
        recipient: rp,
        prior: p,
        query: q,
        data: a,
        timestamp: timestamp(exn),
      });
      assert.deepEqual(written(signed(vectors, pending)), exn);
    });

    test("writes an exchange that embeds a message", () => {
      assert.ok(fwd);
      const { r, a } = fwd.sad;
      const pending = alice.exchange({
        route: r,
        data: a,
        embeds: { evt: alice.messages[0] },
        timestamp: timestamp(fwd),
      });
      assert.deepEqual(written(signed(vectors, pending)), fwd);
    });

    test("verifies an exchange that embeds a message", async () => {
      assert.ok(fwd);
      const result = await verify(fwd.raw + fwd.attachments, [alice]);
      assert.deepEqual(result.problems, []);
      assert.equal(result.messages[0].route, "/fwd");
    });
  });

  describe("keripy 2.1.0.dev3", () => {
    const vectors = load("2.1.0.dev3");
    const { icp, qry, rpy, exn } = vectors;
    const alice = sender(vectors, 2);

    test("reads the messages", async () => {
      assert.equal(await readKind(qry), "query");
      assert.equal(await readKind(rpy), "reply");
      assert.equal(await readKind(exn), "exchange");
    });

    test("writes the inception of the sender", () => {
      assert.deepEqual(written(alice.messages[0]), icp);
    });

    test("writes the query", () => {
      const { r, q } = qry.sad;
      assert.deepEqual(written(signed(vectors, alice.query({ route: r, query: q, timestamp: timestamp(qry) }))), qry);
    });

    test("writes the reply", () => {
      const { r, a } = rpy.sad;
      assert.deepEqual(written(signed(vectors, alice.reply({ route: r, data: a, timestamp: timestamp(rpy) }))), rpy);
    });

    test("writes the exchange", () => {
      const { ri, p, r, q, a } = exn.sad;
      const pending = alice.exchange({
        route: r,
        recipient: ri,
        prior: p,
        query: q,
        data: a,
        timestamp: timestamp(exn),
      });
      assert.deepEqual(written(signed(vectors, pending)), exn);
    });
  });
});
