import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8 } from "../src/cesr/main.ts";
import { parse } from "../src/main.ts";
// The sender of these has no seeds, so they are made with the constructors that the logs use.
import { exchange, exchangeV2, query, queryV2, reply, replyV2 } from "../src/routed-events/main.ts";

interface Vector {
  // biome-ignore lint/suspicious/noExplicitAny: whatever KERIpy wrote
  sad: any;
  raw: string;
}

function load(keripy: string): Record<"qry" | "rpy" | "exn", Vector> {
  return JSON.parse(readFileSync(new URL(`../fixtures/routed-events/keri-${keripy}.json`, import.meta.url), "utf8"));
}

async function kindOf({ raw }: Vector): Promise<string> {
  const [message] = await Array.fromAsync(parse(raw));
  return message.kind;
}

describe(basename(import.meta.url), () => {
  describe("keripy 1.3.6", () => {
    const { qry, rpy, exn } = load("1.3.6");

    test("reads the messages", async () => {
      assert.equal(await kindOf(qry), "routed");
      assert.equal(await kindOf(rpy), "routed");
      assert.equal(await kindOf(exn), "routed");
    });

    test("writes the query", () => {
      const { dt, r, rr, q } = qry.sad;
      assert.equal(decodeUtf8(query({ dt, r, rr, q }).raw), qry.raw);
    });

    test("writes the reply", () => {
      const { dt, r, a } = rpy.sad;
      assert.equal(decodeUtf8(reply({ dt, r, a }).raw), rpy.raw);
    });

    test("writes the exchange", () => {
      const { i, rp, p, dt, r, q, a } = exn.sad;
      const message = exchange({
        sender: i,
        recipient: rp,
        p,
        timestamp: dt,
        route: r,
        query: q,
        anchor: a,
      });
      assert.equal(decodeUtf8(message.raw), exn.raw);
    });
  });

  describe("keripy 2.1.0.dev3", () => {
    const { qry, rpy, exn } = load("2.1.0.dev3");

    test("reads the messages", async () => {
      assert.equal(await kindOf(qry), "routed");
      assert.equal(await kindOf(rpy), "routed");
      assert.equal(await kindOf(exn), "routed");
    });

    test("writes the query", () => {
      const { i, dt, r, rr, q } = qry.sad;
      assert.equal(decodeUtf8(queryV2(i, { dt, r, rr, q }).raw), qry.raw);
    });

    test("writes the reply", () => {
      const { i, dt, r, a } = rpy.sad;
      assert.equal(decodeUtf8(replyV2(i, { dt, r, a }).raw), rpy.raw);
    });

    test("writes the exchange", () => {
      const { i, ri, x, p, dt, r, q, a } = exn.sad;
      const message = exchangeV2({
        sender: i,
        recipient: ri,
        exchange: x,
        p,
        timestamp: dt,
        route: r,
        query: q,
        anchor: a,
      });
      assert.equal(decodeUtf8(message.raw), exn.raw);
    });
  });
});
