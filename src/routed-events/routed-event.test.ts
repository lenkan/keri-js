import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { encodeText, Indexer } from "../cesr/main.ts";
import { parseAll } from "../events/main.ts";
import { exchange, query, reply } from "./routed-event.ts";

describe(basename(import.meta.url), () => {
  test("should carry a wire timestamp through to the event", () => {
    const dt = "2025-04-17T21:53:17.019676+00:00";

    for (const event of [
      query({ q: {}, dt }),
      reply({ r: "/end/role/add", a: {}, dt }),
      exchange({ sender: "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS", route: "/ipex/grant", timestamp: dt }),
    ]) {
      assert.equal(event.body.dt, dt);
    }
  });

  test("should create exchange event", () => {
    const event = exchange({
      sender: "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS",
      route: "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS",
      timestamp: new Date(),
    });

    assert.partialDeepStrictEqual(event.body, { t: "exn" });
    assert.deepStrictEqual(event.body.e, {});
  });

  test("should create exchange event with embedded message", () => {
    const sender = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
    const event = exchange({
      sender,
      route: "/fwd",
      embeds: {
        foo: exchange({
          sender,
          route: "/embedded",
        }),
      },
    });

    assert.partialDeepStrictEqual(event.body, {
      i: sender,
      r: "/fwd",
      e: {
        foo: {
          i: sender,
          r: "/embedded",
          e: {},
        },
      },
    });
  });

  test("should keep the embedded messages, with what they carry", () => {
    const sender = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
    const sigs = [encodeText(Indexer.crypto.ed25519_sig(randomBytes(64), 0))];
    const embedded = { ...exchange({ sender, route: "/embedded" }), signatures: sigs };

    const event = exchange({ sender, route: "/fwd", embeds: { foo: embedded } });

    assert.partialDeepStrictEqual(event.body, {
      r: "/fwd",
      e: {
        foo: {
          i: sender,
          r: "/embedded",
          e: {},
        },
      },
    });
    assert.deepEqual(Object.keys(event.embeds), ["foo"]);
    assert.equal(event.embeds.foo, embedded);
  });

  test("should embed the body of the message, so that it reads back the same", () => {
    const sender = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
    const embedded = exchange({ sender, route: "/embedded" });
    const event = exchange({ sender, route: "/fwd", embeds: { foo: embedded } });

    const [read] = parseAll(event.raw);

    assert.ok(read.kind === "routed");
    assert.deepEqual(read.embeds.foo.raw, embedded.raw);
  });
});
