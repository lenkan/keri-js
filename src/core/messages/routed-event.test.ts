import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { indexedSig, readAll } from "../../../test_utils/samples.ts";
import { createExchange } from "./routed-event.ts";

const identifier = "EFAWQA1ktXrt5BFptVJrx6zKT8n6UIqU1XDP0tSB6yUS";
const sender = { id: identifier, version: 1 } as const;

describe(basename(import.meta.url), () => {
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

    assert.throws(() => createExchange({ id: identifier, version: 2 }, { route: "/fwd", embeds }), /not supported yet/);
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
