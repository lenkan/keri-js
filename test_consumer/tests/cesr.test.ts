import assert from "node:assert/strict";
import { test } from "node:test";
import { Decoder, Encoder, Message, parse, VersionString, v2 } from "keri/cesr";

test("round-trips a message through encode and parse", async () => {
  const digest = { code: "E", value: new Uint8Array(32) } as const;
  const message = new Message(
    { v: VersionString.KERI, t: "icp" },
    { attachments: [{ type: "group", name: "SealSourceCouples", items: [{ snu: { code: "M", value: 5n }, digest }] }] },
  );

  const messages = await Array.fromAsync(parse(message.encode()));

  assert.deepEqual(messages, [message]);
});

test("round-trips a group through Encoder and Decoder", () => {
  const digest = { code: "E", value: new Uint8Array(32) } as const;
  const group = {
    type: "group",
    name: "SealSourceCouples",
    items: [{ snu: { code: "M", value: 5n }, digest }],
  } as const;

  const bytes = new Encoder({ table: v2, domain: "binary", genus: false }).encode([group]);

  assert.deepEqual(new Decoder({ table: v2 }).decode(bytes), [group]);
});
