import assert from "node:assert/strict";
import { basename } from "node:path";
import { ReadableStream } from "node:stream/web";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { decodeUtf8, encodeUtf8 } from "../cesr/main.ts";
import { encode, generateKeyPair, incept, type KeriMessage } from "../core/main.ts";
import { createMailboxResponse, readMailbox } from "./sse.ts";

function message(): KeriMessage {
  const key = generateKeyPair();
  return incept({ keys: [key.publicKey], next: [] }).sign(key).message;
}

describe(basename(import.meta.url), () => {
  test("should read what a witness writes", async () => {
    const replies = [
      { id: 0, topic: "/credential", message: message() },
      { id: 7, topic: "/challenge", message: message() },
    ];

    assert.deepEqual(await Array.fromAsync(readMailbox(createMailboxResponse(replies))), replies);
  });

  test("should read nothing from an empty mailbox", async () => {
    assert.deepEqual(await Array.fromAsync(readMailbox(createMailboxResponse([]))), []);
  });

  test("should read what KERIpy writes, in any chunks", async () => {
    const sent = message();
    const text = `retry: 5000\n\nid: 3\nevent: /reply\nretry: 5000\ndata: ${decodeUtf8(encode([sent]))}\n\n`;

    const stream = ReadableStream.from(chunk(encodeUtf8(text), 7)) as BodyInit;
    const replies = await Array.fromAsync(readMailbox(new Response(stream)));

    assert.deepEqual(replies, [{ id: 3, topic: "/reply", message: sent }]);
  });

  test("should throw the reason of the witness", async () => {
    const response = Response.json({ error: "Malformed message" }, { status: 400 });

    await assert.rejects(() => Array.fromAsync(readMailbox(response)), /400: Malformed message/);
  });
});
