import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { decodeUtf8, encodeUtf8 } from "../cesr/main.ts";
import { encode, generateKeyPair, incept, type KeriMessage } from "../main.ts";
import { createMailboxResponse, readMailbox } from "./sse.ts";

function message(): KeriMessage {
  const key = generateKeyPair();
  return incept({ keys: [key.publicKey], next: [] }).sign(key).message;
}

function streamOf(text: string, size: number): ReadableStream<Uint8Array> {
  const bytes = encodeUtf8(text);
  return new ReadableStream({
    start(controller) {
      for (let at = 0; at < bytes.length; at += size) {
        controller.enqueue(bytes.slice(at, at + size));
      }
      controller.close();
    },
  });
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

    const replies = await Array.fromAsync(readMailbox(new Response(streamOf(text, 7))));

    assert.deepEqual(replies, [{ id: 3, topic: "/reply", message: sent }]);
  });

  test("should throw the reason of the witness", async () => {
    const response = Response.json({ error: "Malformed message" }, { status: 400 });

    await assert.rejects(() => Array.fromAsync(readMailbox(response)), /400: Malformed message/);
  });
});
