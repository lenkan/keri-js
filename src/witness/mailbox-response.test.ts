import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { readMailbox } from "../controller/main.ts";
import { generateKeyPair, Identifier, type KeriMessage } from "../core/main.ts";
import { createMailboxResponse } from "./mailbox-response.ts";

function message(): KeriMessage {
  const key = generateKeyPair();
  return Identifier.incept({ keys: [key.publicKey], next: [] }).sign(key).message;
}

describe(basename(import.meta.url), () => {
  test("should write what a controller reads", async () => {
    const replies = [
      { id: 0, topic: "/credential", message: message() },
      { id: 7, topic: "/challenge", message: message() },
    ];

    assert.deepEqual(await Array.fromAsync(readMailbox(createMailboxResponse(replies))), replies);
  });

  test("should have no content when the mailbox is empty", () => {
    const response = createMailboxResponse([]);

    assert.equal(response.status, 204);
    assert.equal(response.body, null);
  });
});
