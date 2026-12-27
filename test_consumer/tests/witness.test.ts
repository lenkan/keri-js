import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair, Identifier, SignedMessage, verify } from "keri";
import { createReceiptor, createRequest, readMailbox } from "keri/controller";
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";

const url = "https://wan.example.com";

test("a message waits in the mailbox of its recipient", async () => {
  const witness = new Witness({ privateKey: generateKeyPair().privateKey, url, store: new MemoryStore() });
  const receiptor = createReceiptor({ fetch: witness.fetch, witnesses: { [witness.id]: url } });
  const key = generateKeyPair();

  let event = Identifier.incept({ keys: [key.publicKey], next: [], witnesses: [witness.id] }).sign(key);
  for (const receipt of (await receiptor.collect(event)).receipts) {
    event = event.attach(receipt);
  }
  const holder = Identifier.from(event);
  const sender = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [] }).sign(key));

  const hello = SignedMessage.from(
    sender.exchange({ route: "/hello", recipient: holder.id, data: { text: "Hello" } }).sign(key),
  );
  const forward = SignedMessage.from(
    sender
      .exchange({ route: "/fwd", query: { pre: holder.id, topic: "credential" }, embeds: { evt: hello.message } })
      .sign(key),
  );
  await witness.fetch(createRequest(url, forward.message));

  const query = SignedMessage.from(
    holder.query({ route: "mbx", query: { src: witness.id, i: holder.id, topics: { "/credential": 0 } } }).sign(key),
  );
  const response = await witness.fetch(createRequest(url, query.message));
  const [reply] = await Array.fromAsync(readMailbox(response));

  assert.equal(reply.id, 0);
  const { messages } = await verify([reply.message], [sender]);
  assert.deepEqual(messages[0].data, { text: "Hello" });
});
