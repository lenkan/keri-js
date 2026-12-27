import assert from "node:assert/strict";
import test, { after } from "node:test";
import { createReceiptor, createRequest, type MailboxReply, readMailbox } from "../src/controller/main.ts";
import { generateKeyPair, Identifier, SignedMessage } from "../src/core/main.ts";
import { startKeripyWitness } from "./utils.ts";

/** The mailbox reader against a witness of KERIpy. */

const abortController = new AbortController();
const { signal } = abortController;

after(() => {
  abortController.abort();
});

test("reads a mailbox of a KERIpy witness", async () => {
  const wan = await startKeripyWitness({ signal });
  const key = generateKeyPair();
  const inception = Identifier.incept({
    keys: [key.publicKey],
    next: [generateKeyPair().publicKeyDigest],
    witnesses: [wan.aid],
  }).sign(key);
  const receiptor = createReceiptor({ fetch, witnesses: { [wan.aid]: wan.url } });
  const { receipts } = await receiptor.collect(inception);
  const alice = Identifier.from(inception.attach(...receipts));

  const hello = SignedMessage.from(
    alice.exchange({ route: "/challenge/response", recipient: alice.id, data: { words: ["hello"] } }).sign(key),
  );
  const forward = SignedMessage.from(
    alice
      .exchange({
        route: "/fwd",
        query: { pre: alice.id, topic: "challenge" },
        embeds: { evt: hello.message },
      })
      .sign(key),
  );
  const query = SignedMessage.from(
    alice.query({ route: "mbx", query: { i: alice.id, src: wan.aid, topics: { "/challenge": 0 } } }).sign(key),
  );
  await fetch(createRequest(wan.url, forward.message));

  // KERIpy leaves the response open
  let reply: MailboxReply | undefined;
  for await (const received of readMailbox(await fetch(createRequest(wan.url, query.message)))) {
    reply = received;
    break;
  }

  assert.equal(reply?.id, 0);
  assert.equal(reply?.topic, "/challenge");
  assert.ok(reply?.message.kind === "exchange");
  assert.equal(reply.message.body.d, (hello.message.body as { d: string }).d);
});
