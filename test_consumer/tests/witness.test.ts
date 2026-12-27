import assert from "node:assert/strict";
import { beforeEach, describe, test } from "node:test";
import { generateKeyPair, Identifier, incept, SignedMessage, verify } from "keri";
import { createReceiptor, createRequest, type Receiptor, readMailbox } from "keri/controller";
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";

const urls = ["https://wan.example.com", "https://wil.example.com", "https://wes.example.com"];

let witnesses: Map<string, Witness>;
let receiptor: Receiptor;

/** The network: each witness at its own URL */
async function fetch(request: Request): Promise<Response> {
  const witness = witnesses.get(new URL(request.url).origin);
  if (!witness) {
    throw new TypeError("Fetch failed");
  }
  return witness.fetch(request);
}

function witnessIds(): string[] {
  return Array.from(witnesses.values(), (witness) => witness.id);
}

async function resolve(oobi: string): Promise<Identifier | undefined> {
  const response = await fetch(new Request(oobi));
  const { identifiers } = await verify(response.body ?? "");
  return identifiers.get(response.headers.get("Keri-Aid") ?? "");
}

describe("keri/witness", () => {
  beforeEach(() => {
    witnesses = new Map(
      urls.map((url) => [
        url,
        new Witness({ privateKey: generateKeyPair().privateKey, url, store: new MemoryStore() }),
      ]),
    );
    receiptor = createReceiptor({
      fetch,
      witnesses: Object.fromEntries(Array.from(witnesses, ([url, { id }]) => [id, url])),
    });
  });

  test("a controller gets receipts, and anyone can get its log from a witness", async () => {
    const [key, next] = [generateKeyPair(), generateKeyPair()];

    let event = incept({
      keys: [key.publicKey],
      next: [next.publicKeyDigest],
      witnesses: witnessIds(),
      witnessThreshold: 2,
    }).sign(key);
    const { receipts, failures } = await receiptor.collect(event);
    for (const receipt of receipts) {
      event = event.attach(receipt);
    }
    const alice = Identifier.from(event);

    assert.deepEqual(failures, []);
    const found = await resolve(`${urls[2]}/oobi/${alice.id}`);
    assert.deepEqual(found?.state, alice.state);
    assert.equal(found?.events[0].receipts.length, 3);
  });

  test("a rotation adds a witness while another is down", async () => {
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const [wan, wil, wes] = witnessIds();

    let inception = incept({
      keys: [key.publicKey],
      next: [next.publicKeyDigest],
      witnesses: [wan, wil],
    }).sign(key);
    for (const receipt of (await receiptor.collect(inception)).receipts) {
      inception = inception.attach(receipt);
    }

    witnesses.delete(urls[0]);
    let rotation = Identifier.from(inception)
      .rotate({ keys: [next.publicKey], next: [], witnesses: [wan, wil, wes], witnessThreshold: 2 })
      .sign(next);
    const { receipts, failures } = await receiptor.collect(rotation);
    for (const receipt of receipts) {
      rotation = rotation.attach(receipt);
    }
    const alice = Identifier.from(rotation);

    assert.deepEqual(failures, [{ witness: wan, reason: "Fetch failed" }]);
    assert.deepEqual((await resolve(`${urls[2]}/oobi/${alice.id}`))?.state, alice.state);
  });

  test("a message waits in the mailbox of its recipient", async () => {
    const key = generateKeyPair();
    const [wan] = witnessIds();
    let event = incept({ keys: [key.publicKey], next: [], witnesses: [wan] }).sign(key);
    for (const receipt of (await receiptor.collect(event)).receipts) {
      event = event.attach(receipt);
    }
    const holder = Identifier.from(event);

    const sender = Identifier.from(incept({ keys: [key.publicKey], next: [] }).sign(key));
    const hello = SignedMessage.from(
      sender.exchange({ route: "/hello", recipient: holder.id, data: { text: "Hello" } }).sign(key),
    );
    const forward = SignedMessage.from(
      sender
        .exchange({
          route: "/fwd",
          query: { pre: holder.id, topic: "credential" },
          embeds: { evt: hello.message },
        })
        .sign(key),
    );
    await fetch(createRequest(urls[0], forward.message));

    const query = SignedMessage.from(
      holder.query({ route: "mbx", query: { src: wan, i: holder.id, topics: { "/credential": 0 } } }).sign(key),
    );
    const response = await fetch(createRequest(urls[0], query.message));
    const [reply] = await Array.fromAsync(readMailbox(response));

    assert.equal(reply.id, 0);
    const { messages } = await verify([reply.message], [sender]);
    assert.deepEqual(messages[0].data, { text: "Hello" });
  });
});
