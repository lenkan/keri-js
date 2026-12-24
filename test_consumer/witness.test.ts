import assert from "node:assert/strict";
import { beforeEach, describe, test } from "node:test";
import { generateKeyPair, incept, type KeyEventLog, verify } from "keri";
import { createReceiptor, createRequest, MemoryStore, type Receiptor, readMailbox, Witness } from "keri/witness";

const urls = ["https://wan.example.com", "https://wil.example.com", "https://wes.example.com"];

let witnesses: Map<string, Witness>;
let receiptor: Receiptor;

/** The network: each witness at its own URL */
async function fetch(request: Request): Promise<Response> {
  const witness = witnesses.get(new URL(request.url).origin);
  if (!witness) {
    throw new TypeError("fetch failed");
  }
  return witness.fetch(request);
}

function identifiers(): string[] {
  return Array.from(witnesses.values(), (witness) => witness.identifier);
}

async function resolve(oobi: string): Promise<KeyEventLog | undefined> {
  const response = await fetch(new Request(oobi));
  const { logs } = await verify([response.body ?? ""]);
  return logs.get(response.headers.get("Keri-Aid") ?? "");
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
      witnesses: Object.fromEntries(Array.from(witnesses, ([url, { identifier }]) => [identifier, url])),
    });
  });

  test("a controller gets receipts, and anyone can get its log from a witness", async () => {
    const [key, next] = [generateKeyPair(), generateKeyPair()];

    let event = incept({
      keys: [key.publicKey],
      next: [next.publicKeyDigest],
      witnesses: identifiers(),
      witnessThreshold: 2,
    }).sign(key);
    const { receipts, failures } = await receiptor.collect(event);
    for (const receipt of receipts) {
      event = event.receipt(receipt);
    }
    const log = event.commit();

    assert.deepEqual(failures, []);
    const found = await resolve(`${urls[2]}/oobi/${log.identifier}`);
    assert.deepEqual(found?.state, log.state);
    assert.equal(found?.events[0].receipts.length, 3);
  });

  test("a rotation adds a witness while another is down", async () => {
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const [wan, wil, wes] = identifiers();

    let inception = incept({
      keys: [key.publicKey],
      next: [next.publicKeyDigest],
      witnesses: [wan, wil],
    }).sign(key);
    for (const receipt of (await receiptor.collect(inception)).receipts) {
      inception = inception.receipt(receipt);
    }

    witnesses.delete(urls[0]);
    let rotation = inception
      .commit()
      .rotate({ keys: [next.publicKey], next: [], witnesses: [wan, wil, wes], witnessThreshold: 2 })
      .sign(next);
    const { receipts, failures } = await receiptor.collect(rotation);
    for (const receipt of receipts) {
      rotation = rotation.receipt(receipt);
    }
    const log = rotation.commit();

    assert.deepEqual(failures, [{ witness: wan, reason: "fetch failed" }]);
    assert.deepEqual((await resolve(`${urls[2]}/oobi/${log.identifier}`))?.state, log.state);
  });

  test("a message waits in the mailbox of its recipient", async () => {
    const key = generateKeyPair();
    const [wan] = identifiers();
    let event = incept({ keys: [key.publicKey], next: [], witnesses: [wan] }).sign(key);
    for (const receipt of (await receiptor.collect(event)).receipts) {
      event = event.receipt(receipt);
    }
    const holder = event.commit();

    const sender = incept({ keys: [key.publicKey], next: [] })
      .sign(key)
      .commit();
    const hello = sender
      .exchange({ route: "/hello", recipient: holder.identifier, data: { text: "Hello" } })
      .sign(key)
      .commit();
    const forward = sender
      .exchange({
        route: "/fwd",
        query: { pre: holder.identifier, topic: "credential" },
        embeds: { evt: hello.message },
      })
      .sign(key)
      .commit();
    await fetch(createRequest(urls[0], forward.message));

    const query = holder
      .query({ route: "mbx", query: { src: wan, i: holder.identifier, topics: { "/credential": 0 } } })
      .sign(key)
      .commit();
    const response = await fetch(createRequest(urls[0], query.message));
    const [reply] = await Array.fromAsync(readMailbox(response));

    assert.equal(reply.id, 0);
    const { messages } = await verify([sender, reply.message]);
    assert.deepEqual(messages[0].data, { text: "Hello" });
  });
});
