import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import test, { after } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  type CollectedReceipts,
  createReceiptor,
  createRequest,
  type MailboxReply,
  readMailbox,
} from "../src/controller/main.ts";
import { generateKeyPair, Identifier, incept, type PendingEvent, SignedMessage, verify } from "../src/core/main.ts";

/** The receiptor and the mailbox reader against witnesses of KERIpy. */

const KLI = join(dirname(fileURLToPath(import.meta.url)), "..", ".venv/bin/kli");
const abortController = new AbortController();

after(() => {
  abortController.abort();
});

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function startKeripyWitness(): Promise<{ aid: string; url: string }> {
  const name = `test_${randomBytes(4).toString("hex")}`;
  const [http, tcp] = [await freePort(), await freePort()];
  const args = ["witness", "start", "--name", name, "--alias", name, "--http", `${http}`, "--tcp", `${tcp}`];
  const child = spawn(KLI, args, { stdio: "ignore" });
  abortController.signal.addEventListener("abort", () => child.kill(), { once: true });

  const url = `http://127.0.0.1:${http}`;
  for (let attempt = 0; attempt < 100; attempt++) {
    const response = await fetch(`${url}/oobi`).catch(() => null);
    const aid = response?.headers.get("Keri-Aid");
    await response?.body?.cancel();
    if (aid) {
      return { aid, url };
    }
    await sleep(200);
  }
  throw new Error("The KERIpy witness did not start");
}

function add(event: PendingEvent, { receipts }: CollectedReceipts): PendingEvent {
  return receipts.reduce((pending, receipt) => pending.attach(receipt), event);
}

/** KERIpy takes what is posted to "/" some time after it has answered */
async function eventually<T>(read: () => Promise<T>, done: (value: T) => boolean): Promise<T> {
  let value = await read();
  for (let attempt = 0; attempt < 50 && !done(value); attempt++) {
    await sleep(100);
    value = await read();
  }
  return value;
}

test("collects receipts from KERIpy witnesses, also from one that a rotation adds", async () => {
  const [wan, wil, wes] = await Promise.all([startKeripyWitness(), startKeripyWitness(), startKeripyWitness()]);
  const witnesses = [wan.aid, wil.aid];
  const receiptor = createReceiptor({
    fetch,
    witnesses: { [wan.aid]: wan.url, [wil.aid]: wil.url, [wes.aid]: wes.url },
  });
  const [first, second, third] = [generateKeyPair(), generateKeyPair(), generateKeyPair()];

  const inception = incept({
    keys: [first.publicKey],
    next: [second.publicKeyDigest],
    witnesses,
    witnessThreshold: 2,
  }).sign(first);
  const incepted = await receiptor.collect(inception);
  assert.deepEqual(incepted.failures, []);
  const alice = Identifier.from(add(inception, incepted));

  const rotation = alice
    .rotate({
      keys: [second.publicKey],
      next: [third.publicKeyDigest],
      witnesses: [...witnesses, wes.aid],
      witnessThreshold: 3,
    })
    .sign(second);
  // The first try can fail for the new witness, which may not have taken the inception yet
  let rotated = rotation;
  for (let attempt = 0; attempt < 5 && !rotated.complete; attempt++) {
    rotated = add(rotated, await receiptor.collect(rotated));
  }
  assert.ok(rotated.complete);

  for (const { url } of [wan, wil, wes]) {
    const found = await eventually(
      async () => {
        const response = await fetch(`${url}/oobi/${alice.id}`);
        return (await verify([response.body ?? ""])).identifiers.get(alice.id);
      },
      (value) => value?.events.at(-1)?.receipts.length === 3,
    );
    assert.equal(found?.state.sequence, 1);
    assert.equal(found?.events[1].receipts.length, 3);
  }
});

test("reads a mailbox of a KERIpy witness", async () => {
  const wan = await startKeripyWitness();
  const key = generateKeyPair();
  const inception = incept({
    keys: [key.publicKey],
    next: [generateKeyPair().publicKeyDigest],
    witnesses: [wan.aid],
  }).sign(key);
  const receiptor = createReceiptor({ fetch, witnesses: { [wan.aid]: wan.url } });
  const alice = Identifier.from(add(inception, await receiptor.collect(inception)));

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
