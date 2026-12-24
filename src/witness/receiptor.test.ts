import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import {
  createReceipt,
  generateKeyPair,
  incept,
  type KeyEventLog,
  type KeyPair,
  type PendingEvent,
  verify,
} from "../main.ts";
import { MemoryStore } from "./memory-store.ts";
import { type CollectedReceipts, createReceiptor, type Receiptor } from "./receiptor.ts";
import { Witness } from "./witness.ts";

/** Witnesses behind one `fetch`, that can be taken down */
class Network {
  readonly #witnesses = new Map<string, Witness>();
  readonly down = new Set<string>();
  readonly requests: string[] = [];

  add(): string {
    const witness = new Witness({ privateKey: generateKeyPair().privateKey, store: new MemoryStore() });
    this.#witnesses.set(witness.identifier.toLowerCase(), witness);
    return witness.identifier;
  }

  receiptor(witnesses: string[], timeout?: number): Receiptor {
    return createReceiptor({
      fetch: (request) => this.fetch(request),
      witnesses: Object.fromEntries(witnesses.map((witness) => [witness, `http://${witness}.example/`])),
      timeout,
    });
  }

  async fetch(request: Request): Promise<Response> {
    const { hostname, pathname } = new URL(request.url);
    const witness = this.#witnesses.get(hostname.split(".")[0]);
    if (!witness || this.down.has(witness.identifier)) {
      throw new TypeError("fetch failed");
    }
    this.requests.push(pathname);
    return witness.fetch(request);
  }

  /** What someone who only asks this witness gets */
  async log(witness: string, identifier: string): Promise<KeyEventLog | undefined> {
    const response = await this.fetch(new Request(`http://${witness}.example/oobi/${identifier}`));
    return (await verify([response.body ?? ""])).logs.get(identifier);
  }
}

function inception(witnesses: string[], key: KeyPair, next: KeyPair, witnessThreshold?: number): PendingEvent {
  return incept({ keys: [key.publicKey], next: [next.publicKeyDigest], witnesses, witnessThreshold }).sign(key);
}

function add(event: PendingEvent, { receipts }: CollectedReceipts): PendingEvent {
  return receipts.reduce((pending, receipt) => pending.receipt(receipt), event);
}

describe(basename(import.meta.url), () => {
  test("should collect a receipt from each witness, and give each the others'", async () => {
    const network = new Network();
    const witnesses = [network.add(), network.add(), network.add()];
    const event = inception(witnesses, generateKeyPair(), generateKeyPair(), 3);

    const collected = await network.receiptor(witnesses).collect(event);

    assert.deepEqual(collected.failures, []);
    const log = add(event, collected).commit();
    for (const witness of witnesses) {
      assert.equal((await network.log(witness, log.identifier))?.events[0].receipts.length, 3);
    }
  });

  test("should do nothing for an event without witnesses", async () => {
    const event = inception([], generateKeyPair(), generateKeyPair());

    assert.deepEqual(await new Network().receiptor([]).collect(event), { receipts: [], failures: [] });
  });

  test("should tell which witness failed, and get only its receipt the next time", async () => {
    const network = new Network();
    const witnesses = [network.add(), network.add()];
    const event = inception(witnesses, generateKeyPair(), generateKeyPair(), 2);
    const receiptor = network.receiptor(witnesses);
    network.down.add(witnesses[1]);

    const first = await receiptor.collect(event);
    assert.equal(first.receipts.length, 1);
    assert.deepEqual(first.failures, [{ witness: witnesses[1], reason: "fetch failed" }]);

    network.down.clear();
    const second = await receiptor.collect(add(event, first));
    assert.equal(second.receipts.length, 1);
    assert.deepEqual(second.failures, []);
    assert.ok(add(add(event, first), second).complete);
    assert.ok(await network.log(witnesses[0], event.identifier));
  });

  test("should give the reason of the witness", async () => {
    const network = new Network();
    const witnesses = [network.add()];
    const event = incept({ keys: [generateKeyPair().publicKey], next: [], witnesses });

    const { failures } = await network.receiptor(witnesses).collect(event);

    assert.deepEqual(failures, [{ witness: witnesses[0], reason: "400: Missing controller signatures" }]);
  });

  test("should fail for a witness without a URL", async () => {
    const network = new Network();
    const witnesses = [network.add()];
    const event = inception(witnesses, generateKeyPair(), generateKeyPair());

    const { failures } = await network.receiptor([]).collect(event);

    assert.deepEqual(failures, [{ witness: witnesses[0], reason: "There is no URL for this witness" }]);
  });

  test("should not wait longer than the timeout", async () => {
    const [witness] = [new Network().add()];
    const receiptor = createReceiptor({
      fetch: ({ signal }) =>
        new Promise((_, reject) => {
          // Keeps the process alive, which the timer of the signal does not
          const alive = setTimeout(() => {}, 5000);
          signal.addEventListener("abort", () => {
            clearTimeout(alive);
            reject(signal.reason);
          });
        }),
      witnesses: { [witness]: "http://localhost" },
      timeout: 10,
    });

    const { failures } = await receiptor.collect(inception([witness], generateKeyPair(), generateKeyPair()));

    assert.match(failures[0].reason, /timeout/);
  });

  test("should not return the receipt of another witness", async () => {
    const network = new Network();
    const [one, two] = [network.add(), generateKeyPair({ nonTransferable: true })];
    const event = inception([one, two.publicKey], generateKeyPair(), generateKeyPair());
    const other = await network.receiptor([one]).collect(event);
    const receiptor = createReceiptor({
      fetch: async () => new Response(new Uint8Array(other.receipts[0].raw)),
      witnesses: { [one]: "http://one", [two.publicKey]: "http://two" },
    });

    const { receipts } = await receiptor.collect(event.receipt(createReceipt(event, two)));

    assert.deepEqual(receipts, []);
  });

  test("should send a witness that a rotation adds what came before", async () => {
    const network = new Network();
    const [old, added] = [network.add(), network.add()];
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const receiptor = network.receiptor([old, added]);
    const event = inception([old], key, next);
    const log = add(event, await receiptor.collect(event)).commit();

    const rotation = log
      .rotate({ keys: [next.publicKey], next: [], witnesses: [old, added], witnessThreshold: 2 })
      .sign(next);
    const collected = await receiptor.collect(rotation);

    assert.deepEqual(collected.failures, []);
    assert.ok(add(rotation, collected).complete);
    assert.equal((await network.log(added, log.identifier))?.state.sequence, 1);
  });

  test("should send a witness that was down what it missed, and nothing to one that was not", async () => {
    const network = new Network();
    const witnesses = [network.add(), network.add(), network.add()];
    const key = generateKeyPair();
    const receiptor = network.receiptor(witnesses);
    const event = inception(witnesses, key, generateKeyPair(), 2);
    let log = add(event, await receiptor.collect(event)).commit();

    network.down.add(witnesses[2]);
    const missed = log.interact({ anchors: [] }).sign(key);
    log = add(missed, await receiptor.collect(missed)).commit();
    network.down.clear();
    network.requests.length = 0;
    const interaction = log.interact({ anchors: [] }).sign(key);
    const { receipts, failures } = await receiptor.collect(interaction);

    assert.deepEqual(failures, []);
    assert.equal(receipts.length, 3);
    assert.equal(network.requests.filter((path) => path === "/receipts").length, 4);
    assert.equal((await network.log(witnesses[2], log.identifier))?.state.sequence, 2);
  });
});
