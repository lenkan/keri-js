import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { createReceipt, generateKeyPair, Identifier, type KeyPair, type PendingEvent, verify } from "../core/main.ts";
import { MemoryStore } from "../store/main.ts";
import { Witness } from "../witness/main.ts";
import { type CollectedReceipts, createReceiptor, type Receiptor } from "./receiptor.ts";

/** Witnesses behind one `fetch`, that can be taken down */
class Network {
  readonly #witnesses = new Map<string, Witness>();
  readonly down = new Set<string>();
  readonly requests: string[] = [];

  add(): string {
    const witness = new Witness({ privateKey: generateKeyPair().privateKey, store: new MemoryStore() });
    this.#witnesses.set(witness.id.toLowerCase(), witness);
    return witness.id;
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
    if (!witness || this.down.has(witness.id)) {
      throw new TypeError("Fetch failed");
    }
    this.requests.push(pathname);
    return witness.fetch(request);
  }

  /** What someone who only asks this witness gets */
  async resolve(witness: string, id: string): Promise<Identifier | undefined> {
    const response = await this.fetch(new Request(`http://${witness}.example/oobi/${id}`));
    return (await verify(response.body ?? "")).identifiers.get(id);
  }
}

function inception(witnesses: string[], key: KeyPair, next: KeyPair, witnessThreshold?: number): PendingEvent {
  return Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest], witnesses, witnessThreshold }).sign(
    key,
  );
}

function add(event: PendingEvent, { receipts }: CollectedReceipts): PendingEvent {
  return receipts.reduce((pending, receipt) => pending.attach(receipt), event);
}

describe(basename(import.meta.url), () => {
  test("should collect a receipt from each witness, and give each the others'", async () => {
    const network = new Network();
    const witnesses = [network.add(), network.add(), network.add()];
    const event = inception(witnesses, generateKeyPair(), generateKeyPair(), 3);

    const collected = await network.receiptor(witnesses).collect(event);

    assert.deepEqual(collected.failures, []);
    const alice = Identifier.from(add(event, collected));
    for (const witness of witnesses) {
      assert.equal((await network.resolve(witness, alice.id))?.events[0].receipts.length, 3);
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
    assert.deepEqual(first.failures, [{ witness: witnesses[1], reason: "Fetch failed" }]);

    network.down.clear();
    const second = await receiptor.collect(add(event, first));
    assert.equal(second.receipts.length, 1);
    assert.deepEqual(second.failures, []);
    assert.ok(add(add(event, first), second).complete);
    assert.ok(await network.resolve(witnesses[0], event.id));
  });

  test("should give the reason of the witness", async () => {
    const network = new Network();
    const witnesses = [network.add()];
    const event = Identifier.incept({ keys: [generateKeyPair().publicKey], next: [], witnesses });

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

    const { receipts } = await receiptor.collect(event.attach(createReceipt(event, two)));

    assert.deepEqual(receipts, []);
  });

  test("should send a witness that a rotation adds what came before", async () => {
    const network = new Network();
    const [old, added] = [network.add(), network.add()];
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const receiptor = network.receiptor([old, added]);
    const event = inception([old], key, next);
    const alice = Identifier.from(add(event, await receiptor.collect(event)));

    const rotation = alice
      .rotate({ keys: [next.publicKey], next: [], witnesses: [old, added], witnessThreshold: 2 })
      .sign(next);
    const collected = await receiptor.collect(rotation);

    assert.deepEqual(collected.failures, []);
    assert.ok(add(rotation, collected).complete);
    assert.equal((await network.resolve(added, alice.id))?.state.sequence, 1);
  });

  test("should get a receipt from each of two witnesses at one URL", async () => {
    const network = new Network();
    const [old, added] = [network.add(), network.add()];
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const receiptor = createReceiptor({
      // The host only has the header to tell them apart by
      fetch: (request) => {
        const { pathname } = new URL(request.url);
        const destination = request.headers.get("CESR-DESTINATION");
        return network.fetch(new Request(`http://${destination}.example${pathname}`, request));
      },
      witnesses: { [old]: "http://shared.example", [added]: "http://shared.example" },
    });
    const event = inception([old], key, next);
    const alice = Identifier.from(add(event, await receiptor.collect(event)));

    const rotation = alice
      .rotate({ keys: [next.publicKey], next: [], witnesses: [old, added], witnessThreshold: 2 })
      .sign(next);
    const collected = await receiptor.collect(rotation);

    assert.deepEqual(collected.failures, []);
    assert.ok(add(rotation, collected).complete);
    assert.equal((await network.resolve(old, alice.id))?.events[1].receipts.length, 2);
    assert.equal((await network.resolve(added, alice.id))?.events[1].receipts.length, 2);
  });

  test("should send a witness that was down what it missed, and nothing to one that was not", async () => {
    const network = new Network();
    const witnesses = [network.add(), network.add(), network.add()];
    const key = generateKeyPair();
    const receiptor = network.receiptor(witnesses);
    const event = inception(witnesses, key, generateKeyPair(), 2);
    let alice = Identifier.from(add(event, await receiptor.collect(event)));

    network.down.add(witnesses[2]);
    const missed = alice.interact([]).sign(key);
    alice = Identifier.from(add(missed, await receiptor.collect(missed)));
    network.down.clear();
    network.requests.length = 0;
    const interaction = alice.interact([]).sign(key);
    const { receipts, failures } = await receiptor.collect(interaction);

    assert.deepEqual(failures, []);
    assert.equal(receipts.length, 3);
    assert.equal(network.requests.filter((path) => path === "/receipts").length, 4);
    assert.equal((await network.resolve(witnesses[2], alice.id))?.state.sequence, 2);
  });
});
