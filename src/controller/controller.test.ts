import assert from "node:assert/strict";
import { basename } from "node:path";
import { beforeEach, describe, test } from "node:test";
import { decodeUtf8 } from "../cesr/main.ts";
import { digest, encode, generateKeyPair, Identifier, SignedMessage } from "../core/main.ts";
import { MemoryStore } from "../store/main.ts";
import { Witness } from "../witness/main.ts";
import { Controller } from "./controller.ts";
import { MemoryKeystore } from "./memory-keystore.ts";

const urls = ["https://wan.example.com", "https://wil.example.com", "https://wes.example.com"];
const [wan, wil, wes] = urls;

let witnesses: Map<string, Witness>;
/** What is served at other URLs */
let pages: Map<string, () => Response>;
let down: Set<string>;
let requests: string[];
let store: MemoryStore;
let keystore: MemoryKeystore;
let controller: Controller;

async function fetch(request: Request): Promise<Response> {
  const { origin } = new URL(request.url);
  requests.push(request.url);
  const page = pages.get(request.url);
  if (page) {
    return page();
  }
  const witness = witnesses.get(origin);
  if (!witness || down.has(origin)) {
    throw new TypeError("Fetch failed");
  }
  return witness.fetch(request);
}

function createController(): Controller {
  return new Controller({ keystore: new MemoryKeystore(), store: new MemoryStore(), fetch });
}

async function introduceWitnesses(to: Controller): Promise<string[]> {
  const introduced = await Promise.all(Array.from(witnesses.values(), ({ oobi }) => to.introduce(oobi as string)));
  return introduced.map(({ id }) => id);
}

function serve(url: string, ...items: Parameters<typeof encode>[0][number][]): string {
  pages.set(url, () => new Response(decodeUtf8(encode(items))));
  return url;
}

describe(basename(import.meta.url), () => {
  beforeEach(() => {
    witnesses = new Map(
      urls.map((url) => [
        url,
        new Witness({ privateKey: generateKeyPair().privateKey, url, store: new MemoryStore() }),
      ]),
    );
    pages = new Map();
    down = new Set();
    requests = [];
    store = new MemoryStore();
    keystore = new MemoryKeystore();
    controller = new Controller({ keystore, store, fetch });
  });

  test("should incept, and load it in another process", async () => {
    const event = await controller.incept();

    const alice = await new Controller({ keystore, store, fetch }).load(event.id);

    assert.ok(event.complete);
    assert.deepEqual(alice.state, event.state);
    assert.equal(alice.state.next.length, 1);
  });

  test("should incept an identifier that cannot rotate", async () => {
    const { id, state } = await controller.incept({ nonTransferable: true });

    assert.deepEqual(state.keys, [id]);
    await assert.rejects(() => controller.rotate(id));
  });

  test("should rotate to the key that it committed to", async () => {
    const inception = await controller.incept();

    await controller.rotate(inception.id);
    const rotation = await controller.rotate(inception.id);

    const alice = await controller.load(inception.id);
    assert.ok(rotation.complete);
    assert.equal(alice.state.sequence, 2);
    assert.equal(digest(alice.events[1].state.keys[0]), inception.state.next[0]);
  });

  test("should anchor seals", async () => {
    const { id } = await controller.incept();
    const seal = { kind: "digest", digest: digest("document") } as const;

    await controller.interact({ id, anchors: [seal] });

    assert.deepEqual((await controller.load(id)).events[1].anchors, [seal]);
  });

  test("should not rotate without the next key", async () => {
    const { id } = await controller.incept();
    const other = new Controller({ keystore: new MemoryKeystore(), store, fetch });

    await assert.rejects(() => other.rotate(id), /does not have the next key/);
  });

  test("should store nothing when it does not have the key", async () => {
    const { id } = await controller.incept();
    const other = new Controller({ keystore: new MemoryKeystore(), store, fetch });

    await assert.rejects(() => other.interact({ id, anchors: [] }), /The keystore does not have D/);

    assert.equal(await controller.loadPending(id), null);
  });

  test("should make only one of two events at once", async () => {
    const { id } = await controller.incept();
    const other = new Controller({ keystore, store, fetch });

    const results = await Promise.allSettled([
      controller.interact({ id, anchors: [{ kind: "digest", digest: digest("one") }] }),
      other.interact({ id, anchors: [{ kind: "digest", digest: digest("two") }] }),
    ]);

    assert.deepEqual(results.map(({ status }) => status).toSorted(), ["fulfilled", "rejected"]);
    assert.equal((await controller.load(id)).state.sequence, 1);
  });

  test("should throw for an identifier that it does not know", async () => {
    await assert.rejects(() => controller.load("E_unknown"), /There is no log of E_unknown/);
  });

  test("should have a pending event until it is receipted", async () => {
    const ids = await introduceWitnesses(controller);
    requests = [];

    const { id } = await controller.incept({ witnesses: ids });

    assert.deepEqual(requests, []);
    assert.deepEqual((await controller.loadPending(id))?.missing.receipts, ids);
    await assert.rejects(() => controller.load(id), /is not complete/);
    await assert.rejects(() => controller.rotate(id), /is not complete/);

    const { event, failures } = await controller.receipt(id);

    assert.deepEqual(failures, []);
    assert.ok(event.complete);
    assert.equal(await controller.loadPending(id), null);
    assert.equal((await controller.load(id)).events[0].receipts.length, 3);
  });

  test("should let no event follow one that is not receipted", async () => {
    const ids = await introduceWitnesses(controller);
    const { id } = await controller.incept({ witnesses: ids });
    await controller.receipt(id);
    await controller.interact({ id, anchors: [] });

    await assert.rejects(() => controller.interact({ id, anchors: [] }), /Event 1 of E\S+ is not complete/);

    assert.equal((await controller.load(id)).state.sequence, 0);
  });

  test("should keep the receipts it got when it retries", async () => {
    const ids = await introduceWitnesses(controller);
    const { id } = await controller.incept({ witnesses: ids });
    down.add(wan);

    const first = await controller.receipt(id);
    down = new Set([wil, wes]);
    const second = await controller.receipt(id);

    assert.deepEqual(first.event.missing.receipts, [ids[0]]);
    assert.deepEqual(first.failures, [{ witness: ids[0], reason: "Fetch failed" }]);
    assert.ok(second.event.complete);
  });

  test("should get the receipts that are left of a complete event", async () => {
    const ids = await introduceWitnesses(controller);
    const { id } = await controller.incept({ witnesses: ids, witnessThreshold: 2 });
    down.add(wan);
    await controller.receipt(id);
    assert.equal((await controller.load(id)).events[0].receipts.length, 2);

    down.clear();
    await controller.receipt(id);

    assert.equal((await controller.load(id)).events[0].receipts.length, 3);
  });

  test("should say which witness was not introduced", async () => {
    const { id: witness } = witnesses.get(wan) as Witness;
    const { id } = await controller.incept({ witnesses: [witness] });

    const { failures } = await controller.receipt(id);

    assert.deepEqual(failures, [{ witness, reason: "There is no URL for this witness" }]);
  });

  test("should wait for the anchor of a delegator", async () => {
    const other = createController();
    const { id: company } = await other.incept();
    const inception = await controller.incept({ delegator: company });
    assert.equal(inception.missing.anchor, company);

    await other.interact({ id: company, anchors: [inception.seal] });
    const event = await controller.anchor({ id: inception.id, delegator: await other.load(company) });

    assert.ok(event.complete);
    assert.equal((await controller.load(inception.id)).id, inception.id);
  });

  test("should throw when the delegator has not anchored the event", async () => {
    const other = createController();
    const { id: company } = await other.incept();
    const { id } = await controller.incept({ delegator: company });

    const delegator = await other.load(company);

    await assert.rejects(() => controller.anchor({ id, delegator }), /has not anchored/);
  });

  test("should find the anchor of a delegator that is introduced again", async () => {
    const other = createController();
    const { id: company } = await other.incept();
    const oobi = `https://company.example.com/oobi/${company}`;
    await controller.introduce(serve(oobi, await other.load(company)));
    const inception = await controller.incept({ delegator: company });

    await other.interact({ id: company, anchors: [inception.seal] });
    await controller.introduce(serve(oobi, await other.load(company)));

    assert.equal(await controller.loadPending(inception.id), null);
  });

  test("should delegate to an identifier of the same controller", async () => {
    const { id: company } = await controller.incept();
    const { id, seal } = await controller.incept({ delegator: company });
    await controller.interact({ id: company, anchors: [seal] });
    assert.ok(await controller.load(id));

    const rotation = await controller.rotate(id);
    assert.equal(rotation.missing.anchor, company);
    await controller.interact({ id: company, anchors: [rotation.seal] });

    assert.equal((await controller.load(id)).state.sequence, 1);
  });

  test("should get receipts for a delegated identifier", async () => {
    const ids = await introduceWitnesses(controller);
    const { id: company } = await controller.incept();
    const { id, seal } = await controller.incept({ delegator: company, witnesses: ids });
    await controller.interact({ id: company, anchors: [seal] });

    const { event, failures } = await controller.receipt(id);

    assert.deepEqual(failures, []);
    assert.ok(event.complete);
  });

  test("should sign a message", async () => {
    const { id } = await controller.incept();
    const alice = await controller.load(id);

    const message = await controller.sign(alice.exchange({ route: "/hello", data: { text: "Hello" } }));

    assert.ok(message instanceof SignedMessage);
    assert.equal(message.sender, id);
  });

  test("should not sign a message without the key", async () => {
    const { id } = await controller.incept();
    const alice = await controller.load(id);

    await assert.rejects(() => createController().sign(alice.exchange({ route: "/hello" })), /needs a signature/);
  });

  test("should store the log of someone who is introduced", async () => {
    const other = createController();
    const { id } = await other.incept();
    const bob = await other.load(id);

    const introduced = await controller.introduce(serve(`https://bob.example.com/oobi/${id}`, bob));

    assert.deepEqual(introduced.state, bob.state);
    assert.deepEqual((await controller.load(id)).state, bob.state);
  });

  test("should call fetch without an object, as a browser requires", async () => {
    let called: unknown = "nothing";
    function browserFetch(this: unknown, request: Request): Promise<Response> {
      called = this;
      return fetch(request);
    }
    const other = new Controller({ keystore, store, fetch: browserFetch });

    await other.introduce((witnesses.get(wan) as Witness).oobi as string);

    assert.equal(called, undefined);
  });

  test("should keep what it has of someone when an older log is introduced", async () => {
    const other = createController();
    const { id } = await other.incept();
    const old = await other.load(id);
    await other.interact({ id, anchors: [] });
    const oobi = `https://bob.example.com/oobi/${id}`;
    await controller.introduce(serve(oobi, await other.load(id)));

    const introduced = await controller.introduce(serve(oobi, old));

    assert.equal(introduced.state.sequence, 1);
  });

  test("should not take a log that disagrees with the first one", async () => {
    const [key, next] = [generateKeyPair(), generateKeyPair()];
    const inception = Identifier.incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key);
    const [one, two] = [Identifier.from(inception), Identifier.from(inception)];
    one.commit(one.interact([{ kind: "digest", digest: digest("one") }]).sign(key));
    two.commit(two.interact([{ kind: "digest", digest: digest("two") }]).sign(key));
    const oobi = `https://bob.example.com/oobi/${one.id}`;
    await controller.introduce(serve(oobi, one));

    await assert.rejects(() => controller.introduce(serve(oobi, two)), /disagrees with the one that is stored/);

    assert.equal((await controller.load(one.id)).state.digest, one.state.digest);
  });

  test("should not take the log of another than the OOBI names", async () => {
    const other = createController();
    const { id: bob } = await other.incept();
    const { id: eve } = await other.incept();
    const oobi = serve(`https://bob.example.com/oobi/${bob}`, await other.load(eve));

    await assert.rejects(() => controller.introduce(oobi), /There is no complete log of E/);

    await assert.rejects(() => controller.load(eve), /There is no log of/);
  });

  test("should throw why an introduction was refused", async () => {
    const oobi = "https://bob.example.com/oobi";
    pages.set(oobi, () => Response.json({ error: "Nobody here" }, { status: 404 }));

    await assert.rejects(() => controller.introduce(oobi), /404: Nobody here/);
  });

  test("should use the latest location of a witness, whichever comes last", async () => {
    const key = generateKeyPair({ nonTransferable: true });
    const witness = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [] }).sign(key));
    function locate(url: string, timestamp: Date): SignedMessage {
      const data = { eid: witness.id, scheme: "https", url };
      return SignedMessage.from(witness.reply({ route: "/loc/scheme", data, timestamp }).sign(key));
    }
    const oobi = `https://witness.example.com/oobi/${witness.id}`;
    const { id } = await controller.incept({ witnesses: [witness.id] });

    await controller.introduce(serve(oobi, witness, locate("https://new.example.com", new Date("2026-02-01"))));
    await controller.introduce(serve(oobi, witness, locate("https://old.example.com", new Date("2026-01-01"))));
    requests = [];
    await controller.receipt(id);

    assert.deepEqual(requests, ["https://new.example.com/receipts"]);
  });

  test("should not take the location of a witness from someone else", async () => {
    const [wanId] = await introduceWitnesses(controller);
    const key = generateKeyPair({ nonTransferable: true });
    const eve = Identifier.from(Identifier.incept({ keys: [key.publicKey], next: [] }).sign(key));
    const location = SignedMessage.from(
      eve
        .reply({ route: "/loc/scheme", data: { eid: wanId, scheme: "https", url: "https://eve.example.com" } })
        .sign(key),
    );
    await controller.introduce(serve(`https://eve.example.com/oobi/${eve.id}`, eve, location));

    const { id } = await controller.incept({ witnesses: [wanId] });
    const { event } = await controller.receipt(id);

    assert.ok(event.complete);
  });
});
