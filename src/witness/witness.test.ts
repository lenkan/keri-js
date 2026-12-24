import assert from "node:assert";
import { basename } from "node:path";
import { describe, mock, test } from "node:test";
import { signRaw } from "../../test_utils/signing.ts";
import { keyEventMessage } from "../events/main.ts";
import { createInception } from "../key-events/main.ts";
import { verifySignature } from "../keys/main.ts";
import {
  createReceipt,
  digest,
  generateKeyPair,
  incept,
  type KeriMessage,
  type KeyEventLog,
  type KeyEventMessage,
  type KeyPair,
  type PendingEvent,
  type ReceiptMessage,
  type RoutedMessage,
} from "../main.ts";
import { MemoryStore } from "./memory-store.ts";
import type { Store } from "./store.ts";
import { Witness } from "./witness.ts";
import { WitnessError } from "./witness-error.ts";
import { WitnessStorage } from "./witness-storage.ts";

function makeWitness(store: Store = new MemoryStore()) {
  return new Witness({
    privateKey: generateKeyPair({ insecureSeed: "test-witness" }).privateKey,
    store,
  });
}

/** A controller with a signed inception. Its log is committed when it needs no receipts. */
function makeController(witnesses: string[] = []) {
  const key = generateKeyPair();
  const next = generateKeyPair();
  const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest], witnesses });
  const pending = inception.sign(key);

  return {
    aid: pending.identifier,
    pending,
    message: pending.message,
    signer: key,
    next,
    log: pending.complete ? pending.commit() : null,
  };
}

type Controller = ReturnType<typeof makeController>;

/** The `rct` that `key` would post, receipting `event`, whether or not the signature is valid */
function receiptFrom(event: PendingEvent, key: { privateKey: Uint8Array; publicKey: string }): ReceiptMessage {
  const any = generateKeyPair({ nonTransferable: true });
  return {
    ...createReceipt(event, any),
    nonTransferableSignatures: [{ publicKey: key.publicKey, signature: signRaw(event.raw, key.privateKey) }],
  };
}

/** Registers the controller with the witness the only way that matters: by being receipted. */
async function backedBy(witness: Witness): Promise<Controller & { log: KeyEventLog }> {
  const controller = makeController([witness.identifier]);
  const receipt = await witness.receipt(controller.message);
  return { ...controller, log: controller.pending.receipt(receipt).commit() };
}

function interaction(log: KeyEventLog, signer: KeyPair, data = ""): KeyEventMessage {
  const pending = log.interact({ anchors: data ? [{ kind: "digest", digest: digest(data) }] : [] });
  return pending.sign(signer).message;
}

function committed(controller: Controller): KeyEventLog {
  if (!controller.log) {
    throw new Error("The controller needs receipts first");
  }
  return controller.log;
}

/** Unsigned, since the witness does not check who forwards */
function forwardTo(controller: Controller, topic: string, payload: KeriMessage): RoutedMessage {
  const { aid } = controller;
  return committed(controller).exchange({ route: "/fwd", query: { pre: aid, topic }, embeds: { evt: payload } })
    .message;
}

function pollFor(controller: Controller, src: string, topics: Record<string, number>, as: Controller = controller) {
  const query = committed(as).query({ route: "mbx", query: { src, i: controller.aid, topics } });
  return query.sign(as.signer).commit().message;
}

/** Any message is a valid mailbox payload; an icp is the cheapest one to make. */
function payload() {
  return makeController().message;
}

/** Rewrites the AID a signature group claims to belong to, leaving the signature itself alone. */
function claimPrefix<M extends RoutedMessage>(message: M, prefix: string): M {
  const endorsements = message.endorsements.map((endorsement) => ({ ...endorsement, identifier: prefix }));
  return { ...message, endorsements };
}

function roleReply(controller: Controller, witness: Witness, timestamp: Date) {
  const reply = committed(controller).reply({
    route: "/end/role/add",
    data: { cid: controller.aid, role: "mailbox", eid: witness.identifier },
    timestamp,
  });
  return reply.sign(controller.signer).commit().message;
}

describe(basename(import.meta.url), () => {
  test("should have a stable AID after construction", async () => {
    const w1 = makeWitness();
    const w2 = makeWitness(); // same seed → same key → same AID
    assert.strictEqual(w1.identifier, w2.identifier);
    assert(w1.identifier.length > 0);
  });

  // A peer joins this URL with a path, so a trailing slash produces `//receipts`,
  // which matches no route — and the URL is signed into controller KELs, so the
  // mistake outlives the deployment that made it.
  test("should strip a trailing slash from the published location", async () => {
    const witness = new Witness({
      privateKey: generateKeyPair({ insecureSeed: "test-witness" }).privateKey,
      url: "https://witness.example.com/",
      store: new MemoryStore(),
    });

    const location = await witness.location();
    assert.strictEqual(location?.body.a.url, "https://witness.example.com");
    assert.strictEqual(witness.oobi, `https://witness.example.com/oobi/${witness.identifier}`);
  });

  test("should have no OOBI without a url", async () => {
    assert.strictEqual(makeWitness().oobi, null);
  });

  test("should throw on a url that is not valid", () => {
    const options = { ...generateKeyPair(), store: new MemoryStore() };
    assert.throws(() => new Witness({ ...options, url: "witness.example.com" }), /Invalid URL/);
  });

  test("should serve the same OOBI from every instance on the same store", async () => {
    const options = { ...generateKeyPair(), url: "https://witness.example.com", store: new MemoryStore() };
    const [one, two] = [new Witness(options), new Witness(options)];

    const [first, second] = await Promise.all(
      [one, two].map(async ({ fetch, oobi }) => (await fetch(new Request(oobi ?? ""))).text()),
    );

    assert.strictEqual(first, second);
  });

  test("should keep the timestamp of its location until the url changes", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: new Date("2026-01-01") });
    const options = { ...generateKeyPair(), store: new MemoryStore() };

    async function announce(url: string): Promise<string | undefined> {
      const location = await new Witness({ ...options, url }).location();
      t.mock.timers.tick(1000);
      return location?.body.dt;
    }

    assert.strictEqual(await announce("https://one.example.com"), "2026-01-01T00:00:00.000000+00:00");
    assert.strictEqual(await announce("https://one.example.com"), "2026-01-01T00:00:00.000000+00:00");
    assert.strictEqual(await announce("https://two.example.com"), "2026-01-01T00:00:02.000000+00:00");
    // The newest announcement counts, so going back needs a new one
    assert.strictEqual(await announce("https://one.example.com"), "2026-01-01T00:00:03.000000+00:00");
  });

  test("should read its events again after the store has failed", async () => {
    const store = new MemoryStore();
    const last = store.last.bind(store);
    store.last = () => Promise.reject(new Error("The store is down"));
    const witness = makeWitness(store);

    await assert.rejects(witness.events(), /The store is down/);
    store.last = last;
    assert.strictEqual((await witness.events()).length, 1);
  });

  describe("receipt()", () => {
    test("should endorse a valid event and return a receipt", async () => {
      const witness = makeWitness();
      const msg = makeController([witness.identifier]).message;

      const receipt = await witness.receipt(msg);

      assert.strictEqual(receipt.body.t, "rct");
      assert.strictEqual(receipt.body.i, msg.body.i);

      const [{ publicKey, signature }] = receipt.nonTransferableSignatures;
      assert.strictEqual(publicKey, witness.identifier);
      assert(verifySignature(msg.raw, witness.identifier, signature).ok);
    });

    test("should reject when witness is not a backer for the AID", async () => {
      const witness = makeWitness();
      const msg = makeController().message; // no witnesses listed

      await assert.rejects(() => witness.receipt(msg), WitnessError);
      assert.strictEqual((await Array.fromAsync(witness.getKeyEvents(msg.body.i))).length, 0);
    });

    test("should reject when no controller signatures are present", async () => {
      const witness = makeWitness();
      const msg = { ...makeController().message, signatures: [] };

      await assert.rejects(() => witness.receipt(msg), WitnessError);
    });

    test("should reject an event signed by too few, also while the one before it lacks receipts", async () => {
      const witness = makeWitness();
      const other = generateKeyPair({ nonTransferable: true });
      const [one, two] = [generateKeyPair(), generateKeyPair()];
      const inception = incept({
        keys: [one.publicKey, two.publicKey],
        next: [generateKeyPair().publicKeyDigest],
        witnesses: [witness.identifier, other.publicKey],
        witnessThreshold: 2,
      })
        .sign(one)
        .sign(two);
      const log = inception
        .receipt(await witness.receipt(inception.message))
        .receipt(createReceipt(inception, other))
        .commit();
      const partly = log.interact({ anchors: [] }).sign(one);

      await assert.rejects(() => witness.receipt(partly.message), /Threshold not met/);
      await witness.receipt(partly.sign(two).message);
    });

    test("should store the event so getKeyEvents returns it", async () => {
      const witness = makeWitness();
      const msg = makeController([witness.identifier]).message;

      await witness.receipt(msg);

      const stored = await Array.fromAsync(witness.getKeyEvents(msg.body.i));
      assert.strictEqual(stored.length, 1);
      assert.strictEqual(stored[0].body.t, "icp");
    });

    test("should answer a repeated request with the same receipt", async () => {
      const witness = makeWitness();
      const { message, pending, signer } = makeController([witness.identifier]);
      const first = await witness.receipt(message);
      const ixn = interaction(pending.receipt(first).commit(), signer);

      await witness.receipt(ixn);

      const again = await witness.receipt(message);
      assert.deepStrictEqual(again.nonTransferableSignatures, first.nonTransferableSignatures);
      assert.strictEqual((await Array.fromAsync(witness.getKeyEvents(message.body.i))).length, 2);

      const unsigned = { ...message, signatures: [signRaw(ixn.raw, signer.privateKey, 0)] };
      await assert.rejects(() => witness.receipt(unsigned), WitnessError);
    });

    test("should reject a second event at a sequence number it has receipted", async () => {
      const witness = makeWitness();
      const { log, signer } = await backedBy(witness);
      const first = interaction(log, signer, "first");
      const second = interaction(log, signer, "second");

      await witness.receipt(first);
      await assert.rejects(() => witness.receipt(second), /Expected sequence number 2, got 1/);
    });

    test("should receipt only one of two events at the same sequence number when two workers get them at once", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const otherWorker = makeWitness(store);
      const { aid, log, signer } = await backedBy(witness);
      const first = interaction(log, signer, "first");
      const second = interaction(log, signer, "second");

      const results = await Promise.allSettled([witness.receipt(first), otherWorker.receipt(second)]);

      const receipts = results.filter((result) => result.status === "fulfilled").map((result) => result.value);
      const failures = results.filter((result) => result.status === "rejected").map((result) => result.reason);
      assert.strictEqual(receipts.length, 1);
      assert.strictEqual(failures.length, 1);
      assert.ok(failures[0] instanceof WitnessError);
      const stored = await Array.fromAsync(new WitnessStorage(store).getKeyEvents(aid));
      assert.deepStrictEqual(
        stored.map(({ body }) => body.d),
        [log.state.digest, receipts[0].body.d],
      );
    });

    test("should receipt the same event for two workers that get it at once", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const otherWorker = makeWitness(store);
      const { message } = makeController([witness.identifier]);

      const [first, second] = await Promise.all([witness.receipt(message), otherWorker.receipt(message)]);

      assert.deepStrictEqual(first, second);
    });

    test("should receipt an event again when the first attempt failed to store it", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const { aid, message } = makeController([witness.identifier]);

      const put = mock.method(store, "put", async () => {
        throw new Error("Out of space");
      });
      await assert.rejects(() => witness.receipt(message), /Out of space/);
      put.mock.restore();

      await witness.receipt(message);
      assert.strictEqual((await Array.fromAsync(witness.getKeyEvents(aid))).length, 1);
    });

    test("should reject an identifier that belongs to someone else", async () => {
      const witness = makeWitness();
      const victim = await backedBy(witness);
      const stranger = makeController([witness.identifier]);
      const unsigned = keyEventMessage({ ...stranger.message.body, i: victim.aid });
      const forged = { ...unsigned, signatures: [signRaw(unsigned.raw, stranger.signer.privateKey, 0)] };

      await assert.rejects(() => witness.receipt(forged), WitnessError);
    });

    test("should reject an event whose threshold cannot be met", async () => {
      const witness = makeWitness();
      const key = generateKeyPair();
      const unmeetable = createInception({
        keys: [key.publicKey],
        threshold: 2,
        next: [],
        witnesses: [witness.identifier],
      });
      const msg = { ...unmeetable, signatures: [signRaw(unmeetable.raw, key.privateKey, 0)] };

      await assert.rejects(() => witness.receipt(msg), WitnessError);
    });

    test("should reject when icp controller signature is invalid", async () => {
      const witness = makeWitness();
      const icp = makeController([witness.identifier]).message;

      const wrongKey = generateKeyPair().privateKey;
      const badSig = signRaw(icp.raw, wrongKey, 0);
      const msg = { ...icp, signatures: [badSig] };

      await assert.rejects(() => witness.receipt(msg), WitnessError);
    });

    test("should reject when ixn controller signature is invalid", async () => {
      const witness = makeWitness();
      const { log } = await backedBy(witness);
      const ixn = log.interact({ anchors: [] }).message;

      const wrongKey = generateKeyPair().privateKey;
      const badSig = signRaw(ixn.raw, wrongKey, 0);
      const msg = { ...ixn, signatures: [badSig] };

      await assert.rejects(() => witness.receipt(msg), WitnessError);
    });
  });

  describe("getKeyEvents()", () => {
    test("should return empty for unknown AID", async () => {
      const witness = makeWitness();
      const stored = await Array.fromAsync(witness.getKeyEvents("unknown-aid"));
      assert.strictEqual(stored.length, 0);
    });
  });

  describe("key event", () => {
    test("should store what came before the rotation that adds the witness, and receipt the rotation", async () => {
      const [first, added] = [makeWitness(), new Witness({ ...generateKeyPair(), store: new MemoryStore() })];
      const { log, next } = await backedBy(first);
      const rotation = log
        .rotate({
          keys: [next.publicKey],
          next: [generateKeyPair().publicKeyDigest],
          witnesses: [first.identifier, added.identifier],
        })
        .sign(next);

      for (const message of log.messages) {
        await added.handleMessage(message);
      }
      const receipted = rotation
        .receipt(await first.receipt(rotation.message))
        .receipt(await added.receipt(rotation.message));

      assert.deepEqual(receipted.commit().state.witnesses, [first.identifier, added.identifier]);
      assert.strictEqual((await Array.fromAsync(added.getKeyEvents(log.identifier))).length, 2);
    });

    test("should not store an event that lacks receipts", async () => {
      const witness = makeWitness();
      const other = generateKeyPair({ nonTransferable: true });
      const { aid, message } = makeController([other.publicKey]);

      await witness.handleMessage(message);

      assert.deepEqual(await Array.fromAsync(witness.getKeyEvents(aid)), []);
    });

    test("should not store an event that lacks signatures", async () => {
      const witness = makeWitness();
      const { aid, message } = makeController();

      await witness.handleMessage({ ...message, signatures: [] });

      assert.deepEqual(await Array.fromAsync(witness.getKeyEvents(aid)), []);
    });

    test("should not store an event without the ones before it", async () => {
      const witness = makeWitness();
      const controller = makeController();

      await witness.handleMessage(interaction(committed(controller), controller.signer));

      assert.deepEqual(await Array.fromAsync(witness.getKeyEvents(controller.aid)), []);
    });

    test("should keep the event that it has when it gets another with the same sequence number", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const kept = interaction(controller.log, controller.signer, "kept");
      await witness.receipt(kept);
      const other = controller.log.interact({ anchors: [] }).sign(controller.signer);

      await witness.handleMessage(other.message);

      const stored = await Array.fromAsync(witness.getKeyEvents(controller.aid));
      assert.deepEqual(
        stored.map((event) => event.body.d),
        [controller.message.body.d, kept.body.d],
      );
    });
  });

  describe("rct", () => {
    test("should be a no-op for rct when no event is stored for that AID", async () => {
      const witness = makeWitness();
      const { privateKey: otherKey, publicKey: otherPub } = generateKeyPair({
        insecureSeed: "other-witness",
        nonTransferable: true,
      });

      const controller = makeController([otherPub]);
      const rctMsg = receiptFrom(controller.pending, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      const stored = await Array.fromAsync(witness.getKeyEvents(controller.aid));
      assert.strictEqual(stored.length, 0);
    });

    test("should be a no-op for rct when witness is not in the AID's backer list", async () => {
      const store = new MemoryStore();
      const { privateKey: otherKey, publicKey: otherPub } = generateKeyPair({
        insecureSeed: "other-witness",
        nonTransferable: true,
      });
      const controller = makeController([otherPub]);
      await new WitnessStorage(store).saveEvent(controller.message, new Date());

      const witness = makeWitness(store);
      const saveSpy = mock.method(store, "put");

      const rctMsg = receiptFrom(controller.pending, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      assert.strictEqual(saveSpy.mock.callCount(), 0);
    });

    test("should merge NonTransReceiptCouples from another witness", async () => {
      const witness = makeWitness();
      const { privateKey: otherKey, publicKey: otherPub } = generateKeyPair({
        insecureSeed: "other-witness",
        nonTransferable: true,
      });

      const { message: icp, pending } = makeController([witness.identifier, otherPub]);
      await witness.receipt(icp);

      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.strictEqual(before[0]?.witnessSignatures.length, 1);

      const rctMsg = receiptFrom(pending, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.strictEqual(after[0]?.witnessSignatures.length, 2);
    });

    test("should not store a forged signature from another witness", async () => {
      const witness = makeWitness();
      const other = generateKeyPair({ nonTransferable: true });
      const stranger = generateKeyPair({ nonTransferable: true });
      const { message: icp, pending } = makeController([witness.identifier, other.publicKey]);
      await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      await witness.handleMessage(
        receiptFrom(pending, { privateKey: stranger.privateKey, publicKey: other.publicKey }),
      );

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, before[0].witnessSignatures);
    });

    test("should store the valid signature next to a forged one", async () => {
      const witness = makeWitness();
      const valid = generateKeyPair({ nonTransferable: true });
      const forged = generateKeyPair({ nonTransferable: true });
      const { message: icp, pending } = makeController([witness.identifier, forged.publicKey, valid.publicKey]);
      await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      const rct = receiptFrom(pending, valid);
      const [signature] = rct.nonTransferableSignatures;
      const nonTransferableSignatures = [{ ...signature, publicKey: forged.publicKey }, signature];
      await witness.handleMessage({ ...rct, nonTransferableSignatures });

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, [
        ...before[0].witnessSignatures,
        signRaw(icp.raw, valid.privateKey, 2),
      ]);
    });

    test("should keep its own signature when one is forged in its name", async () => {
      const witness = makeWitness();
      const stranger = generateKeyPair({ nonTransferable: true });
      const { message: icp, pending, signer } = makeController([witness.identifier]);
      const own = await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      await witness.handleMessage(
        receiptFrom(pending, { privateKey: stranger.privateKey, publicKey: witness.identifier }),
      );

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, before[0].witnessSignatures);

      const ixn = interaction(pending.receipt(own).commit(), signer);
      const receipt = await witness.receipt(ixn);
      assert.strictEqual(receipt.body.d, ixn.body.d);
    });

    test("should index a late receipt by the backers of the event it is for", async () => {
      const witness = makeWitness();
      const own = generateKeyPair({ insecureSeed: "test-witness" });
      const removed = generateKeyPair({ nonTransferable: true });
      const late = generateKeyPair({ nonTransferable: true });
      const { message: icp, pending, next } = makeController([removed.publicKey, witness.identifier, late.publicKey]);
      const lateReceipt = receiptFrom(pending, late);
      const removedReceipt = receiptFrom(pending, removed);
      const rotation = pending
        .receipt(await witness.receipt(icp))
        .receipt(lateReceipt)
        .receipt(removedReceipt)
        .commit()
        .rotate({
          keys: [next.publicKey],
          next: [generateKeyPair().publicKeyDigest],
          witnesses: [witness.identifier, late.publicKey],
        });
      await witness.receipt(rotation.sign(next).message);

      await witness.handleMessage(lateReceipt);
      await witness.handleMessage(removedReceipt);

      const [stored] = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(stored.witnessSignatures, [
        signRaw(icp.raw, removed.privateKey, 0),
        signRaw(icp.raw, own.privateKey, 1),
        signRaw(icp.raw, late.privateKey, 2),
      ]);
    });
  });

  describe("exn /fwd", () => {
    test("should store the embedded message under the named recipient and topic", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const inner = payload();

      await witness.handleMessage(forwardTo(controller, "/credential", inner));

      const replies = await witness.handleMessage(pollFor(controller, witness.identifier, { "/credential": 0 }));
      assert.strictEqual(replies.length, 1);
      assert.strictEqual(replies[0].id, 0);
      assert.strictEqual(replies[0].topic, "/credential");
      assert.strictEqual(replies[0].message.body.d, inner.body.d);
    });

    test("should allocate dense ordinals from zero per topic", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      for (let i = 0; i < 3; i++) {
        await witness.handleMessage(forwardTo(controller, "/credential", payload()));
      }
      await witness.handleMessage(forwardTo(controller, "/challenge", payload()));

      const credential = await witness.handleMessage(pollFor(controller, witness.identifier, { "/credential": 0 }));
      assert.deepStrictEqual(
        credential.map((reply) => reply.id),
        [0, 1, 2],
      );

      const challenge = await witness.handleMessage(pollFor(controller, witness.identifier, { "/challenge": 0 }));
      assert.deepStrictEqual(
        challenge.map((reply) => reply.id),
        [0],
      );
    });

    test("should accept a bare topic and answer a slashed one, the way KERIpy spells them", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      await witness.handleMessage(forwardTo(controller, "credential", payload()));

      const replies = await witness.handleMessage(pollFor(controller, witness.identifier, { "/credential": 0 }));
      assert.strictEqual(replies.length, 1);
      assert.strictEqual(replies[0].topic, "/credential");
    });

    // A stranger's poll is refused too, so the store is the only place that can
    // show the deposit never landed.
    test("should refuse a deposit for an AID the witness does not back", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const stranger = makeController(); // never receipted, so never backed

      await witness.handleMessage(forwardTo(stranger, "/credential", payload()));

      const stored = new WitnessStorage(store).getMailboxEntries(stranger.aid, "credential", 0);
      assert.strictEqual((await Array.fromAsync(stored)).length, 0);
    });

    test("should refuse a topic KERIpy does not define", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      await witness.handleMessage(forwardTo(controller, "/nonce-8f21c3", payload()));

      const replies = await witness.handleMessage(pollFor(controller, witness.identifier, { "/nonce-8f21c3": 0 }));
      assert.deepStrictEqual(replies, [], "each accepted topic is its own retention budget");
    });
  });

  describe("qry mbx", () => {
    test("should return entries from the inclusive offset", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      for (let i = 0; i < 4; i++) {
        await witness.handleMessage(forwardTo(controller, "/credential", payload()));
      }

      const replies = await witness.handleMessage(pollFor(controller, witness.identifier, { "/credential": 2 }));
      assert.deepStrictEqual(
        replies.map((reply) => reply.id),
        [2, 3],
      );
    });

    test("should refuse an unsigned query", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller, "/credential", payload()));

      const unsigned = controller.log.query({
        route: "mbx",
        query: { src: witness.identifier, i: controller.aid, topics: { "/credential": 0 } },
      }).message;

      assert.deepStrictEqual(await witness.handleMessage(unsigned), []);
    });

    test("should refuse a query signed by anyone but the mailbox owner", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const eavesdropper = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller, "/credential", payload()));

      const stolen = pollFor(controller, witness.identifier, { "/credential": 0 }, eavesdropper);

      assert.deepStrictEqual(await witness.handleMessage(stolen), []);
    });

    test("should refuse a query signed by someone else but claiming the owner's prefix", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const eavesdropper = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller, "/credential", payload()));

      const stolen = pollFor(controller, witness.identifier, { "/credential": 0 }, eavesdropper);
      const forged = claimPrefix(stolen, controller.aid);

      assert.deepStrictEqual(await witness.handleMessage(forged), [], "the prefix on the group is a claim, not proof");
    });

    test("should refuse a query for an AID the witness does not back", async () => {
      const witness = makeWitness();
      const stranger = makeController();

      const replies = await witness.handleMessage(pollFor(stranger, witness.identifier, { "/credential": 0 }));

      assert.deepStrictEqual(replies, []);
    });
  });

  describe("rpy /end/role/add", () => {
    test("should keep only the newest registration", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      const first = roleReply(controller, witness, new Date("2026-01-01T00:00:00Z"));
      const second = roleReply(controller, witness, new Date("2026-02-01T00:00:00Z"));
      await witness.handleMessage(first);
      await witness.handleMessage(second);

      assert.strictEqual((await witness.mailboxRole(controller.aid))?.body.d, second.body.d);
    });

    test("should ignore a registration signed with keys that have been rotated away", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const stale = roleReply(controller, witness, new Date("2026-01-01T00:00:00Z"));
      const rotation = controller.log.rotate({ keys: [controller.next.publicKey], next: [] });
      await witness.receipt(rotation.sign(controller.next).message);

      await witness.handleMessage(stale);

      assert.strictEqual(await witness.mailboxRole(controller.aid), null);
    });

    test("should not let a replayed older registration displace the current one", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      const older = roleReply(controller, witness, new Date("2026-01-01T00:00:00Z"));
      const newer = roleReply(controller, witness, new Date("2026-02-01T00:00:00Z"));
      await witness.handleMessage(newer);
      await witness.handleMessage(older);

      assert.strictEqual((await witness.mailboxRole(controller.aid))?.body.d, newer.body.d);
    });
  });
});
