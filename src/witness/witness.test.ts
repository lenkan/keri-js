import assert from "node:assert";
import { basename } from "node:path";
import { describe, mock, test } from "node:test";
import { signRaw } from "../../test_utils/signing.ts";
import { keyEventMessage } from "../events/main.ts";
import * as KeyEvent from "../key-events/main.ts";
import { KeyEventLog } from "../key-events/main.ts";
import {
  generateKeyPair,
  type KeriMessage,
  type KeyEventMessage,
  type ReceiptMessage,
  type RoutedMessage,
  verifySignature,
} from "../main.ts";
import * as RoutedEvent from "../routed-events/main.ts";
import { sign } from "../signing/main.ts";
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

/** A transferable controller, plus the signer material needed to endorse as it. */
function makeController(wits: string[] = []) {
  const key = generateKeyPair();
  const next = generateKeyPair();
  const icp = KeyEvent.incept({
    signingKeys: [key.publicKey],
    nextKeyDigests: [next.publicKeyDigest],
    backers: wits,
  });
  const message = { ...icp, signatures: [signRaw(icp.raw, key.privateKey, 0)] };
  const kel = KeyEventLog.from([message], { allowPartiallyWitnessed: true });

  // A `KeyPair` is its own `Signer`, so nothing has to be rebuilt to endorse.
  return { aid: kel.state.identifier, state: kel.state, message, signer: key, next };
}

/** The `rct` another witness would post here, receipting `icp` with its own key. */
function receiptFrom(icp: KeyEventMessage, key: { privateKey: Uint8Array; publicKey: string }): ReceiptMessage {
  return {
    ...KeyEvent.receipt(icp),
    couples: [{ publicKey: key.publicKey, signature: signRaw(icp.raw, key.privateKey) }],
  };
}

type Controller = ReturnType<typeof makeController>;

/** Registers the controller with the witness the only way that matters: by being receipted. */
async function backedBy(witness: Witness): Promise<Controller> {
  const controller = makeController([witness.aid]);
  await witness.receipt(controller.message);
  return controller;
}

function forwardTo(pre: string, topic: string, payload: KeriMessage) {
  return RoutedEvent.exchange({
    sender: pre,
    route: "/fwd",
    query: { pre, topic },
    embeds: { evt: payload },
  });
}

function pollFor(controller: Controller, src: string, topics: Record<string, number>, as: Controller = controller) {
  const message = RoutedEvent.query({
    r: "mbx",
    q: { src, i: controller.aid, topics },
  });
  return sign(message, { signers: [as.signer], state: as.state, latest: true });
}

/** Any message is a valid mailbox payload; an icp is the cheapest one to make. */
function payload() {
  return makeController().message;
}

/** Rewrites the AID a signature group claims to belong to, leaving the signature itself alone. */
function claimPrefix<M extends RoutedMessage>(message: M, prefix: string): M {
  return { ...message, endorsements: message.endorsements.map((endorsement) => ({ ...endorsement, i: prefix })) };
}

function roleReply(controller: Controller, witness: Witness, dt: Date) {
  const message = RoutedEvent.reply({
    dt,
    r: "/end/role/add",
    a: { cid: controller.aid, role: "mailbox", eid: witness.aid },
  });
  return sign(message, { signers: [controller.signer], state: controller.state, latest: true });
}

describe(basename(import.meta.url), () => {
  test("should have a stable AID after construction", async () => {
    const w1 = makeWitness();
    const w2 = makeWitness(); // same seed → same key → same AID
    assert.strictEqual(w1.aid, w2.aid);
    assert(w1.aid.length > 0);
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

    const [location] = witness.location;
    assert.ok(location.kind === "routed" && location.body.t === "rpy");
    assert.strictEqual((location.body.a as { url: string }).url, "https://witness.example.com");
  });

  describe("receipt()", () => {
    test("should endorse a valid event and return a receipt", async () => {
      const witness = makeWitness();
      const msg = makeController([witness.aid]).message;

      const receipt = await witness.receipt(msg);

      assert.strictEqual(receipt.body.t, "rct");
      assert.strictEqual(receipt.body.i, msg.body.i);
      assert.strictEqual(receipt.couples[0].publicKey, witness.aid);

      const wig = receipt.couples[0].signature;

      assert(verifySignature(msg.raw, witness.aid, wig).ok);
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

    test("should store the event so getKeyEvents returns it", async () => {
      const witness = makeWitness();
      const msg = makeController([witness.aid]).message;

      await witness.receipt(msg);

      const stored = await Array.fromAsync(witness.getKeyEvents(msg.body.i));
      assert.strictEqual(stored.length, 1);
      assert.strictEqual(stored[0].body.t, "icp");
    });

    test("should answer a repeated request with the same receipt", async () => {
      const witness = makeWitness();
      const { message, state, signer } = makeController([witness.aid]);
      const ixn = sign(KeyEvent.interact(state), { signers: [signer], state });

      const first = await witness.receipt(message);
      await witness.receipt(ixn);

      assert.deepStrictEqual((await witness.receipt(message)).couples, first.couples);
      assert.strictEqual((await Array.fromAsync(witness.getKeyEvents(message.body.i))).length, 2);

      const unsigned = { ...message, signatures: [signRaw(ixn.raw, signer.privateKey, 0)] };
      await assert.rejects(() => witness.receipt(unsigned), WitnessError);
    });

    test("should reject a second event at a sequence number it has receipted", async () => {
      const witness = makeWitness();
      const { message, state, signer } = makeController([witness.aid]);
      const first = sign(KeyEvent.interact(state, { data: [{ first: true }] }), { signers: [signer], state });
      const second = sign(KeyEvent.interact(state, { data: [{ first: false }] }), { signers: [signer], state });

      await witness.receipt(message);
      await witness.receipt(first);
      await assert.rejects(() => witness.receipt(second), /Expected sequence number 2, got 1/);
    });

    test("should receipt only one of two events at the same sequence number when two workers get them at once", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const otherWorker = makeWitness(store);
      const { aid, message, state, signer } = makeController([witness.aid]);
      const first = sign(KeyEvent.interact(state, { data: [{ first: true }] }), { signers: [signer], state });
      const second = sign(KeyEvent.interact(state, { data: [{ first: false }] }), { signers: [signer], state });
      await witness.receipt(message);

      const results = await Promise.allSettled([witness.receipt(first), otherWorker.receipt(second)]);

      const receipts = results.filter((result) => result.status === "fulfilled").map((result) => result.value);
      const failures = results.filter((result) => result.status === "rejected").map((result) => result.reason);
      assert.strictEqual(receipts.length, 1);
      assert.strictEqual(failures.length, 1);
      assert.ok(failures[0] instanceof WitnessError);
      assert.deepStrictEqual(await new WitnessStorage(store).digestsAt(aid, "1"), [receipts[0].body.d]);
    });

    test("should receipt the same event for two workers that get it at once", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const otherWorker = makeWitness(store);
      const { message } = makeController([witness.aid]);

      const [first, second] = await Promise.all([witness.receipt(message), otherWorker.receipt(message)]);

      assert.deepStrictEqual(first, second);
    });

    test("should receipt an event again when the first attempt failed to store it", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const { aid, message } = makeController([witness.aid]);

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
      const stranger = makeController([witness.aid]);
      const unsigned = keyEventMessage({ ...stranger.message.body, i: victim.aid });
      const forged = { ...unsigned, signatures: [signRaw(unsigned.raw, stranger.signer.privateKey, 0)] };

      await assert.rejects(() => witness.receipt(forged), WitnessError);
    });

    test("should reject when icp controller signature is invalid", async () => {
      const witness = makeWitness();
      const { publicKey: controllerPub } = generateKeyPair();
      const icp = KeyEvent.incept({ signingKeys: [controllerPub], nextKeyDigests: [] });

      const wrongKey = generateKeyPair().privateKey;
      const badSig = signRaw(icp.raw, wrongKey, 0);
      const msg = { ...icp, signatures: [badSig] };

      await assert.rejects(() => witness.receipt(msg), WitnessError);
    });

    test("should reject when ixn controller signature is invalid", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      const state = KeyEventLog.from(await Array.fromAsync(witness.getKeyEvents(controller.aid))).state;
      const ixn = KeyEvent.interact(state);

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

  describe("rct", () => {
    test("should be a no-op for non-rct events", async () => {
      const witness = makeWitness();
      const icp = makeController().message;

      await witness.handleMessage(icp);

      const stored = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.strictEqual(stored.length, 0);
    });

    test("should be a no-op for rct when no event is stored for that AID", async () => {
      const witness = makeWitness();
      const { privateKey: otherKey, publicKey: otherPub } = generateKeyPair({
        insecureSeed: "other-witness",
        nonTransferable: true,
      });

      const icp = makeController([otherPub]).message;
      const rctMsg = receiptFrom(icp, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      const stored = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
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

      const icp = controller.message;
      const rctMsg = receiptFrom(icp, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      assert.strictEqual(saveSpy.mock.callCount(), 0);
    });

    test("should merge NonTransReceiptCouples from another witness", async () => {
      const witness = makeWitness();
      const { privateKey: otherKey, publicKey: otherPub } = generateKeyPair({
        insecureSeed: "other-witness",
        nonTransferable: true,
      });

      const icp = makeController([witness.aid, otherPub]).message;
      await witness.receipt(icp);

      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.strictEqual(before[0]?.witnessSignatures.length, 1);

      const rctMsg = receiptFrom(icp, { privateKey: otherKey, publicKey: otherPub });

      await witness.handleMessage(rctMsg);

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.strictEqual(after[0]?.witnessSignatures.length, 2);
    });

    test("should not store a forged signature from another witness", async () => {
      const witness = makeWitness();
      const other = generateKeyPair({ nonTransferable: true });
      const stranger = generateKeyPair({ nonTransferable: true });
      const icp = makeController([witness.aid, other.publicKey]).message;
      await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      await witness.handleMessage(receiptFrom(icp, { privateKey: stranger.privateKey, publicKey: other.publicKey }));

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, before[0].witnessSignatures);
    });

    test("should store the valid signature next to a forged one", async () => {
      const witness = makeWitness();
      const valid = generateKeyPair({ nonTransferable: true });
      const forged = generateKeyPair({ nonTransferable: true });
      const icp = makeController([witness.aid, forged.publicKey, valid.publicKey]).message;
      await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      const rct = receiptFrom(icp, valid);
      const [couple] = rct.couples;
      await witness.handleMessage({ ...rct, couples: [{ ...couple, publicKey: forged.publicKey }, couple] });

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, [
        ...before[0].witnessSignatures,
        signRaw(icp.raw, valid.privateKey, 2),
      ]);
    });

    test("should keep its own signature when one is forged in its name", async () => {
      const witness = makeWitness();
      const stranger = generateKeyPair({ nonTransferable: true });
      const { message: icp, state, signer } = makeController([witness.aid]);
      await witness.receipt(icp);
      const before = await Array.fromAsync(witness.getKeyEvents(icp.body.i));

      await witness.handleMessage(receiptFrom(icp, { privateKey: stranger.privateKey, publicKey: witness.aid }));

      const after = await Array.fromAsync(witness.getKeyEvents(icp.body.i));
      assert.deepStrictEqual(after[0].witnessSignatures, before[0].witnessSignatures);

      const ixn = sign(KeyEvent.interact(state), { signers: [signer], state });
      const receipt = await witness.receipt(ixn);
      assert.strictEqual(receipt.body.d, ixn.body.d);
    });

    test("should index a late receipt by the backers of the event it is for", async () => {
      const witness = makeWitness();
      const own = generateKeyPair({ insecureSeed: "test-witness" });
      const removed = generateKeyPair({ nonTransferable: true });
      const late = generateKeyPair({ nonTransferable: true });
      const { message: icp, state, next } = makeController([removed.publicKey, witness.aid, late.publicKey]);
      const rot = KeyEvent.rotate(state, {
        signingKeys: [next.publicKey],
        nextKeyDigests: [generateKeyPair().publicKeyDigest],
        removeBackers: [removed.publicKey],
      });
      await witness.receipt(icp);
      await witness.receipt(sign(rot, { signers: [next] }));

      await witness.handleMessage(receiptFrom(icp, late));
      await witness.handleMessage(receiptFrom(icp, removed));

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

      await witness.handleMessage(forwardTo(controller.aid, "/credential", inner));

      const replies = await witness.handleMessage(pollFor(controller, witness.aid, { "/credential": 0 }));
      assert.strictEqual(replies.length, 1);
      assert.strictEqual(replies[0].id, 0);
      assert.strictEqual(replies[0].topic, "/credential");
      assert.strictEqual(replies[0].message.body.d, inner.body.d);
    });

    test("should allocate dense ordinals from zero per topic", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      for (let i = 0; i < 3; i++) {
        await witness.handleMessage(forwardTo(controller.aid, "/credential", payload()));
      }
      await witness.handleMessage(forwardTo(controller.aid, "/challenge", payload()));

      const credential = await witness.handleMessage(pollFor(controller, witness.aid, { "/credential": 0 }));
      assert.deepStrictEqual(
        credential.map((reply) => reply.id),
        [0, 1, 2],
      );

      const challenge = await witness.handleMessage(pollFor(controller, witness.aid, { "/challenge": 0 }));
      assert.deepStrictEqual(
        challenge.map((reply) => reply.id),
        [0],
      );
    });

    test("should accept a bare topic and answer a slashed one, the way KERIpy spells them", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      await witness.handleMessage(forwardTo(controller.aid, "credential", payload()));

      const replies = await witness.handleMessage(pollFor(controller, witness.aid, { "/credential": 0 }));
      assert.strictEqual(replies.length, 1);
      assert.strictEqual(replies[0].topic, "/credential");
    });

    // A stranger's poll is refused too, so the store is the only place that can
    // show the deposit never landed.
    test("should refuse a deposit for an AID the witness does not back", async () => {
      const store = new MemoryStore();
      const witness = makeWitness(store);
      const stranger = makeController(); // never receipted, so never backed

      await witness.handleMessage(forwardTo(stranger.aid, "/credential", payload()));

      const stored = new WitnessStorage(store).getMailboxEntries(stranger.aid, "credential", 0);
      assert.strictEqual((await Array.fromAsync(stored)).length, 0);
    });

    test("should refuse a topic KERIpy does not define", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      await witness.handleMessage(forwardTo(controller.aid, "/nonce-8f21c3", payload()));

      const replies = await witness.handleMessage(pollFor(controller, witness.aid, { "/nonce-8f21c3": 0 }));
      assert.deepStrictEqual(replies, [], "each accepted topic is its own retention budget");
    });
  });

  describe("qry mbx", () => {
    test("should return entries from the inclusive offset", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);

      for (let i = 0; i < 4; i++) {
        await witness.handleMessage(forwardTo(controller.aid, "/credential", payload()));
      }

      const replies = await witness.handleMessage(pollFor(controller, witness.aid, { "/credential": 2 }));
      assert.deepStrictEqual(
        replies.map((reply) => reply.id),
        [2, 3],
      );
    });

    test("should refuse an unsigned query", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller.aid, "/credential", payload()));

      const unsigned = RoutedEvent.query({
        r: "mbx",
        q: { src: witness.aid, i: controller.aid, topics: { "/credential": 0 } },
      });

      assert.deepStrictEqual(await witness.handleMessage(unsigned), []);
    });

    test("should refuse a query signed by anyone but the mailbox owner", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const eavesdropper = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller.aid, "/credential", payload()));

      const stolen = pollFor(controller, witness.aid, { "/credential": 0 }, eavesdropper);

      assert.deepStrictEqual(await witness.handleMessage(stolen), []);
    });

    test("should refuse a query signed by someone else but claiming the owner's prefix", async () => {
      const witness = makeWitness();
      const controller = await backedBy(witness);
      const eavesdropper = await backedBy(witness);
      await witness.handleMessage(forwardTo(controller.aid, "/credential", payload()));

      const stolen = pollFor(controller, witness.aid, { "/credential": 0 }, eavesdropper);
      const forged = claimPrefix(stolen, controller.aid);

      assert.deepStrictEqual(await witness.handleMessage(forged), [], "the prefix on the group is a claim, not proof");
    });

    test("should refuse a query for an AID the witness does not back", async () => {
      const witness = makeWitness();
      const stranger = makeController();

      const replies = await witness.handleMessage(pollFor(stranger, witness.aid, { "/credential": 0 }));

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
