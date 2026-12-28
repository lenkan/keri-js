import assert from "node:assert/strict";
import test, { after } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { Controller, MemoryKeystore } from "../src/controller/main.ts";
import { digest, type KeyEvent } from "../src/core/main.ts";
import { MemoryStore } from "../src/store/main.ts";
import { startKeripyWitness } from "./utils.ts";

/** `Controller` against witnesses of KERIpy, which it finds by their OOBI. */

const abortController = new AbortController();
const { signal } = abortController;

after(() => {
  abortController.abort();
});

function createController(): Controller {
  return new Controller({ keystore: new MemoryKeystore(), store: new MemoryStore(), fetch });
}

/** KERIpy can refuse an event until it has taken the ones before it, some time after it has answered */
async function receipt(controller: Controller, id: string): Promise<KeyEvent> {
  let { event } = await controller.receipt(id);
  for (let attempt = 0; attempt < 20 && !event.complete; attempt++) {
    await sleep(100);
    ({ event } = await controller.receipt(id));
  }
  return event;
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

test("issues and revokes a credential with a KERIpy witness", async () => {
  const wan = await startKeripyWitness({ signal });
  const controller = createController();
  await controller.introduce(wan.oobi);
  const { id } = await controller.incept({ witnesses: [wan.aid] });
  await receipt(controller, id);

  const { vcp } = await controller.createRegistry(id);
  await receipt(controller, id);
  const { acdc } = await controller.issue({
    id,
    registry: vcp.body.i,
    schema: digest("schema"),
    claims: { name: "Alice" },
  });
  await receipt(controller, id);
  assert.equal((await controller.loadCredential(acdc.body.d)).status, "issued");

  await controller.revoke({ id, credential: acdc.body.d });
  await receipt(controller, id);
  assert.equal((await controller.loadCredential(acdc.body.d)).status, "revoked");
});

test("incepts, anchors and rotates with KERIpy witnesses", async () => {
  const [wan, wil, wes] = await Promise.all([
    startKeripyWitness({ signal }),
    startKeripyWitness({ signal }),
    startKeripyWitness({ signal }),
  ]);
  const controller = createController();
  for (const { aid, oobi } of [wan, wil, wes]) {
    assert.equal((await controller.introduce(oobi)).id, aid);
  }

  const { id } = await controller.incept({ witnesses: [wan.aid, wil.aid], witnessThreshold: 2 });
  assert.ok((await receipt(controller, id)).complete);

  await controller.interact({ id, anchors: [] });
  assert.ok((await receipt(controller, id)).complete);

  await controller.rotate(id, { witnesses: [wan.aid, wil.aid, wes.aid], witnessThreshold: 3 });
  assert.ok((await receipt(controller, id)).complete);

  // Each witness has the receipts of the others, and gives them to someone who asks only that witness
  const { state } = await controller.load(id);
  assert.equal(state.sequence, 2);
  for (const { url } of [wan, wil, wes]) {
    const alice = await eventually(
      () => createController().introduce(`${url}/oobi/${id}`),
      ({ events }) => events.at(2)?.receipts.length === 3,
    );
    assert.deepEqual(alice.state, state);
    assert.equal(alice.events[2].receipts.length, 3);
  }
});
