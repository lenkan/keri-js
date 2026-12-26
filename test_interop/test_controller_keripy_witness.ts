import assert from "node:assert/strict";
import test, { after } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { Controller, MemoryKeystore } from "../src/controller/main.ts";
import type { PendingEvent } from "../src/core/main.ts";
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
async function receipt(controller: Controller, id: string): Promise<PendingEvent> {
  let { event } = await controller.receipt(id);
  for (let attempt = 0; attempt < 20 && !event.complete; attempt++) {
    await sleep(100);
    ({ event } = await controller.receipt(id));
  }
  return event;
}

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

  // Someone else learns of it from the witness that came last
  const bob = createController();
  const alice = await bob.introduce(`${wes.url}/oobi/${id}`);
  assert.equal(alice.state.sequence, 2);
  assert.deepEqual(alice.state, (await controller.load(id)).state);
});
