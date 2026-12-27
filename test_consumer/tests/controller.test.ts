import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair } from "keri";
import { Controller, MemoryKeystore } from "keri/controller";
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";

test("incepts and rotates with a witness that it finds by its OOBI", async () => {
  const witness = new Witness({
    privateKey: generateKeyPair().privateKey,
    url: "https://wan.example.com",
    store: new MemoryStore(),
  });
  const controller = new Controller({ keystore: new MemoryKeystore(), store: new MemoryStore(), fetch: witness.fetch });

  await controller.introduce(witness.oobi as string);
  const { id } = await controller.incept({ witnesses: [witness.id] });
  await controller.receipt(id);
  await controller.rotate(id);
  const { event } = await controller.receipt(id);

  assert.ok(event.complete);
  assert.equal((await controller.load(id)).state.sequence, 1);
});
