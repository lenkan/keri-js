import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Identifier } from "../core/main.ts";
import { MemoryKeystore } from "./memory-keystore.ts";

describe(basename(import.meta.url), () => {
  test("should sign with the keys it made", async () => {
    const keystore = new MemoryKeystore();
    const publicKey = await keystore.create();
    const event = Identifier.incept({ keys: [publicKey], next: [] });

    const signature = await keystore.sign({ publicKey, payload: event.raw });

    assert.equal(Identifier.from(event.sign({ publicKey, signature })).id, event.id);
  });

  test("should list the keys it made", async () => {
    const keystore = new MemoryKeystore();
    const keys = [await keystore.create(), await keystore.create({ nonTransferable: true })];

    assert.deepEqual(await keystore.list(), keys);
    assert.deepEqual(
      keys.map((key) => key[0]),
      ["D", "B"],
    );
  });

  test("should not sign with a key it does not have", async () => {
    const publicKey = await new MemoryKeystore().create();

    await assert.rejects(
      () => new MemoryKeystore().sign({ publicKey, payload: new Uint8Array() }),
      /There is no key D/,
    );
  });
});
