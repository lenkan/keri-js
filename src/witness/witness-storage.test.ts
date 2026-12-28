import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { generateKeyPair, Identifier } from "../core/main.ts";
import { MemoryStore } from "../store/main.ts";
import { WitnessStorage } from "./witness-storage.ts";

const { message } = Identifier.incept({ keys: [generateKeyPair().publicKey], next: [] });

describe(basename(import.meta.url), () => {
  test("should keep the newest thousand messages of a mailbox, and number the next one after them", async () => {
    const storage = new WitnessStorage(new MemoryStore());
    for (let i = 0; i < 1002; i++) {
      await storage.saveMailboxEntry("Ealice", "credential", message);
    }

    const ids = (await Array.fromAsync(storage.getMailboxEntries("Ealice", "credential", 0))).map(({ id }) => id);

    assert.equal(ids.length, 1000);
    assert.equal(ids[0], 2);
    assert.equal(ids.at(-1), 1001);
  });

  test("should not delete the messages of another topic", async () => {
    const storage = new WitnessStorage(new MemoryStore());
    await storage.saveMailboxEntry("Ealice", "challenge", message);
    for (let i = 0; i < 1001; i++) {
      await storage.saveMailboxEntry("Ealice", "credential", message);
    }

    const challenges = await Array.fromAsync(storage.getMailboxEntries("Ealice", "challenge", 0));

    assert.equal(challenges.length, 1);
  });
});
