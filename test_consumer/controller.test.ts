import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { encodePublicKey, generateKeyPair } from "keri";
import {
  Controller,
  type CreateKeyOptions,
  type Keystore,
  type KeystoreSignArgs,
  MemoryKeystore,
} from "keri/controller";
import { MemoryStore } from "keri/store";
import { Witness } from "keri/witness";

/** What a browser would have, with keys that cannot be exported */
class WebCryptoKeystore implements Keystore {
  readonly #keys = new Map<string, CryptoKey>();

  async create({ nonTransferable }: CreateKeyOptions = {}): Promise<string> {
    const key = (await crypto.subtle.generateKey("Ed25519", false, ["sign"])) as CryptoKeyPair;
    const publicKey = encodePublicKey(await crypto.subtle.exportKey("raw", key.publicKey), { nonTransferable });
    this.#keys.set(publicKey, key.privateKey);
    return publicKey;
  }

  async list(): Promise<string[]> {
    return [...this.#keys.keys()];
  }

  async sign({ publicKey, payload }: KeystoreSignArgs): Promise<ArrayBuffer> {
    return crypto.subtle.sign("Ed25519", this.#keys.get(publicKey) as CryptoKey, Uint8Array.from(payload));
  }
}

describe("keri/controller", () => {
  test("incepts and rotates with a witness that it finds by its OOBI", async () => {
    const witness = new Witness({
      privateKey: generateKeyPair().privateKey,
      url: "https://wan.example.com",
      store: new MemoryStore(),
    });
    const controller = new Controller({
      keystore: new MemoryKeystore(),
      store: new MemoryStore(),
      fetch: witness.fetch,
    });

    await controller.introduce(witness.oobi as string);
    const { id } = await controller.incept({ witnesses: [witness.id] });
    await controller.receipt(id);
    await controller.rotate(id);
    const { event } = await controller.receipt(id);

    assert.ok(event.complete);
    assert.equal((await controller.load(id)).state.sequence, 1);
  });

  test("signs with a keystore that you write", async () => {
    const controller = new Controller({ keystore: new WebCryptoKeystore(), store: new MemoryStore(), fetch });

    const { id } = await controller.incept();
    await controller.rotate(id);

    assert.equal((await controller.load(id)).state.sequence, 1);
  });
});
