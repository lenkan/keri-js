import { generateKeyPair, type KeyPair } from "../core/main.ts";
import type { CreateKeyOptions, Keystore, KeystoreSignArgs } from "./keystore.ts";

/** For tests and for trying things out. The keys are gone when the process ends, and the identifiers with them. */
export class MemoryKeystore implements Keystore {
  readonly #keys = new Map<string, KeyPair>();

  async create(options: CreateKeyOptions = {}): Promise<string> {
    const key = generateKeyPair({ nonTransferable: options.nonTransferable });
    this.#keys.set(key.publicKey, key);
    return key.publicKey;
  }

  async list(): Promise<readonly string[]> {
    return [...this.#keys.keys()];
  }

  async sign({ publicKey, payload }: KeystoreSignArgs): Promise<string> {
    const key = this.#keys.get(publicKey);
    if (!key) {
      throw new Error(`There is no key ${publicKey}`);
    }
    return key.sign(payload).signature;
  }
}
