import { generateKeyPair } from "keri";
import { createReceiptor, MemoryStore, type Receiptor, Witness } from "keri/witness";

export interface NamedWitness {
  readonly name: string;
  readonly identifier: string;
}

/** Real witnesses, which are called instead of being sent a request. The addresses do not exist. */
export class Network {
  readonly witnesses: readonly NamedWitness[];
  readonly receiptor: Receiptor;
  readonly #servers = new Map<string, Witness>();
  readonly #down = new Set<string>();

  constructor(names: readonly string[]) {
    const urls: Record<string, string> = {};

    this.witnesses = names.map((name) => {
      const url = `https://${name.toLowerCase()}.example.com`;
      const witness = new Witness({ privateKey: generateKeyPair().privateKey, url, store: new MemoryStore() });
      this.#servers.set(url, witness);
      urls[witness.identifier] = url;
      return { name, identifier: witness.identifier };
    });

    this.receiptor = createReceiptor({ fetch: (request) => this.#fetch(request), witnesses: urls });
  }

  setOnline(identifier: string, online: boolean): void {
    if (online) {
      this.#down.delete(identifier);
    } else {
      this.#down.add(identifier);
    }
  }

  async #fetch(request: Request): Promise<Response> {
    const witness = this.#servers.get(new URL(request.url).origin);
    if (!witness || this.#down.has(witness.identifier)) {
      throw new TypeError("The witness is offline");
    }
    return witness.fetch(request);
  }
}
