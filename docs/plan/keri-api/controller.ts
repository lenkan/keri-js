// keri/controller: an application that has signing keys, and manages any number of identifiers whose keys
// are all in its keystore. It is written with nothing but the public API of `keri`.
//
// A group of identifiers (`group`, `join`) comes later, on top of this. Until then multisig is done with
// `keri` directly, as in program 3.
//
// What does not need a private key, the latest log or a witness is not in here. Registries, credentials,
// IPEX and mailboxes are outside.

import {
  digest,
  encode,
  type InceptArgs,
  incept,
  type KeyEventLog,
  type KeyEventMessage,
  type PendingEvent,
  propose,
  type RotateArgs,
  type Seal,
  type Signature,
  verify,
} from "keri";
import { collectReceipts } from "./receiptor.js";

/** Where the private keys are. They never leave it. */
export interface Keystore {
  /** Creates and stores a key, and gives the public key */
  create(options?: { nonTransferable?: boolean }): Promise<string>;
  /** The public keys it can sign with */
  list(): Promise<string[]>;
  sign(publicKey: string, raw: Uint8Array): Promise<string | Uint8Array>;
}

/** A part of the `Store` of keri/witness, so the same adapters work for both */
export interface Store {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  /** Atomic. False when the key exists. */
  create(key: string, value: string): Promise<boolean>;
  /** In the order of the keys */
  scan(prefix: string): AsyncIterable<{ key: string; value: string }>;
}

export interface ControllerOptions {
  keystore: Keystore;
  store: Store;
  /** The global `fetch` when left out */
  fetch?: (request: Request) => Promise<Response>;
}

/** The controller makes the keys. */
export type ControllerInceptArgs = Omit<InceptArgs, "keys" | "next"> & { nonTransferable?: boolean };
export type ControllerRotateArgs = Omit<RotateArgs, "keys" | "next">;

interface Signable<T> {
  readonly raw: Uint8Array;
  readonly missing: { signatures: string[] };
  addSignature(signature: Signature): T;
}

export class Controller {
  readonly #keystore: Keystore;
  readonly #store: Store;
  readonly #fetch: (request: Request) => Promise<Response>;

  constructor(options: ControllerOptions) {
    this.#keystore = options.keystore;
    this.#store = options.store;
    this.#fetch = options.fetch ?? ((request) => fetch(request));
  }

  // ---- Making events. They are signed and stored, and sent to nobody.

  async incept(args: ControllerInceptArgs = {}): Promise<PendingEvent> {
    const { nonTransferable, ...rest } = args;
    const keys = [await this.#keystore.create({ nonTransferable })];
    const next = nonTransferable ? [] : [await this.#createNext()];

    return this.#start(incept({ ...rest, keys, next }));
  }

  async rotate(identifier: string, args: ControllerRotateArgs = {}): Promise<PendingEvent> {
    const log = await this.#loadComplete(identifier);
    const keys = await this.#findNext(log);
    const next = await Promise.all(keys.map(() => this.#createNext()));

    return this.#start(log.rotate({ ...args, keys, next }));
  }

  async interact(identifier: string, args: { anchors: Seal[] }): Promise<PendingEvent> {
    const log = await this.#loadComplete(identifier);
    return this.#start(log.interact(args));
  }

  // ---- Adding what is missing. The event counts as soon as it is complete.

  /** Sends the last event to its witnesses. Also when it is complete, to get the receipts that are left. */
  async receipt(identifier: string): Promise<PendingEvent> {
    const event = await this.#loadLast(identifier);
    const receipts = await collectReceipts(event, {
      findWitness: (witness) => this.#store.get(`location:${witness}`),
      fetch: this.#fetch,
    });

    return this.#save(event.addReceipt(...receipts));
  }

  /** The log of the delegator, when it has approved the last event */
  async addAnchor(identifier: string, delegator: KeyEventLog): Promise<PendingEvent> {
    const event = await this.#loadLast(identifier);
    await this.#saveLog(delegator);

    return this.#save(event.addAnchor(delegator));
  }

  /** Adds the missing signatures that it has the keys for, to an exchange or a reply. Stores nothing. */
  async sign<T extends Signable<T>>(item: T): Promise<T> {
    const held = await this.#keystore.list();
    const wanted = item.missing.signatures.filter((publicKey) => held.includes(publicKey));
    const signatures = await Promise.all(
      wanted.map(async (publicKey) => ({ publicKey, signature: await this.#keystore.sign(publicKey, item.raw) })),
    );

    return signatures.reduce((signed: T, signature) => signed.addSignature(signature), item);
  }

  // ---- Reading

  /** The part of the log that is complete */
  async load(identifier: string): Promise<KeyEventLog> {
    const { log } = await this.#read(identifier);
    if (!log) {
      throw new Error(`No complete log for ${identifier}`);
    }
    return log;
  }

  /** The event that is not complete, if there is one. Nothing can follow it until it is. */
  async loadPending(identifier: string): Promise<PendingEvent | null> {
    return (await this.#read(identifier)).pending;
  }

  /** Stores the log of someone else, and where it is when it is a witness. Gives the identifier. */
  async introduce(oobi: string): Promise<string> {
    const response = await this.#fetch(new Request(oobi));
    const identifier = response.headers.get("Keri-Aid");
    const { logs, messages, problems } = await verify([await response.text()]);
    if (!response.ok || !identifier || !logs.has(identifier)) {
      throw new Error(`No valid log at ${oobi}: ${problems.join(", ")}`);
    }

    for (const log of logs.values()) {
      await this.#saveLog(log);
    }

    for (const { route, sender, data } of messages) {
      if (route === "/loc/scheme" && data.eid === sender && typeof data.url === "string") {
        await this.#store.put(`location:${sender}`, data.url);
      }
    }

    return identifier;
  }

  // ---- Inside

  // There is one prefix for an identifier. `verify` decides on every load what is complete and what is
  // pending, so a crash between two writes cannot make a pending event look complete.

  async #start(event: PendingEvent): Promise<PendingEvent> {
    const signed = await this.sign(event);

    // Before anyone else sees it, and only if there is no other event there. Two events with the same
    // sequence number is duplicity, also when they come from two processes with the same store.
    if (!(await this.#store.create(eventKey(signed.message, "event"), text(signed.message)))) {
      throw new Error("Another event was made at the same time");
    }

    return signed;
  }

  async #loadComplete(identifier: string): Promise<KeyEventLog> {
    const { log, pending } = await this.#read(identifier);
    if (!log || pending) {
      throw new Error("The last event is not complete");
    }
    return log;
  }

  async #loadLast(identifier: string): Promise<PendingEvent> {
    const { log, pending } = await this.#read(identifier);
    const last = log?.messages.at(-1);
    if (pending) {
      return pending;
    }
    if (!last) {
      throw new Error(`Nothing is stored for ${identifier}`);
    }
    return propose(last, log);
  }

  async #read(identifier: string): Promise<{ log: KeyEventLog | null; pending: PendingEvent | null }> {
    const entries = await Array.fromAsync(this.#store.scan(`log:${identifier}:`));
    const stream = entries.map((entry) => entry.value).join("");

    let result = await verify([stream]);
    const delegator = result.pending.get(identifier)?.state.delegator;
    if (delegator) {
      const { log } = await this.#read(delegator);
      result = await verify([...(log ? [log] : []), stream]);
    }

    return { log: result.logs.get(identifier) ?? null, pending: result.pending.get(identifier) ?? null };
  }

  async #save(event: PendingEvent): Promise<PendingEvent> {
    await this.#saveMessage(event.message);
    return event;
  }

  async #saveLog(log: KeyEventLog): Promise<void> {
    for (const message of log.messages) {
      await this.#saveMessage(message);
    }
  }

  /** Each copy has its own key, so two that arrive at once do not replace each other. `verify` merges them. */
  async #saveMessage(message: KeyEventMessage): Promise<void> {
    const stream = text(message);
    await this.#store.put(eventKey(message, digest(stream)), stream);
  }

  async #createNext(): Promise<string> {
    return digest(await this.#keystore.create());
  }

  async #findNext(log: KeyEventLog): Promise<string[]> {
    const held = await this.#keystore.list();
    return log.state.next.map((wanted) => {
      const key = held.find((publicKey) => digest(publicKey) === wanted);
      if (!key) {
        throw new Error("The keystore does not have the next key");
      }
      return key;
    });
  }
}

function eventKey(message: KeyEventMessage, part: string): string {
  return `log:${message.identifier}:${message.sequence.toString().padStart(16, "0")}:${part}`;
}

function text(message: KeyEventMessage): string {
  return new TextDecoder().decode(encode([message]));
}
