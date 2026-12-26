import {
  digest,
  type Identifier,
  type InceptArgs,
  incept,
  type PendingEvent,
  type PendingMessage,
  propose,
  type RotateArgs,
  type Seal,
  type Signature,
  SignedMessage,
} from "../core/main.ts";
import type { Store } from "../store/main.ts";
import { ControllerStorage, type StoredLog } from "./controller-storage.ts";
import type { Keystore } from "./keystore.ts";
import { createReceiptor, type ReceiptFailure } from "./receiptor.ts";
import { readRejection } from "./request.ts";

export interface ControllerOptions {
  keystore: Keystore;
  /** The logs, and where the witnesses are. Several processes can share it, with the same keystore. */
  store: Store;
  fetch: (request: Request) => Promise<Response>;
  /** For each request, in milliseconds. 5000 when left out. */
  timeout?: number;
}

/** The controller makes the keys, one at a time */
export interface ControllerInceptOptions extends Omit<InceptArgs, "keys" | "threshold" | "next" | "nextThreshold"> {
  /** It can never rotate */
  nonTransferable?: boolean;
}

export type ControllerRotateOptions = Omit<RotateArgs, "keys" | "threshold" | "next" | "nextThreshold">;

export interface ControllerInteractArgs {
  id: string;
  anchors: readonly Seal[];
}

export interface ControllerAnchorArgs {
  id: string;
  delegator: Identifier;
}

export interface ReceiptedEvent {
  readonly event: PendingEvent;
  readonly failures: readonly ReceiptFailure[];
}

interface Signable<T> {
  readonly raw: Uint8Array;
  readonly missing: { readonly signatures: readonly string[] };
  sign(by: Signature): T;
}

/**
 * Makes identifiers with keys of its keystore, and stores their logs. It takes the `id` of an identifier and not an
 * `Identifier`, since one that you hold may be old.
 *
 * `incept`, `rotate` and `interact` sign an event and store it, and send it to nobody. The event counts when it is
 * complete, and until then no other can follow it.
 */
export class Controller {
  readonly #keystore: Keystore;
  readonly #storage: ControllerStorage;
  readonly #fetch: ControllerOptions["fetch"];
  readonly #timeout: number;

  constructor(options: ControllerOptions) {
    this.#keystore = options.keystore;
    this.#storage = new ControllerStorage(options.store);
    // The one of a browser throws when it is called as a method of something else
    const { fetch } = options;
    this.#fetch = (request) => fetch(request);
    this.#timeout = options.timeout ?? 5000;
  }

  async incept(options: ControllerInceptOptions = {}): Promise<PendingEvent> {
    const { nonTransferable = false, ...rest } = options;
    const keys = [await this.#keystore.create({ nonTransferable })];
    const next = nonTransferable ? [] : [digest(await this.#keystore.create())];

    return this.#start(incept({ ...rest, keys, next }));
  }

  /** To the next keys, which the last establishment event committed to */
  async rotate(id: string, options: ControllerRotateOptions = {}): Promise<PendingEvent> {
    const identifier = await this.#loadSettled(id);

    const keys = await this.#findNextKeys(identifier);
    const next: string[] = [];
    for (const _ of keys) {
      next.push(digest(await this.#keystore.create()));
    }

    return this.#start(identifier.rotate({ ...options, keys, next }));
  }

  async interact({ id, anchors }: ControllerInteractArgs): Promise<PendingEvent> {
    const identifier = await this.#loadSettled(id);
    return this.#start(identifier.interact(anchors));
  }

  /**
   * Asks the witnesses for receipts of the last event, and stores them. They must have been introduced. Does not throw
   * when a witness fails: call it again to retry, also when the event is complete, to get the receipts that are left.
   */
  async receipt(id: string): Promise<ReceiptedEvent> {
    const event = await this.#loadLast(id);

    const witnesses: Record<string, string> = {};
    for (const witness of new Set(event.events.flatMap(({ state }) => state.witnesses))) {
      const url = await this.#storage.loadLocation(witness);
      if (url) {
        witnesses[witness] = url;
      }
    }

    const receiptor = createReceiptor({ fetch: this.#fetch, witnesses, timeout: this.#timeout });
    const { receipts, failures } = await receiptor.collect(event);
    const receipted = event.attach(...receipts);
    await this.#storage.saveLog(receipted);
    return { event: receipted, failures };
  }

  /**
   * Stores the log of the delegator, in which it has anchored the last event. When the log is at an OOBI, `introduce`
   * does the same.
   */
  async anchor({ id, delegator }: ControllerAnchorArgs): Promise<PendingEvent> {
    await this.#storage.saveLog(delegator);

    const event = await this.#loadLast(id);
    if (event.missing.anchor !== null) {
      throw new Error(`${delegator.id} has not anchored ${event.missing.event}`);
    }
    return event;
  }

  /** Signs an exchange, a reply or a query, and stores nothing. An event is only signed by what makes it. */
  async sign(message: PendingMessage): Promise<SignedMessage> {
    return SignedMessage.from(await this.#signWithKeys(message));
  }

  /** The events that are complete. Throws when there are none. */
  async load(id: string): Promise<Identifier> {
    return requireIdentifier(id, await this.#storage.loadLog(id));
  }

  /** The last event, when it is not complete */
  async loadPending(id: string): Promise<PendingEvent | null> {
    return (await this.#storage.loadLog(id)).pending;
  }

  /** Stores the log of someone else, such as a witness or a delegator, and where it is. Call it again for what is new. */
  async introduce(oobi: string): Promise<Identifier> {
    const response = await this.#fetch(new Request(oobi, { signal: AbortSignal.timeout(this.#timeout) }));
    if (!response.ok) {
      throw await readRejection(response);
    }

    const { identifiers, changed, messages, problems } = await this.#storage.verify(await response.text());
    const id = findSubject(oobi, response);
    if (!id || !identifiers.has(id)) {
      const details = problems.map(({ detail }) => detail).join(", ");
      throw new Error(`There is no complete log of ${id ?? "anyone"} at ${oobi}${details && `: ${details}`}`);
    }

    for (const identifier of identifiers.values()) {
      if (changed.has(identifier.id)) {
        await this.#storage.saveLog(identifier);
      }
    }
    for (const message of messages) {
      if (message.kind === "reply" && message.route === "/loc/scheme") {
        await this.#storage.saveLocation(message);
      }
    }

    return this.load(id);
  }

  async #start(event: PendingEvent): Promise<PendingEvent> {
    const signed = await this.#signWithKeys(event);
    if (signed.missing.signatures.length > 0) {
      throw new Error(`The keystore does not have ${signed.missing.signatures.join(", ")}`);
    }

    // Before anyone else sees it. Two events with the same sequence number is duplicity, also when they are made by
    // two processes.
    if (!(await this.#storage.claim(signed))) {
      throw new Error(`Another event ${signed.state.sequence} of ${signed.id} was made at the same time`);
    }
    // Loaded, since a delegator can have anchored it already
    return this.#loadLast(signed.id);
  }

  async #signWithKeys<T extends Signable<T>>(item: T): Promise<T> {
    const held = await this.#keystore.list();

    let signed = item;
    for (const publicKey of item.missing.signatures) {
      if (held.includes(publicKey)) {
        const signature = await this.#keystore.sign({ publicKey, payload: item.raw });
        signed = signed.sign({ publicKey, signature });
      }
    }
    return signed;
  }

  async #findNextKeys(identifier: Identifier): Promise<string[]> {
    const held = await this.#keystore.list();
    return identifier.state.next.map((commitment) => {
      const key = held.find((publicKey) => digest(publicKey) === commitment);
      if (!key) {
        throw new Error(`The keystore does not have the next key of ${identifier.id}`);
      }
      return key;
    });
  }

  /** The log, when another event can follow it */
  async #loadSettled(id: string): Promise<Identifier> {
    const log = await this.#storage.loadLog(id);
    const identifier = requireIdentifier(id, log);
    if (log.pending) {
      throw new Error(`Event ${log.pending.state.sequence} of ${id} is not complete, and no other can follow it`);
    }
    return identifier;
  }

  async #loadLast(id: string): Promise<PendingEvent> {
    const log = await this.#storage.loadLog(id);
    return log.pending ?? reopen(requireIdentifier(id, log));
  }
}

function requireIdentifier(id: string, { identifier, pending }: StoredLog): Identifier {
  if (!identifier) {
    throw new Error(pending ? `The inception of ${id} is not complete` : `There is no log of ${id}`);
  }
  return identifier;
}

/** The last event of the log, to add receipts to */
function reopen(identifier: Identifier): PendingEvent {
  return propose(identifier.messages[identifier.messages.length - 1], identifier);
}

/** Who the OOBI is of. The header says so when the URL does not. */
function findSubject(oobi: string, response: Response): string | null {
  const parts = new URL(oobi).pathname.split("/");
  return parts.find((part) => /^[A-Za-z0-9_-]{44}$/.test(part)) ?? response.headers.get("Keri-Aid");
}
