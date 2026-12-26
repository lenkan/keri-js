import { decodeUtf8 } from "../cesr/main.ts";
import {
  digest,
  encode,
  type Identifier,
  type KeyEventMessage,
  type PendingEvent,
  type SignedMessage,
  type Verification,
  verify,
} from "../core/main.ts";
import type { Store } from "../store/main.ts";

/** So that the order of the keys is the order of the events */
const ORDINAL_WIDTH = 16;

const SCHEMES = ["https", "http"];

export interface StoredLog {
  readonly identifier: Identifier | null;
  readonly pending: PendingEvent | null;
}

interface StoredLocation {
  /** Empty when the witness has withdrawn it */
  url: string;
  timestamp: string;
}

function logPrefix(id: string): string {
  return `log:${id}:`;
}

function eventKey(id: string, sequence: number): string {
  return `${logPrefix(id)}${sequence.toString(16).padStart(ORDINAL_WIDTH, "0")}`;
}

function locationKey(id: string, scheme: string): string {
  return `location:${id}:${scheme}`;
}

/**
 * The first copy of an event is under its sequence number, and is never replaced. Copies with other signatures and
 * receipts are next to it, each under its own digest, so that two that arrive at once are both kept.
 *
 * Nothing says that an event is complete. Every load verifies the log and works it out, so stopping between two
 * writes does no harm.
 */
export class ControllerStorage {
  readonly #store: Store;

  constructor(store: Store) {
    this.#store = store;
  }

  /**
   * Stores an event as the only one there can be at its sequence number. False when there is one already, even the
   * same one: whoever made that is the one to go on with it.
   */
  async claim(event: PendingEvent): Promise<boolean> {
    return this.#store.create(eventKey(event.id, event.state.sequence), encodeText(event.message));
  }

  /** Throws when it disagrees with an event that is stored */
  async saveLog(log: Identifier | PendingEvent): Promise<void> {
    for (const [index, message] of log.messages.entries()) {
      const key = eventKey(log.id, index);
      const text = encodeText(message);
      if (await this.#store.create(key, text)) {
        continue;
      }

      const first = await this.#store.get(key);
      if (!first?.startsWith(decodeUtf8(message.raw))) {
        throw new Error(`Event ${log.events[index].digest} of ${log.id} disagrees with the one that is stored`);
      }
      if (first !== text) {
        await this.#store.put(`${key}:${digest(text)}`, text);
      }
    }
  }

  async loadLog(id: string): Promise<StoredLog> {
    let text = "";
    for await (const { value } of this.#store.scan(logPrefix(id))) {
      text += value;
    }

    const { identifiers, pending } = await this.verify(text);
    return { identifier: identifiers.get(id) ?? null, pending: pending.get(id) ?? null };
  }

  /** With the stored log of each delegator that something in `text` waits for */
  async verify(text: string): Promise<Verification> {
    const result = await verify([text]);
    const wanted = new Set(Array.from(result.pending.values(), ({ state }) => state.delegator));

    const delegators: Identifier[] = [];
    for (const id of wanted) {
      const { identifier } = id === null ? { identifier: null } : await this.loadLog(id);
      if (identifier) {
        delegators.push(identifier);
      }
    }
    return delegators.length === 0 ? result : verify([...delegators, text]);
  }

  /** Where a witness says that it is. An old message does not replace a newer one. */
  async saveLocation({ sender, data, timestamp }: SignedMessage): Promise<void> {
    const { eid, scheme, url } = data;
    if (eid !== sender || typeof scheme !== "string" || !SCHEMES.includes(scheme) || typeof url !== "string") {
      return;
    }

    const key = locationKey(sender, scheme);
    const stored = await this.#store.get(key);
    if (stored && new Date((JSON.parse(stored) as StoredLocation).timestamp) >= timestamp) {
      return;
    }
    const location: StoredLocation = { url, timestamp: timestamp.toISOString() };
    await this.#store.put(key, JSON.stringify(location));
  }

  async loadLocation(id: string): Promise<string | null> {
    for (const scheme of SCHEMES) {
      const stored = await this.#store.get(locationKey(id, scheme));
      const url = stored && (JSON.parse(stored) as StoredLocation).url;
      if (url) {
        return url;
      }
    }
    return null;
  }
}

function encodeText(message: KeyEventMessage): string {
  return decodeUtf8(encode([message]));
}
