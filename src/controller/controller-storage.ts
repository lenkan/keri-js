import { decodeUtf8 } from "../cesr/main.ts";
import {
  type Credential,
  type CredentialMessage,
  digest,
  encode,
  type Identifier,
  type KeyEvent,
  type KeyEventMessage,
  type Problem,
  type Registry,
  type RegistryInceptionEventBody,
  type RegistryMessage,
  type RoutedEvent,
  type Verification,
  verify,
} from "../core/main.ts";
import type { Store } from "../store/main.ts";

/** So that the order of the keys is the order of the events */
const ORDINAL_WIDTH = 16;

const SCHEMES = ["https", "http"];

export interface StoredLog {
  readonly identifier: Identifier | null;
  readonly pending: KeyEvent | null;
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

function registryKey(id: string): string {
  return `registry:${id}`;
}

function credentialPrefix(said: string): string {
  return `credential:${said}:`;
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
  async claim(event: KeyEvent): Promise<boolean> {
    return this.#store.create(eventKey(event.id, event.sequence), encodeText(event.message));
  }

  /** Throws when it disagrees with an event that is stored */
  async saveLog(log: Identifier | KeyEvent): Promise<void> {
    for (const { said, sequence, message } of log.events) {
      const key = eventKey(log.id, sequence);
      const text = encodeText(message);
      if (await this.#store.create(key, text)) {
        continue;
      }

      const first = await this.#store.get(key);
      if (!first?.startsWith(decodeUtf8(message.raw))) {
        throw new Error(`Event ${said} of ${log.id} disagrees with the one that is stored`);
      }
      if (first !== text) {
        await this.#store.put(`${key}:${digest(text)}`, text);
      }
    }
  }

  async loadLog(id: string): Promise<StoredLog> {
    const { identifiers, pending } = await this.verify(await this.#readAll(logPrefix(id)));
    return { identifier: identifiers.get(id) ?? null, pending: pending.get(id) ?? null };
  }

  async saveRegistry(inception: RegistryMessage<RegistryInceptionEventBody>): Promise<void> {
    await this.#store.put(registryKey(inception.body.i), encodeText(inception));
  }

  /** Null when it is not stored. Throws when the log of the issuer does not have the event that anchors it. */
  async loadRegistry(id: string): Promise<Registry | null> {
    const text = await this.#store.get(registryKey(id));
    if (!text) {
      return null;
    }
    const { registries, problems } = await this.#verifyWithIssuer(text);
    return registries.get(id) ?? throwProblem(problems, id);
  }

  /** Each under its own digest: two processes can make a revocation at once, and only one of them gets anchored */
  async saveCredential(said: string, messages: readonly (CredentialMessage | RegistryMessage)[]): Promise<void> {
    for (const message of messages) {
      const text = encodeText(message);
      await this.#store.put(`${credentialPrefix(said)}${digest(text)}`, text);
    }
  }

  /** Null when it is not stored. Throws when the log of the issuer does not have the event that anchors it. */
  async loadCredential(said: string): Promise<Credential | null> {
    const text = await this.#readAll(credentialPrefix(said));
    if (!text) {
      return null;
    }
    const { credentials, problems } = await this.#verifyWithIssuer(text);
    return credentials.get(said) ?? throwProblem(problems, said);
  }

  /** With the stored log and registry of the issuer */
  async #verifyWithIssuer(text: string): Promise<Verification> {
    const { referenced } = await verify(text);

    let inceptions = "";
    const issuers: Identifier[] = [];
    for (const id of referenced) {
      inceptions += (await this.#store.get(registryKey(id))) ?? "";
      const { identifier } = await this.loadLog(id);
      if (identifier) {
        issuers.push(identifier);
      }
    }
    return verify(text + inceptions, issuers);
  }

  async #readAll(prefix: string): Promise<string> {
    let text = "";
    for await (const { value } of this.#store.scan(prefix)) {
      text += value;
    }
    return text;
  }

  /** With the stored log of each delegator that something in `text` waits for */
  async verify(text: string): Promise<Verification> {
    const result = await verify(text);
    const wanted = new Set(Array.from(result.pending.values(), ({ state }) => state.delegator));

    const delegators: Identifier[] = [];
    for (const id of wanted) {
      const { identifier } = id === null ? { identifier: null } : await this.loadLog(id);
      if (identifier) {
        delegators.push(identifier);
      }
    }
    return delegators.length === 0 ? result : verify(text, delegators);
  }

  /** Where a witness says that it is. An old message does not replace a newer one. */
  async saveLocation({ sender, data, timestamp }: RoutedEvent): Promise<void> {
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

function encodeText(message: KeyEventMessage | CredentialMessage | RegistryMessage): string {
  return decodeUtf8(encode([message]));
}

function throwProblem(problems: readonly Problem[], subject: string): never {
  const details = problems.filter((problem) => problem.subject === subject).map(({ detail }) => detail);
  throw new Error(`${subject} is not complete: ${details.join(", ")}`);
}
