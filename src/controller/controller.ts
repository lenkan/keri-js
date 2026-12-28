import {
  type Credential,
  digest,
  Identifier,
  type InceptArgs,
  type Issuance,
  type IssueArgs,
  type KeyEvent,
  type Registration,
  type Registry,
  type RegistryOptions,
  type Revocation,
  type RevokeOptions,
  type RotateArgs,
  type RoutedEvent,
  type Seal,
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
  anchors: readonly (Seal | { readonly seal: Seal })[];
}

export interface ControllerAnchorArgs {
  id: string;
  delegator: Identifier;
}

export interface ControllerIssueArgs extends IssueArgs {
  /** The issuer */
  id: string;
}

export interface ControllerRevokeArgs extends RevokeOptions {
  /** The issuer */
  id: string;
  /** The SAID of the credential */
  credential: string;
}

export interface ReceiptedEvent {
  readonly event: KeyEvent;
  readonly failures: readonly ReceiptFailure[];
}

/**
 * Makes identifiers with keys of its keystore, and stores their logs.
 *
 * `incept`, `rotate`, `interact`, `createRegistry`, `issue` and `revoke` sign an event and store it, and send it to
 * nobody. The event counts when it is complete, and until then no other can follow it.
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

  async incept(options: ControllerInceptOptions = {}): Promise<KeyEvent> {
    const { nonTransferable = false, ...rest } = options;
    const keys = [await this.#keystore.create({ nonTransferable })];
    const next = nonTransferable ? [] : [digest(await this.#keystore.create())];

    return this.#start(Identifier.incept({ ...rest, keys, next }));
  }

  /** To the next keys, which the last establishment event committed to */
  async rotate(id: string, options: ControllerRotateOptions = {}): Promise<KeyEvent> {
    const identifier = await this.#loadSettled(id);

    const keys = await this.#findNextKeys(identifier);
    const next: string[] = [];
    for (const _ of keys) {
      next.push(digest(await this.#keystore.create()));
    }

    return this.#start(identifier.rotate({ ...options, keys, next }));
  }

  async interact({ id, anchors }: ControllerInteractArgs): Promise<KeyEvent> {
    const identifier = await this.#loadSettled(id);
    return this.#start(identifier.interact(anchors));
  }

  /** Where `id` issues credentials */
  async createRegistry(id: string, options: RegistryOptions = {}): Promise<Registration> {
    const identifier = await this.#loadSettled(id);
    const registration = identifier.createRegistry(options);

    await this.#signWithKeys(registration);
    await this.#storage.saveRegistry(registration.vcp);
    await this.#claim(registration);
    return registration;
  }

  async issue({ id, ...args }: ControllerIssueArgs): Promise<Issuance> {
    const identifier = await this.#loadSettled(id);
    const issuance = identifier.issue(args);
    const { acdc, iss } = issuance;

    await this.#signWithKeys(issuance);
    await this.#storage.saveCredential(iss.body.i, [acdc, iss]);
    await this.#claim(issuance);
    return issuance;
  }

  async revoke({ id, credential: said, ...options }: ControllerRevokeArgs): Promise<Revocation> {
    const identifier = await this.#loadSettled(id);
    const revocation = identifier.revoke(await this.loadCredential(said), options);

    await this.#signWithKeys(revocation);
    await this.#storage.saveCredential(said, [revocation.rev]);
    await this.#claim(revocation);
    return revocation;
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
    const { failures } = await receiptor.collect(event);
    await this.#storage.saveLog(event);
    return { event, failures };
  }

  /**
   * Stores the log of the delegator, in which it has anchored the last event. When the log is at an OOBI, `introduce`
   * does the same.
   */
  async anchor({ id, delegator }: ControllerAnchorArgs): Promise<KeyEvent> {
    await this.#storage.saveLog(delegator);

    const event = await this.#loadLast(id);
    const incomplete = event.events.find(({ complete }) => !complete);
    if (incomplete && incomplete.missing.anchor !== null) {
      throw new Error(`${delegator.id} has not anchored ${incomplete.said}`);
    }
    return event;
  }

  /** Signs an exchange, a reply or a query, and stores nothing. A key event is only signed by what makes it. */
  async sign(message: RoutedEvent): Promise<RoutedEvent> {
    await this.#signWithKeys(message);
    return message;
  }

  /** The events that are complete. Throws when there are none. */
  async load(id: string): Promise<Identifier> {
    return requireIdentifier(id, await this.#storage.loadLog(id));
  }

  /** The last event, when it is not complete */
  async loadPending(id: string): Promise<KeyEvent | null> {
    return (await this.#storage.loadLog(id)).pending;
  }

  /** Throws until the event that anchors it is complete. */
  async loadRegistry(id: string): Promise<Registry> {
    const registry = await this.#storage.loadRegistry(id);
    if (!registry) {
      throw new Error(`There is no registry ${id}`);
    }
    return registry;
  }

  /** Throws until the event that anchors its issuance is complete. It is issued until the one of a revocation is. */
  async loadCredential(said: string): Promise<Credential> {
    const credential = await this.#storage.loadCredential(said);
    if (!credential) {
      throw new Error(`There is no credential ${said}`);
    }
    return credential;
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

  async #start(event: KeyEvent): Promise<KeyEvent> {
    await this.#signWithKeys(event);
    await this.#claim(event);
    // Loaded, since a delegator can have anchored it already
    return this.#loadLast(event.id);
  }

  /**
   * Before anyone else sees the event, since two with the same sequence number is duplicity, also when they are made by
   * two processes. What it anchors must be stored already, or it is lost when the process stops here.
   */
  async #claim(event: KeyEvent): Promise<void> {
    if (!(await this.#storage.claim(event))) {
      throw new Error(`Another event ${event.sequence} of ${event.id} was made at the same time`);
    }
  }

  async #signWithKeys(event: KeyEvent | RoutedEvent): Promise<void> {
    const held = await this.#keystore.list();

    for (const publicKey of event.missing.signatures) {
      if (held.includes(publicKey)) {
        const signature = await this.#keystore.sign({ publicKey, payload: event.raw });
        event.sign({ publicKey, signature });
      }
    }

    const { signatures } = event.missing;
    if (signatures.length > 0) {
      throw new Error(`The keystore does not have ${signatures.join(", ")}`);
    }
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
      throw new Error(`Event ${log.pending.sequence} of ${id} is not complete, and no other can follow it`);
    }
    return identifier;
  }

  async #loadLast(id: string): Promise<KeyEvent> {
    const log = await this.#storage.loadLog(id);
    return log.pending ?? readLast(requireIdentifier(id, log));
  }
}

function requireIdentifier(id: string, { identifier, pending }: StoredLog): Identifier {
  if (!identifier) {
    throw new Error(pending ? `The inception of ${id} is not complete` : `There is no log of ${id}`);
  }
  return identifier;
}

function readLast({ events }: Identifier): KeyEvent {
  return events[events.length - 1];
}

/** Who the OOBI is of. The header says so when the URL does not. */
function findSubject(oobi: string, response: Response): string | null {
  const parts = new URL(oobi).pathname.split("/");
  return parts.find((part) => /^[A-Za-z0-9_-]{44}$/.test(part)) ?? response.headers.get("Keri-Aid");
}
