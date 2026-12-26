import { type KeriMessage, type RegistryMessage, signedBody, verifyEventSaid } from "../events/main.ts";
import type { EventSeal } from "../key-events/main.ts";
import * as Registries from "../registries/main.ts";
import type { Identifier } from "./identifier.ts";
import { anchorTransaction, finish, PendingTransaction, seal } from "./transaction.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingRegistry {
  /** Of the registry */
  readonly id: string;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingRegistry;
}

/** Where an issuer issues and revokes credentials. Its inception is anchored in the log of the issuer. */
export class Registry {
  readonly id: string;
  readonly issuer: string;
  readonly #messages: readonly KeriMessage[];

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingRegistry) {
    if (!(event instanceof PendingRegistryEvent)) {
      throw new Error("Not a pending registry made by keri");
    }
    this.#messages = finish(event.transaction);
    this.id = event.id;
    this.issuer = event.transaction.issuer;
  }

  /** Throws when it is not anchored. */
  static from(event: PendingRegistry): Registry {
    return new Registry(event);
  }

  get messages(): readonly KeriMessage[] {
    return this.#messages;
  }
}

export interface RegistryOptions {
  /** Makes the identifier of the registry. Random when left out. */
  nonce?: string;
}

class PendingRegistryEvent extends PendingTransaction<readonly KeriMessage[]> implements PendingRegistry {
  get id(): string {
    return signedBody(this.transaction.event).i;
  }

  anchor(issuer: Identifier): PendingRegistry {
    return new PendingRegistryEvent(anchorTransaction(this.transaction, issuer));
  }
}

/** Throws on an issuer in version 2, whose registries, credentials and grants are not supported yet. */
export function createRegistry(issuer: Identifier, options: RegistryOptions = {}): PendingRegistry {
  const { id, state } = issuer;
  if (state.version !== 1) {
    throw new Error(`${id} is in version ${state.version}, and registries are only supported in version 1`);
  }

  return pendingRegistry(id, Registries.incept({ issuer: id, nonce: options.nonce }));
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: Identifier): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifyEventSaid(body);
  return Registry.from(pendingRegistry(body.ii, event).anchor(issuer));
}

function pendingRegistry(issuer: string, event: RegistryMessage): PendingRegistry {
  return new PendingRegistryEvent({
    issuer,
    event,
    before: [],
    finish: (anchoring) => [seal(event, anchoring)],
    anchoring: null,
  });
}
