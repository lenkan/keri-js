import type { EventSeal, Identifier } from "../identifiers/main.ts";
import { type KeriMessage, type RegistryMessage, signedBody, verifyEventSaid } from "../messages/main.ts";
import { createRegistryInception } from "./registry-event.ts";
import { finish, PendingTransaction, seal } from "./transaction.ts";

/** Not signed. It counts when the issuer has anchored its seal, and `Registry.from` then takes it. */
export interface PendingRegistry {
  /** Of the registry */
  readonly id: string;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
}

export interface RegistryOptions {
  /** Makes the identifier of the registry. Random when left out. */
  nonce?: string;
}

/** Where an issuer issues and revokes credentials. Its inception is anchored in the log of the issuer. */
export class Registry {
  readonly id: string;
  readonly issuer: string;
  readonly #messages: readonly KeriMessage[];

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: PendingRegistry, issuer: Identifier) {
    if (!(event instanceof PendingRegistryEvent)) {
      throw new Error("Not a pending registry made by keri");
    }
    this.#messages = finish(event.transaction, issuer);
    this.id = event.id;
    this.issuer = event.transaction.issuer;
  }

  /**
   * A new registry, pending until the issuer has anchored it: `from` makes the `Registry`. Throws on an issuer in
   * version 2, whose registries, credentials and grants are not supported yet.
   */
  static incept(issuer: Identifier, options: RegistryOptions = {}): PendingRegistry {
    const { id, state } = issuer;
    if (state.version !== 1) {
      throw new Error(`${id} is in version ${state.version}, and registries are only supported in version 1`);
    }

    return pendingRegistry(id, createRegistryInception({ issuer: id, nonce: options.nonce }));
  }

  /** Throws when the issuer has not anchored it. */
  static from(event: PendingRegistry, issuer: Identifier): Registry {
    return new Registry(event, issuer);
  }

  get messages(): readonly KeriMessage[] {
    return this.#messages;
  }
}

class PendingRegistryEvent extends PendingTransaction<readonly KeriMessage[]> implements PendingRegistry {
  get id(): string {
    return signedBody(this.transaction.event).i;
  }
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: Identifier): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifyEventSaid(body);
  return Registry.from(pendingRegistry(body.ii, event), issuer);
}

function pendingRegistry(issuer: string, event: RegistryMessage): PendingRegistry {
  return new PendingRegistryEvent({
    issuer,
    event,
    before: [],
    finish: (anchoring) => [seal(event, anchoring)],
  });
}
