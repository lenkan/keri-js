import { type KeriMessage, type RegistryMessage, signedBody, verifyEventSaid } from "../events/main.ts";
import { attachSourceSeal, type EventSeal } from "../key-events/main.ts";
import * as Registries from "../registries/main.ts";
import type { Identifier } from "./identifier.ts";
import { anchorTransaction, finish, PendingTransaction, requireAnchoring, seal } from "./transaction.ts";

/** Not signed. It counts when the issuer has anchored its seal. */
export interface PendingRegistry {
  /** Of the registry */
  readonly id: string;
  readonly seal: EventSeal;
  readonly messages: readonly KeriMessage[];
  /** The log of the issuer, where the anchor is looked up. Throws when it is not there. */
  anchor(issuer: Identifier): PendingRegistry;
}

export interface Registry {
  readonly id: string;
  readonly issuer: string;
  readonly messages: readonly KeriMessage[];
}

export interface RegistryOptions {
  /** Makes the identifier of the registry. Random when left out. */
  nonce?: string;
}

// Registries are only made here, so one that is not of this class was not anchored.
class RegistryLog implements Registry {
  readonly id: string;
  readonly issuer: string;
  readonly messages: readonly KeriMessage[];

  constructor(id: string, issuer: string, messages: readonly KeriMessage[]) {
    this.id = id;
    this.issuer = issuer;
    this.messages = messages;
  }
}

class PendingRegistryEvent extends PendingTransaction<Registry> implements PendingRegistry {
  get id(): string {
    return signedBody(this.transaction.event).i;
  }

  anchor(issuer: Identifier): PendingRegistry {
    return new PendingRegistryEvent(anchorTransaction(this.transaction, issuer));
  }
}

export const Registry: { from(event: PendingRegistry): Registry } = {
  from(event) {
    if (!(event instanceof PendingRegistryEvent)) {
      throw new Error("Not a pending registry made by keri");
    }
    return finish(event.transaction);
  },
};

/** Throws on an issuer in version 2, whose registries, credentials and grants are not supported yet. */
export function createRegistry(issuer: Identifier, options: RegistryOptions = {}): PendingRegistry {
  const { id, state } = issuer;
  if (state.version !== 1) {
    throw new Error(`${id} is in version ${state.version}, and registries are only supported in version 1`);
  }

  const event = Registries.incept({ issuer: id, nonce: options.nonce });
  return new PendingRegistryEvent({
    issuer: id,
    event,
    before: [],
    finish: (anchoring) => new RegistryLog(signedBody(event).i, id, [attachSourceSeal(event, anchoring)]),
    anchoring: null,
  });
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: Identifier): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }

  verifyEventSaid(body);
  if (body.ii !== issuer.id) {
    throw new Error(`The issuer is ${body.ii}, not ${issuer.id}`);
  }

  return new RegistryLog(body.i, body.ii, [seal(event, requireAnchoring(issuer, body))]);
}

export function isRegistry(value: object): value is Registry {
  return value instanceof RegistryLog;
}
