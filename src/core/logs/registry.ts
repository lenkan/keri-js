import {
  attachSourceSeal,
  createInteraction,
  createRegistryInception,
  createSeal,
  type KeriMessage,
  type KeyEventMessage,
  type RegistryInceptionEventBody,
  type RegistryMessage,
  signedBody,
  verifyEventSaid,
} from "../messages/main.ts";
import { KeyEvent } from "./key-event.ts";
import { type Entries, findAnchoringEntry, follow, lastEntry } from "./key-event-log.ts";

export interface RegistryOptions {
  /** Makes the identifier of the registry. Random when left out. */
  nonce?: string;
}

/** Where an issuer issues and revokes credentials. Its inception is anchored in the log of the issuer. */
export class Registry {
  readonly id: string;
  readonly issuer: string;
  readonly #messages: readonly KeriMessage[];

  constructor(id: string, issuer: string, messages: readonly KeriMessage[]) {
    this.id = id;
    this.issuer = issuer;
    this.#messages = messages;
  }

  get messages(): readonly KeriMessage[] {
    return this.#messages;
  }
}

/** The key event that anchors a new registry */
export class Registration extends KeyEvent {
  /** The inception of the registry. It is not in `messages`, which are the key event log. */
  readonly vcp: RegistryMessage<RegistryInceptionEventBody>;

  constructor(entries: Entries, vcp: RegistryMessage<RegistryInceptionEventBody>) {
    super(entries);
    this.vcp = vcp;
  }
}

/** Throws on a log in version 2, whose registries, credentials and grants are not supported yet. */
export function createRegistry(issuer: Entries, options: RegistryOptions): Registration {
  const { id } = requireVersion1(issuer);
  const vcp = createRegistryInception({ issuer: id, nonce: options.nonce });
  return new Registration(anchorIn(issuer, vcp), vcp);
}

/** A registry, from its inception and the log of its issuer. Throws when the issuer has not anchored it. */
export function loadRegistry(event: RegistryMessage, issuer: Entries): Registry {
  const body = signedBody(event);
  if (body.t !== "vcp") {
    throw new Error(`A ${body.t} is not a registry inception`);
  }
  verifyEventSaid(body);
  requireIssuer(issuer, body.ii);

  return new Registry(body.i, body.ii, [attachAnchor(event, requireAnchoring(issuer, event))]);
}

/** Throws when the log is not the one of `id`. */
export function requireIssuer(issuer: Entries, id: string): void {
  const { state } = lastEntry(issuer);
  if (state.id !== id) {
    throw new Error(`The issuer is ${id}, not ${state.id}`);
  }
}

/** Throws unless the log can have registries, and gives its state. */
export function requireVersion1(issuer: Entries): { readonly id: string } {
  const { state } = lastEntry(issuer);
  if (state.version !== 1) {
    throw new Error(`${state.id} is in version ${state.version}, and registries are only supported in version 1`);
  }
  return state;
}

/** Throws when the log has not anchored the registry. */
export function requireRegistry(issuer: Entries, registry: string): void {
  // The identifier of a registry is the SAID of its inception
  if (!findAnchoringEntry(issuer, { i: registry, s: "0", d: registry })) {
    throw new Error(`${lastEntry(issuer).state.id} has not anchored registry ${registry}`);
  }
}

// Registry events are not signed, and count when the issuer has anchored them.

/** The log, with an interaction that anchors `event` */
export function anchorIn(issuer: Entries, event: RegistryMessage): Entries {
  return follow(issuer, createInteraction(lastEntry(issuer).state, [createSeal(event)]));
}

export function requireAnchoring(issuer: Entries, event: RegistryMessage): KeyEventMessage {
  const body = signedBody(event);
  const anchoring = findAnchoringEntry(issuer, body);
  if (!anchoring) {
    throw new Error(`${lastEntry(issuer).state.id} has not anchored ${body.d}`);
  }
  return anchoring.message;
}

/** Points `event` at the key event that anchors it */
export function attachAnchor<M extends RegistryMessage>(event: M, anchoring: KeyEventMessage): M {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchoring);
}
