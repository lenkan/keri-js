import {
  createExchange,
  createInception,
  createInteraction,
  createQuery,
  createReply,
  createRotation,
  type ExchangeArgs,
  type InceptArgs,
  type IssueArgs,
  type KeyEventMessage,
  type QueryArgs,
  type ReplyArgs,
  type RotateArgs,
  type Seal,
} from "../messages/main.ts";
import {
  type Credential,
  Issuance,
  issue,
  loadCredential,
  loadRevocation,
  Revocation,
  type RevokeOptions,
  replaceCredential,
  requireNotRevoked,
  revoke,
} from "./credential.ts";
import { createEvents, getEntries, KeyEvent } from "./key-event.ts";
import { combine, findSpeaker, follow, getLog, lastEntry, setLog } from "./key-event-log.ts";
import type { KeyState } from "./key-state.ts";
import { createRegistry, loadRegistry, Registration, type Registry, type RegistryOptions } from "./registry.ts";
import { RoutedEvent } from "./routed-event.ts";

/**
 * A verified key event log. Every event in it has the signatures, receipts and delegator's anchor that it needs. It
 * never has keys: each method makes an event to sign, and `commit` adds a key event to the log.
 */
export class Identifier {
  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(event: KeyEvent) {
    setLog(this, getEntries(event));
  }

  /** The first event of a new identifier. `from` makes the `Identifier` once it has its signatures and receipts. */
  static incept(args: InceptArgs): KeyEvent {
    return new KeyEvent(follow([], createInception(args)));
  }

  /** Throws when the event, or one before it, lacks something. */
  static from(event: KeyEvent): Identifier {
    return new Identifier(event);
  }

  get id(): string {
    return this.state.id;
  }

  get state(): KeyState {
    return lastEntry(getLog(this)).state;
  }

  get messages(): readonly KeyEventMessage[] {
    return getLog(this).map((entry) => entry.message);
  }

  /** Copies, so what is added to one is not in the log until it is committed */
  get events(): readonly KeyEvent[] {
    return createEvents(getLog(this));
  }

  rotate(args: RotateArgs): KeyEvent {
    return new KeyEvent(follow(getLog(this), createRotation(this.state, args)));
  }

  /** Anchors seals, or what has one, such as the inception of a delegate */
  interact(anchors: readonly (Seal | { readonly seal: Seal })[]): KeyEvent {
    const seals = anchors.map((anchor) => ("seal" in anchor ? anchor.seal : anchor));
    return new KeyEvent(follow(getLog(this), createInteraction(this.state, seals)));
  }

  /** Where to issue credentials. Throws on a log in version 2, which cannot have registries yet. */
  createRegistry(options: RegistryOptions = {}): Registration {
    return createRegistry(getLog(this), options);
  }

  /** Throws when the registry is not anchored in this log. */
  issue(args: IssueArgs): Issuance {
    return issue(getLog(this), args);
  }

  /** Throws when this log did not issue the credential, or has revoked it already. */
  revoke(credential: Credential, options: RevokeOptions = {}): Revocation {
    return revoke(getLog(this), credential, options);
  }

  exchange(args: ExchangeArgs): RoutedEvent {
    return new RoutedEvent(findSpeaker(getLog(this)), createExchange(this.state, args));
  }

  reply(args: ReplyArgs): RoutedEvent {
    return new RoutedEvent(findSpeaker(getLog(this)), createReply(this.state, args));
  }

  query(args: QueryArgs): RoutedEvent {
    return new RoutedEvent(findSpeaker(getLog(this)), createQuery(this.state, args));
  }

  /**
   * Adds the next event, or the signatures and receipts of one that is in the log already. Gives the registry or the
   * credential that it is about. A credential that was given to `revoke` is revoked from here on. Throws, and changes
   * nothing, when the event disagrees with the log or lacks something.
   */
  commit(event: Registration): Registry;
  commit(event: Issuance | Revocation): Credential;
  commit(event: KeyEvent): void;
  commit(event: KeyEvent): Registry | Credential | undefined {
    const entries = combine(getLog(this), getEntries(event));

    if (event instanceof Registration) {
      const registry = loadRegistry(event.vcp, entries);
      setLog(this, entries);
      return registry;
    }
    if (event instanceof Issuance) {
      const credential = loadCredential(event.acdc, event.iss, entries);
      requireNotRevoked(entries, credential.said);
      setLog(this, entries);
      return credential;
    }
    if (event instanceof Revocation) {
      const { credential } = event;
      const revoked = loadRevocation(credential, event.rev, entries);
      setLog(this, entries);
      replaceCredential(credential, revoked);
      return credential;
    }

    setLog(this, entries);
  }
}
