import type {
  CredentialMessage,
  KeriMessage,
  KeyEventMessage,
  RegistryMessage,
  SourceSeal,
  UnknownMessage,
} from "../events/main.ts";
import { isKelEventType } from "../key-events/internal.ts";
import { unique } from "../keys/main.ts";
import { isTelEventType } from "../registries/internal.ts";

/**
 * The key events, registry events and credentials carried by a CESR stream,
 * grouped by the identifiers they belong to.
 *
 * A stream is a bag of messages, not a credential — one can carry several
 * credentials, several registries, and the KELs of several AIDs. Indexing them
 * together is what lets a chained credential resolve its edges against the
 * other credentials that arrived with it.
 */
export class EventIndex {
  #keyEvents = new Map<string, KeyEventMessage[]>();
  #registryEvents = new Map<string, RegistryMessage[]>();
  #credentials = new Map<string, CredentialMessage>();
  #malformed: UnknownMessage[] = [];

  constructor(messages: Iterable<KeriMessage>) {
    for (const message of flatten(messages)) {
      switch (message.kind) {
        case "key-event":
          push(this.#keyEvents, message.body.i, message);
          break;
        case "registry":
          push(this.#registryEvents, message.body.t === "vcp" ? message.body.i : message.body.ri, message);
          break;
        case "credential":
          this.#credentials.set(message.body.d, message);
          break;
        case "unknown":
          if (isMalformed(message)) {
            this.#malformed.push(message);
          }
          break;
      }
    }

    for (const events of this.#keyEvents.values()) {
      events.sort((a, b) => Number.parseInt(a.body.s, 16) - Number.parseInt(b.body.s, 16));
    }
  }

  /**
   * Key events for `aid`, preceded by those of every delegator above it so
   * `KeyEventLog` can verify a delegated AID's `dip` anchor.
   */
  keyEvents(aid: string): KeyEventMessage[] {
    const chain: KeyEventMessage[] = [];
    const visited = new Set<string>();
    let current: string | undefined = aid;

    while (current !== undefined && !visited.has(current)) {
      visited.add(current);
      const events = this.#keyEvents.get(current);
      if (!events) {
        break;
      }

      chain.push(...events);
      const first = events[0]?.body;
      current = first?.t === "dip" ? first.di : undefined;
    }

    return chain;
  }

  registryEvents(registry: string): RegistryMessage[] {
    return this.#registryEvents.get(registry) ?? [];
  }

  get credentials(): CredentialMessage[] {
    return Array.from(this.#credentials.values());
  }

  credential(said: string): CredentialMessage | null {
    return this.#credentials.get(said) ?? null;
  }

  get identifiers(): string[] {
    return Array.from(this.#keyEvents.keys());
  }

  get registries(): string[] {
    return Array.from(this.#registryEvents.keys());
  }

  /** Messages of a type this library verifies, that are not well formed. They are in no other list. */
  get malformed(): UnknownMessage[] {
    return this.#malformed;
  }
}

function isMalformed({ body }: UnknownMessage): boolean {
  return isKelEventType(body.t) || isTelEventType(body.t) || (typeof body.v === "string" && body.v.startsWith("ACDC"));
}

function push<T>(map: Map<string, T[]>, key: string, value: T): void {
  const existing = map.get(key);
  if (existing) {
    existing.push(value);
  } else {
    map.set(key, [value]);
  }
}

interface Entry {
  message: KeriMessage;
  duplicates: KeriMessage[];
}

/**
 * One message per SAID, in the order first encountered, with IPEX embeds
 * unwrapped.
 *
 * Two copies of the same message are not interchangeable: an ACDC unwrapped
 * from a grant is rejoined with the source seals naming its issuance, which a
 * bare copy of the same ACDC elsewhere in the stream does not carry, and a key
 * event may arrive with or without its signatures. What every copy carries is
 * therefore folded together, so a copy that happens to arrive without them is
 * not what gets indexed.
 */
function flatten(messages: Iterable<KeriMessage>): KeriMessage[] {
  const entries: Entry[] = [];
  const byDigest = new Map<string, Entry>();

  // Grows as IPEX grants are unwrapped, so embeds are flattened on the same
  // terms as anything that arrived on the stream directly.
  const pending = Array.from(messages);

  for (let i = 0; i < pending.length; i++) {
    const message = pending[i];

    // Unwrapped once per copy rather than once per SAID: a second copy of an
    // exn can carry pathed attachments the first lacked, and the embeds it
    // yields merge by SAID like anything else.
    if (message.kind === "routed") {
      pending.push(...Object.values(message.embeds));
      continue;
    }

    const digest = message.body.d;
    if (typeof digest !== "string") {
      entries.push({ message, duplicates: [] });
      continue;
    }

    const existing = byDigest.get(digest);
    if (existing) {
      existing.duplicates.push(message);
      continue;
    }

    const entry: Entry = { message, duplicates: [] };
    entries.push(entry);
    byDigest.set(digest, entry);
  }

  return entries.map(({ message, duplicates }) => (duplicates.length === 0 ? message : merge(message, duplicates)));
}

function firstSourceSeals(copies: KeriMessage[]): readonly SourceSeal[] {
  const seals = copies.flatMap((copy) => ("sourceSeals" in copy ? [copy.sourceSeals] : []));
  return seals.find((found) => found.length > 0) ?? [];
}

/**
 * Signatures and receipts are unioned; seal hints are taken whole from the
 * first copy that carries any.
 *
 * The two cannot be treated alike. A signature that does not check out is
 * ignored, so pooling them across copies can only help. A seal hint is a
 * conjunct — `findSealAnchor` fails the event unless *every* attached hint
 * resolves — so pooling those only ever adds ways to fail, and one copy naming
 * an anchor that is not in the KEL would invalidate an event another copy
 * anchors correctly. A copy carrying no hint at all still learns one from a
 * copy that does, which is what an ACDC unwrapped from a grant needs.
 */
function merge(first: KeriMessage, duplicates: KeriMessage[]): KeriMessage {
  const copies = [first, ...duplicates];

  switch (first.kind) {
    case "key-event": {
      const keyEvents = copies.filter((copy): copy is KeyEventMessage => copy.kind === "key-event");
      return {
        ...first,
        signatures: unique(keyEvents.flatMap((copy) => copy.signatures)),
        witnessSignatures: unique(keyEvents.flatMap((copy) => copy.witnessSignatures)),
        sourceSeals: firstSourceSeals(copies),
        ...(keyEvents.find((copy) => copy.firstSeen)?.firstSeen && {
          firstSeen: keyEvents.find((copy) => copy.firstSeen)?.firstSeen,
        }),
      };
    }
    case "registry":
    case "credential":
      return { ...first, sourceSeals: firstSourceSeals(copies) };
    default:
      return first;
  }
}
