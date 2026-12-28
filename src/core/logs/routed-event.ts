import {
  digestCode,
  indexSignature,
  isTransferable,
  type Signature,
  type Signer,
  signWith,
  verifyIndexedSignature,
  verifySignature,
} from "../keys/main.ts";
import {
  type Endorsement,
  type EventSeal,
  isRouted,
  type KeriMessage,
  type RoutedMessage,
  requireMessage,
  saidify,
  signedBody,
  verifyEventSaid,
} from "../messages/main.ts";
import type { Identifier } from "./identifier.ts";
import { findEntries, type KeyEvent } from "./key-event.ts";
import { findSpeaker, type Speaker } from "./key-event-log.ts";
import { addIndexed, signatureIndex, unsigned } from "./signatures.ts";

/**
 * A query, a reply or an exchange. `sign` and `attach` add signatures, and change it. The signatures it has are
 * verified. The `embeds` are parsed and not verified: `verify` them to trust them.
 */
export class RoutedEvent {
  readonly said: string;
  readonly kind: "query" | "reply" | "exchange";
  readonly sender: string;
  /** The establishment event of the sender whose keys sign it */
  readonly establishment: EventSeal;
  /** Whether those are still the latest keys of the sender. Keys that were rotated away may have been stolen. */
  readonly current: boolean;
  readonly recipient: string | null;
  /** The SAID of the exchange that this answers */
  readonly prior: string | null;
  readonly timestamp: Date;
  readonly route: string;
  readonly query: Record<string, unknown>;
  readonly data: Record<string, unknown>;
  readonly embeds: Readonly<Record<string, KeriMessage>>;
  readonly #speaker: Speaker;
  #message: RoutedMessage;

  constructor(speaker: Speaker, message: RoutedMessage) {
    const body = signedBody(message) as Record<string, unknown>;
    const recipient = body.rp || body.ri;

    this.said = body.d as string;
    this.kind = message.kind;
    this.sender = speaker.id;
    this.establishment = { kind: "event", id: speaker.id, ...speaker.establishment };
    this.current = speaker.current;
    this.recipient = typeof recipient === "string" ? recipient : null;
    this.prior = typeof body.p === "string" && body.p !== "" ? body.p : null;
    this.timestamp = new Date(body.dt as string);
    this.route = body.r as string;
    this.query = (body.q as Record<string, unknown> | undefined) ?? {};
    this.data = (body.a as Record<string, unknown> | undefined) ?? {};
    this.embeds = message.kind === "exchange" ? message.embeds : {};
    this.#speaker = speaker;
    this.#message = message;
  }

  /** What is signed */
  get raw(): Uint8Array<ArrayBuffer> {
    return this.#message.raw;
  }

  /** With the signatures so far, also when they are not enough: for the other members of a group */
  get message(): RoutedMessage {
    return this.#message;
  }

  /** What to send. Throws when it is not signed by enough keys. */
  get messages(): readonly KeriMessage[] {
    const { signatures } = this.missing;
    if (signatures.length > 0) {
      throw new Error(`The message needs a signature from one of ${signatures.join(", ")}`);
    }
    return [this.#message];
  }

  /** Keys that can still sign. Empty when the threshold is met. */
  get missing(): { readonly signatures: readonly string[] } {
    const { id, keys, threshold } = this.#speaker;

    if (!isTransferable(id)) {
      const signed = this.#message.nonTransferableSignatures.some(({ publicKey }) => publicKey === id);
      return { signatures: signed ? [] : [id] };
    }

    const { signatures } = findEndorsement(this.#message, this.#speaker);
    return { signatures: unsigned(keys, threshold, signatures.map(signatureIndex)) };
  }

  /** Whether enough keys have signed it */
  get complete(): boolean {
    return this.missing.signatures.length === 0;
  }

  // Each of these throws, and changes nothing, when what is added is not valid or does not belong here.

  /** With a signer, or with a signature of `raw` made somewhere else */
  sign(by: Signer | Signature): this {
    const { id, keys } = this.#speaker;
    const signed = signWith(by, this.raw);

    if (!keys.includes(signed.publicKey)) {
      throw new Error(`${signed.publicKey} is not a signing key of ${id}`);
    }

    this.#message = isTransferable(id)
      ? addSignature(this.#message, this.#speaker, indexSignature(signed, keys))
      : withNonTransferable(this.#message, id, signed.signature);
    return this;
  }

  /** Copies of this message, with signatures that someone else has collected */
  attach(...messages: readonly KeriMessage[]): this {
    this.#message = messages.reduce<RoutedMessage>(
      (message, copy) => merge(message, this.#speaker, copy),
      this.#message,
    );
    return this;
  }
}

/**
 * Throws if it is not signed by the keys of `sender` at the establishment event that its signatures name, or at
 * the latest one when they name none. `current` says whether those keys are the latest.
 */
export function verifyMessage(message: RoutedMessage, sender: Identifier | KeyEvent): RoutedEvent {
  if (!isRouted(message)) {
    throw new Error(`A ${(message as KeriMessage).kind} message is not a query, a reply or an exchange`);
  }

  const named = message.endorsements.find(({ id }) => id === sender.id)?.establishment;
  const speaker = findSpeaker(findEntries(sender), named);
  const body = signedBody(message);
  verifyEventSaid(body);

  if ("i" in body && body.i !== "" && body.i !== speaker.id) {
    throw new Error(`The message is from ${body.i}, not ${speaker.id}`);
  }

  const bare = { ...withSignedBodies(message), endorsements: [], nonTransferableSignatures: [] };
  const event = new RoutedEvent(speaker, bare).attach(message);
  if (!event.complete) {
    throw new Error(`The message is not signed by enough keys of ${speaker.id}`);
  }
  return event;
}

/** `message` with the signatures by `speaker` in a copy of it, verifying each of them */
function merge(message: RoutedMessage, speaker: Speaker, copy: KeriMessage): RoutedMessage {
  const { id, keys, establishment } = speaker;

  requireMessage(copy);
  if (!isRouted(copy)) {
    throw new Error(`A ${copy.kind} message is not a copy of this one`);
  }
  if (signedBody(copy).d !== signedBody(message).d) {
    throw new Error("The copy is of another message");
  }

  let merged = message;
  for (const { publicKey, signature } of copy.nonTransferableSignatures) {
    if (publicKey === id) {
      verifySignature(message.raw, publicKey, signature);
      merged = withNonTransferable(merged, id, signature);
    }
  }

  for (const endorsement of copy.endorsements) {
    if (endorsement.id !== id) {
      continue;
    }
    const named = endorsement.establishment;
    if (named && (named.sequence !== establishment.sequence || named.digest !== establishment.digest)) {
      throw new Error(
        `Signed with the keys of event ${named.digest}, and the latest establishment is ${establishment.digest}`,
      );
    }

    for (const signature of endorsement.signatures) {
      verifyIndexedSignature(message.raw, keys, signature);
      merged = addSignature(merged, speaker, signature);
    }
  }

  return merged;
}

function findEndorsement(message: RoutedMessage, { id, establishment }: Speaker): Endorsement {
  const existing = message.endorsements.find((endorsement) => endorsement.id === id);
  // KERIpy names no event in the signatures of a query.
  const named = message.kind === "query" ? {} : { establishment };
  return existing ?? { id, ...named, signatures: [] };
}

function addSignature(message: RoutedMessage, speaker: Speaker, signature: string): RoutedMessage {
  const existing = findEndorsement(message, speaker);
  const endorsement = { ...existing, signatures: addIndexed(existing.signatures, signature) };
  const others = message.endorsements.filter(({ id }) => id !== endorsement.id);
  return { ...message, endorsements: [...others, endorsement] };
}

function withNonTransferable(message: RoutedMessage, id: string, signature: string): RoutedMessage {
  const others = message.nonTransferableSignatures.filter(({ publicKey }) => publicKey !== id);
  return { ...message, nonTransferableSignatures: [...others, { publicKey: id, signature }] };
}

/** With every body as it is in the signed bytes, since a caller can have changed the others */
function withSignedBodies(message: RoutedMessage): RoutedMessage {
  if (message.kind !== "exchange") {
    return { ...message, body: signedBody(message) } as RoutedMessage;
  }

  const body = signedBody(message);
  const signed: Record<string, unknown> = "e" in body ? body.e : {};
  if (Object.keys(signed).length > 0 && saidify(signed, ["d"], { d: digestCode(signed.d) }).d !== signed.d) {
    throw new Error("The SAID of the embedded messages is wrong");
  }

  const embeds: Record<string, KeriMessage> = {};
  for (const [label, embed] of Object.entries(message.embeds)) {
    const embedded = signedBody(embed);
    if (JSON.stringify(embedded) !== JSON.stringify(signed[label])) {
      throw new Error(`The embedded ${label} is not the one that is signed`);
    }
    embeds[label] = { ...embed, body: embedded } as KeriMessage;
  }

  return { ...message, body, embeds };
}
