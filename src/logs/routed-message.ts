import {
  type Endorsement,
  isRouted,
  type KeriMessage,
  type RoutedMessage,
  saidify,
  signedBody,
  verifyEventSaid,
} from "../events/main.ts";
import type { EventSeal } from "../key-events/main.ts";
import {
  digestCode,
  indexSignature,
  isTransferable,
  type Signature,
  type Signer,
  toSignature,
  verifySignature,
} from "../keys/main.ts";
import { findSpeaker, type KeyEventLog, type PendingEvent, type Speaker } from "./key-event-log.ts";
import { addIndexed, signatureIndex, unsigned, verifyIndexed } from "./signatures.ts";

export interface PendingMessage {
  readonly raw: Uint8Array<ArrayBuffer>;
  readonly message: RoutedMessage;
  readonly messages: readonly KeriMessage[];
  /** Keys that can still sign. Empty when the threshold is met. */
  readonly missing: { signatures: string[] };
  /**
   * With a signer, or with a signature of `raw` made somewhere else. Throws when it is not valid, or not by one of
   * the keys.
   */
  sign(by: Signer | Signature): PendingMessage;
  /** A copy of this message, with signatures that someone else has collected */
  merge(message: RoutedMessage): PendingMessage;
  /** Throws if a signature is missing. */
  commit(): SignedMessage;
}

/**
 * The signatures are verified, but only when `keri` made it. A copy or an object written by hand is not.
 * The `embeds` are parsed and not verified: `verify` them to trust them.
 */
export interface SignedMessage {
  readonly said: string;
  readonly kind: "query" | "reply" | "exchange";
  readonly sender: string;
  /** The establishment event of the sender whose keys signed it */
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
  readonly message: RoutedMessage;
  readonly messages: readonly KeriMessage[];
}

/** `message` from `speaker`, until it is signed */
export function pendingMessage(speaker: Speaker, message: RoutedMessage): PendingMessage {
  return new Pending(speaker, message);
}

/**
 * Throws if it is not signed by the keys of `sender` at the establishment event that its signatures name, or at
 * the latest one when they name none. `current` says whether those keys are the latest.
 */
export function verifyMessage(message: RoutedMessage, sender: KeyEventLog | PendingEvent): SignedMessage {
  if (!isRouted(message)) {
    throw new Error(`A ${(message as KeriMessage).kind} message is not a query, a reply or an exchange`);
  }

  const named = message.endorsements.find(({ identifier }) => identifier === sender.identifier)?.establishment;
  const speaker = findSpeaker(sender, named);
  const body = signedBody(message);
  const said = verifyEventSaid(body);
  if (!said.ok) {
    throw new Error(said.error);
  }

  if ("i" in body && body.i !== "" && body.i !== speaker.identifier) {
    throw new Error(`The message is from ${body.i}, not ${speaker.identifier}`);
  }

  const signed = ("e" in body ? body.e : {}) as Record<string, unknown>;
  if (Object.keys(signed).length > 0 && saidify(signed, ["d"], { d: digestCode(signed.d) }).d !== signed.d) {
    throw new Error("The SAID of the embedded messages is wrong");
  }
  for (const [label, embed] of Object.entries(message.kind === "exchange" ? message.embeds : {})) {
    if (JSON.stringify(signedBody(embed)) !== JSON.stringify(signed[label])) {
      throw new Error(`The embedded ${label} is not the one that is signed`);
    }
  }

  const pending = new Pending(speaker, { ...message, endorsements: [], nonTransferableSignatures: [] }).merge(message);
  if (pending.missing.signatures.length > 0) {
    throw new Error(`The message is not signed by enough keys of ${speaker.identifier}`);
  }

  return pending.commit();
}

class Pending implements PendingMessage {
  readonly #speaker: Speaker;
  readonly message: RoutedMessage;

  constructor(speaker: Speaker, message: RoutedMessage) {
    this.#speaker = speaker;
    this.message = message;
  }

  get raw(): Uint8Array<ArrayBuffer> {
    return this.message.raw;
  }

  get messages(): readonly KeriMessage[] {
    return [this.message];
  }

  get missing(): { signatures: string[] } {
    const { identifier, keys, threshold } = this.#speaker;

    if (!isTransferable(identifier)) {
      const signed = this.message.nonTransferableSignatures.some(({ publicKey }) => publicKey === identifier);
      return { signatures: signed ? [] : [identifier] };
    }

    return { signatures: unsigned(keys, threshold, this.#endorsement().signatures.map(signatureIndex)) };
  }

  sign(by: Signer | Signature): PendingMessage {
    const { identifier, keys } = this.#speaker;
    const signed = toSignature(this.raw, by);

    if (!keys.includes(signed.publicKey)) {
      throw new Error(`${signed.publicKey} is not a signing key of ${identifier}`);
    }

    const result = verifySignature(this.raw, signed.publicKey, signed.signature);
    if (!result.ok) {
      throw new Error(`Invalid signature by ${signed.publicKey}: ${result.error}`);
    }

    if (!isTransferable(identifier)) {
      return this.#withNonTransferable(signed.signature);
    }

    return this.#withSignatures(addIndexed(this.#endorsement().signatures, indexSignature(signed, keys)));
  }

  merge(message: RoutedMessage): PendingMessage {
    const { identifier, keys, establishment } = this.#speaker;

    if (signedBody(message).d !== signedBody(this.message).d) {
      throw new Error("The copy is of another message");
    }

    let merged: Pending = this;
    for (const { publicKey, signature } of message.nonTransferableSignatures) {
      if (publicKey !== identifier) {
        continue;
      }
      const result = verifySignature(this.raw, publicKey, signature);
      if (!result.ok) {
        throw new Error(`Invalid signature by ${identifier}: ${result.error}`);
      }
      merged = merged.#withNonTransferable(signature);
    }

    for (const endorsement of message.endorsements) {
      if (endorsement.identifier !== identifier) {
        continue;
      }
      const named = endorsement.establishment;
      if (named && (named.sequence !== establishment.sequence || named.digest !== establishment.digest)) {
        throw new Error(
          `Signed with the keys of event ${named.digest}, and the latest establishment is ${establishment.digest}`,
        );
      }

      for (const signature of endorsement.signatures) {
        verifyIndexed(this.raw, keys, signature, "signing key");
        merged = merged.#withSignatures(addIndexed(merged.#endorsement().signatures, signature));
      }
    }

    return merged;
  }

  commit(): SignedMessage {
    const { signatures } = this.missing;
    if (signatures.length > 0) {
      throw new Error(`The message needs a signature from one of ${signatures.join(", ")}`);
    }

    const body = signedBody(this.message) as Record<string, unknown>;
    const recipient = body.rp || body.ri;
    const { identifier, establishment, current } = this.#speaker;

    return {
      said: body.d as string,
      kind: this.message.kind,
      sender: identifier,
      establishment: { kind: "event", identifier, ...establishment },
      current,
      recipient: typeof recipient === "string" ? recipient : null,
      prior: typeof body.p === "string" && body.p !== "" ? body.p : null,
      timestamp: new Date(body.dt as string),
      route: body.r as string,
      query: (body.q as Record<string, unknown> | undefined) ?? {},
      data: (body.a as Record<string, unknown> | undefined) ?? {},
      embeds: this.message.kind === "exchange" ? this.message.embeds : {},
      message: this.message,
      messages: [this.message],
    };
  }

  #endorsement(): Endorsement {
    const { identifier, establishment } = this.#speaker;
    const existing = this.message.endorsements.find((endorsement) => endorsement.identifier === identifier);
    // KERIpy names no event in the signatures of a query.
    const named = this.message.kind === "query" ? {} : { establishment };
    return existing ?? { identifier, ...named, signatures: [] };
  }

  #withSignatures(signatures: string[]): Pending {
    const endorsement = { ...this.#endorsement(), signatures };
    const others = this.message.endorsements.filter(({ identifier }) => identifier !== endorsement.identifier);
    return new Pending(this.#speaker, { ...this.message, endorsements: [...others, endorsement] });
  }

  #withNonTransferable(signature: string): Pending {
    const { identifier } = this.#speaker;
    const others = this.message.nonTransferableSignatures.filter(({ publicKey }) => publicKey !== identifier);
    const nonTransferableSignatures = [...others, { publicKey: identifier, signature }];
    return new Pending(this.#speaker, { ...this.message, nonTransferableSignatures });
  }
}
