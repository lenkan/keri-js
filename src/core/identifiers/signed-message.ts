import {
  indexSignature,
  isTransferable,
  type Signature,
  type Signer,
  signWith,
  type Threshold,
  verifyIndexedSignature,
  verifySignature,
} from "../keys/main.ts";
import {
  type Endorsement,
  type KeriMessage,
  type RoutedMessage,
  requireMessage,
  signedBody,
} from "../messages/main.ts";
import type { EventSeal } from "./seal.ts";
import { addIndexed, signatureIndex, unsigned } from "./signatures.ts";

/** Who speaks in a routed message, with the keys of one establishment event of a log */
export interface Speaker {
  readonly id: string;
  readonly keys: readonly string[];
  readonly threshold: Threshold;
  /** The establishment event whose keys these are, which an endorsement names */
  readonly establishment: { readonly sequence: number; readonly digest: string };
  /** Whether it is the latest establishment event */
  readonly current: boolean;
}

export interface PendingMessage {
  readonly raw: Uint8Array<ArrayBuffer>;
  readonly message: RoutedMessage;
  readonly messages: readonly KeriMessage[];
  /** Keys that can still sign. Empty when the threshold is met. */
  readonly missing: { readonly signatures: readonly string[] };
  /**
   * With a signer, or with a signature of `raw` made somewhere else. Throws when it is not valid, or not by one of
   * the keys.
   */
  sign(by: Signer | Signature): PendingMessage;
  /** Copies of this message, with signatures that someone else has collected */
  attach(...messages: readonly KeriMessage[]): PendingMessage;
}

/** The signatures are verified. The `embeds` are parsed and not verified: `verify` them to trust them. */
export class SignedMessage {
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
  readonly #message: RoutedMessage;

  // `private` is not checked in JavaScript, so the constructor is what verifies.
  // biome-ignore lint/style/useConsistentMemberAccessibility: a constructor cannot be a `#` member
  private constructor(pending: PendingMessage) {
    if (!(pending instanceof Pending)) {
      throw new Error("Not a pending message made by keri");
    }

    const { signatures } = pending.missing;
    if (signatures.length > 0) {
      throw new Error(`The message needs a signature from one of ${signatures.join(", ")}`);
    }

    const { message, speaker } = pending;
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
    this.#message = message;
  }

  /** Throws if a signature is missing. */
  static from(message: PendingMessage): SignedMessage {
    return new SignedMessage(message);
  }

  get message(): RoutedMessage {
    return this.#message;
  }

  get messages(): readonly KeriMessage[] {
    return [this.#message];
  }
}

/** `message` from `speaker`, until it is signed */
export function pendingMessage(speaker: Speaker, message: RoutedMessage): PendingMessage {
  return new Pending(speaker, message);
}

class Pending implements PendingMessage {
  readonly speaker: Speaker;
  readonly message: RoutedMessage;

  constructor(speaker: Speaker, message: RoutedMessage) {
    this.speaker = speaker;
    this.message = message;
  }

  get raw(): Uint8Array<ArrayBuffer> {
    return this.message.raw;
  }

  get messages(): readonly KeriMessage[] {
    return [this.message];
  }

  get missing(): PendingMessage["missing"] {
    const { id, keys, threshold } = this.speaker;

    if (!isTransferable(id)) {
      const signed = this.message.nonTransferableSignatures.some(({ publicKey }) => publicKey === id);
      return { signatures: signed ? [] : [id] };
    }

    return { signatures: unsigned(keys, threshold, this.#endorsement().signatures.map(signatureIndex)) };
  }

  sign(by: Signer | Signature): PendingMessage {
    const { id, keys } = this.speaker;
    const signed = signWith(by, this.raw);

    if (!keys.includes(signed.publicKey)) {
      throw new Error(`${signed.publicKey} is not a signing key of ${id}`);
    }

    if (!isTransferable(id)) {
      return this.#withNonTransferable(signed.signature);
    }

    return this.#withSignatures(addIndexed(this.#endorsement().signatures, indexSignature(signed, keys)));
  }

  attach(...messages: readonly KeriMessage[]): PendingMessage {
    return messages.reduce<Pending>((pending, message) => pending.#merge(message), this);
  }

  #merge(message: KeriMessage): Pending {
    const { id, keys, establishment } = this.speaker;

    requireMessage(message);
    if (message.kind !== "query" && message.kind !== "reply" && message.kind !== "exchange") {
      throw new Error(`A ${message.kind} message is not a copy of this one`);
    }
    if (signedBody(message).d !== signedBody(this.message).d) {
      throw new Error("The copy is of another message");
    }

    let merged: Pending = this;
    for (const { publicKey, signature } of message.nonTransferableSignatures) {
      if (publicKey !== id) {
        continue;
      }
      verifySignature(this.raw, publicKey, signature);
      merged = merged.#withNonTransferable(signature);
    }

    for (const endorsement of message.endorsements) {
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
        verifyIndexedSignature(this.raw, keys, signature);
        merged = merged.#withSignatures(addIndexed(merged.#endorsement().signatures, signature));
      }
    }

    return merged;
  }

  #endorsement(): Endorsement {
    const { id, establishment } = this.speaker;
    const existing = this.message.endorsements.find((endorsement) => endorsement.id === id);
    // KERIpy names no event in the signatures of a query.
    const named = this.message.kind === "query" ? {} : { establishment };
    return existing ?? { id, ...named, signatures: [] };
  }

  #withSignatures(signatures: string[]): Pending {
    const endorsement = { ...this.#endorsement(), signatures };
    const others = this.message.endorsements.filter(({ id }) => id !== endorsement.id);
    return new Pending(this.speaker, { ...this.message, endorsements: [...others, endorsement] });
  }

  #withNonTransferable(signature: string): Pending {
    const { id } = this.speaker;
    const others = this.message.nonTransferableSignatures.filter(({ publicKey }) => publicKey !== id);
    const nonTransferableSignatures = [...others, { publicKey: id, signature }];
    return new Pending(this.speaker, { ...this.message, nonTransferableSignatures });
  }
}
