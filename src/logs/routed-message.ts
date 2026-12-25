import { type Endorsement, type KeriMessage, type RoutedMessage, signedBody } from "../events/main.ts";
import type { EventSeal } from "../key-events/main.ts";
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
import { addIndexed, signatureIndex, unsigned } from "./signatures.ts";

/** Who speaks in a routed message, with the keys of one establishment event of a log */
export interface Speaker {
  readonly identifier: string;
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

  get missing(): PendingMessage["missing"] {
    const { identifier, keys, threshold } = this.#speaker;

    if (!isTransferable(identifier)) {
      const signed = this.message.nonTransferableSignatures.some(({ publicKey }) => publicKey === identifier);
      return { signatures: signed ? [] : [identifier] };
    }

    return { signatures: unsigned(keys, threshold, this.#endorsement().signatures.map(signatureIndex)) };
  }

  sign(by: Signer | Signature): PendingMessage {
    const { identifier, keys } = this.#speaker;
    const signed = signWith(by, this.raw);

    if (!keys.includes(signed.publicKey)) {
      throw new Error(`${signed.publicKey} is not a signing key of ${identifier}`);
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
      verifySignature(this.raw, publicKey, signature);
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
        verifyIndexedSignature(this.raw, keys, signature);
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
