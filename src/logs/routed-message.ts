import {
  bodyOf,
  type Endorsement,
  isRouted,
  type KeriMessage,
  type RoutedMessage,
  saidify,
  verifyEventSaid,
} from "../events/main.ts";
import {
  digestCode,
  indexSignatures,
  isTransferable,
  type Signature,
  type Signer,
  signatureOf,
  verifySignature,
} from "../keys/main.ts";
import { exchange, exchangeV2, query, queryV2, reply, replyV2 } from "../routed-events/main.ts";
import {
  addIndexed,
  type EventSeal,
  indexOf,
  type KeyEventLog,
  type PendingEvent,
  type Speaker,
  speakerOf,
  unsigned,
  verifyIndexed,
} from "./key-event-log.ts";
import { verifyKeyOrder } from "./key-order.ts";

export interface ExchangeArgs {
  route: string;
  recipient?: string;
  /** The exchange that this answers */
  prior?: string;
  data?: Record<string, unknown>;
  query?: Record<string, unknown>;
  embeds?: Record<string, KeriMessage>;
  timestamp?: Date;
}

export interface ReplyArgs {
  route: string;
  data: Record<string, unknown>;
  timestamp?: Date;
}

export interface QueryArgs {
  route: string;
  query: Record<string, unknown>;
  timestamp?: Date;
}

export interface PendingMessage {
  readonly raw: Uint8Array<ArrayBuffer>;
  readonly message: RoutedMessage;
  readonly messages: readonly KeriMessage[];
  /** Keys that can still sign. Empty when the threshold is met. */
  readonly missing: { signatures: string[] };
  /**
   * With signers, or with signatures of `raw` made somewhere else. Throws when one is not valid, or not by one of
   * the keys.
   */
  sign(...by: (Signer | Signature)[]): PendingMessage;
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

export function createExchange(speaker: Speaker, args: ExchangeArgs): PendingMessage {
  verifyKeyOrder(args.data, "data");
  verifyKeyOrder(args.query, "query");

  const common = {
    sender: speaker.identifier,
    recipient: args.recipient,
    p: args.prior,
    timestamp: args.timestamp,
    route: args.route,
    query: args.query,
    anchor: args.data,
  };

  if (speaker.version === 2 && args.embeds) {
    throw new Error("Embedded messages in version 2 are not supported yet");
  }

  const message = speaker.version === 1 ? exchange({ ...common, embeds: args.embeds }) : exchangeV2(common);
  return new Pending(speaker, message);
}

export function createReply(speaker: Speaker, args: ReplyArgs): PendingMessage {
  verifyKeyOrder(args.data, "data");
  const fields = { dt: args.timestamp, r: args.route, a: args.data };
  return new Pending(speaker, speaker.version === 1 ? reply(fields) : replyV2(speaker.identifier, fields));
}

export function createQuery(speaker: Speaker, args: QueryArgs): PendingMessage {
  verifyKeyOrder(args.query, "query");
  const fields = { dt: args.timestamp, r: args.route, q: args.query };
  return new Pending(speaker, speaker.version === 1 ? query(fields) : queryV2(speaker.identifier, fields));
}

/**
 * Throws if it is not signed by the keys of `sender` at the establishment event that its signatures name, or at
 * the latest one when they name none. `current` says whether those keys are the latest.
 */
export function verifyMessage(message: RoutedMessage, sender: KeyEventLog | PendingEvent): SignedMessage {
  if (!isRouted(message)) {
    throw new Error(`A ${(message as KeriMessage).kind} message is not a query, a reply or an exchange`);
  }

  const named = message.endorsements.find(({ i }) => i === sender.identifier)?.establishment;
  const speaker = speakerOf(sender, named);
  const body = bodyOf(message);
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
  for (const [label, embed] of Object.entries(message.embeds)) {
    if (JSON.stringify(bodyOf(embed)) !== JSON.stringify(signed[label])) {
      throw new Error(`The embedded ${label} is not the one that is signed`);
    }
  }

  const pending = new Pending(speaker, { ...message, endorsements: [], couples: [] }).merge(message);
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
      return { signatures: this.message.couples.some((couple) => couple.publicKey === identifier) ? [] : [identifier] };
    }

    return { signatures: unsigned(keys, threshold, this.#endorsement().signatures.map(indexOf)) };
  }

  sign(...by: (Signer | Signature)[]): PendingMessage {
    return by.reduce<Pending>((pending, one) => pending.#signedBy(one), this);
  }

  #signedBy(by: Signer | Signature): Pending {
    const { identifier, keys } = this.#speaker;
    const signed = signatureOf(this.raw, by);

    if (!keys.includes(signed.publicKey)) {
      throw new Error(`${signed.publicKey} is not a signing key of ${identifier}`);
    }

    const result = verifySignature(this.raw, signed.publicKey, signed.signature);
    if (!result.ok) {
      throw new Error(`Invalid signature by ${signed.publicKey}: ${result.error}`);
    }

    if (!isTransferable(identifier)) {
      return this.#withCouple(signed.signature);
    }

    const [indexed] = indexSignatures([signed], keys);
    return this.#withSignatures(addIndexed(this.#endorsement().signatures, indexed));
  }

  merge(message: RoutedMessage): PendingMessage {
    const { identifier, keys, establishment } = this.#speaker;

    if (bodyOf(message).d !== bodyOf(this.message).d) {
      throw new Error("The copy is of another message");
    }

    let merged: Pending = this;
    for (const couple of message.couples.filter(({ publicKey }) => publicKey === identifier)) {
      const result = verifySignature(this.raw, couple.publicKey, couple.signature);
      if (!result.ok) {
        throw new Error(`Invalid signature by ${identifier}: ${result.error}`);
      }
      merged = merged.#withCouple(couple.signature);
    }

    for (const endorsement of message.endorsements.filter(({ i }) => i === identifier)) {
      const named = endorsement.establishment;
      if (named && (named.s !== establishment.s || named.d !== establishment.d)) {
        throw new Error(`Signed with the keys of event ${named.d}, and the latest establishment is ${establishment.d}`);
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

    const body = bodyOf(this.message) as Record<string, unknown>;
    const recipient = body.rp || body.ri;
    const { identifier, establishment, current } = this.#speaker;

    return {
      said: body.d as string,
      kind: this.message.kind,
      sender: identifier,
      establishment: {
        kind: "event",
        identifier,
        sequence: Number.parseInt(establishment.s, 16),
        digest: establishment.d,
      },
      current,
      recipient: typeof recipient === "string" ? recipient : null,
      prior: typeof body.p === "string" && body.p !== "" ? body.p : null,
      timestamp: new Date(body.dt as string),
      route: body.r as string,
      query: (body.q as Record<string, unknown> | undefined) ?? {},
      data: (body.a as Record<string, unknown> | undefined) ?? {},
      embeds: this.message.embeds,
      message: this.message,
      messages: [this.message],
    };
  }

  #endorsement(): Endorsement {
    const { identifier, establishment } = this.#speaker;
    const existing = this.message.endorsements.find(({ i }) => i === identifier);
    // KERIpy names no event in the signatures of a query.
    const named = this.message.body.t === "qry" ? {} : { establishment };
    return existing ?? { i: identifier, ...named, signatures: [] };
  }

  #withSignatures(signatures: string[]): Pending {
    const endorsement = { ...this.#endorsement(), signatures };
    const others = this.message.endorsements.filter(({ i }) => i !== endorsement.i);
    return new Pending(this.#speaker, { ...this.message, endorsements: [...others, endorsement] });
  }

  #withCouple(signature: string): Pending {
    const { identifier } = this.#speaker;
    const others = this.message.couples.filter(({ publicKey }) => publicKey !== identifier);
    return new Pending(this.#speaker, { ...this.message, couples: [...others, { publicKey: identifier, signature }] });
  }
}
