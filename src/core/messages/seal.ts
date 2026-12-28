import type { IssuanceEventBody } from "./body.ts";
import { verifyKeyOrder } from "./key-order.ts";
import { type CredentialMessage, type KeyEventMessage, type RegistryMessage, signedBody } from "./message.ts";

export interface EventSeal {
  kind: "event";
  id: string;
  sequence: number;
  digest: string;
}

/** The digest of anything */
export interface DigestSeal {
  kind: "digest";
  digest: string;
}

/** Anything else, as it is in the event */
export interface UnknownSeal {
  kind: "unknown";
  data: Record<string, unknown>;
}

/** What a key event anchors. More kinds may come, and those are `unknown` until then. */
export type Seal = EventSeal | DigestSeal | UnknownSeal;

export function encodeSeal(seal: Seal): Record<string, unknown> {
  switch (seal.kind) {
    case "event":
      return { i: seal.id, s: seal.sequence.toString(16), d: seal.digest };
    case "digest":
      return { d: seal.digest };
    case "unknown":
      verifyKeyOrder(seal.data, "data");
      return seal.data;
    default:
      throw new TypeError(`Not a seal: ${JSON.stringify(seal)}`);
  }
}

export function decodeSeal(seal: Record<string, unknown>): Seal {
  const { i, s, d } = seal;
  const labels = Object.keys(seal).sort().join();

  if (labels === "d,i,s" && typeof i === "string" && typeof s === "string" && typeof d === "string") {
    const sequence = Number.parseInt(s, 16);
    if (sequence.toString(16) === s) {
      return { kind: "event", id: i, sequence, digest: d };
    }
  }
  if (labels === "d" && typeof d === "string") {
    return { kind: "digest", digest: d };
  }
  // A copy, since anchors are looked up in the body of the log.
  return { kind: "unknown", data: structuredClone(seal) };
}

/** To anchor an event in another log */
export function createSeal(event: KeyEventMessage | RegistryMessage): EventSeal {
  const { i, s, d } = signedBody(event);
  return { kind: "event", id: i, sequence: Number.parseInt(s, 16), digest: d };
}

/**
 * Point `message` at the event that proves it. For a delegated event or a registry event, that is
 * the key event that anchors it. For a credential, it is its issuance event.
 */
export function attachSourceSeal<M extends KeyEventMessage | RegistryMessage>(
  message: M,
  anchoring: KeyEventMessage,
): M;
export function attachSourceSeal(
  credential: CredentialMessage,
  issuance: RegistryMessage<IssuanceEventBody>,
): CredentialMessage;
export function attachSourceSeal(
  message: KeyEventMessage | RegistryMessage | CredentialMessage,
  source: KeyEventMessage | RegistryMessage,
): KeyEventMessage | RegistryMessage | CredentialMessage {
  const { i: id, s, d: digest } = signedBody(source);
  const sequence = Number.parseInt(s, 16);
  // KERIpy ignores a seal on a credential that does not name the log it points to.
  const seal = message.kind === "credential" ? { id, sequence, digest } : { sequence, digest };
  return { ...message, sourceSeals: [...message.sourceSeals, seal] };
}
