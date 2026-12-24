import { verifyKeyOrder } from "../events/main.ts";

export interface EventSeal {
  kind: "event";
  identifier: string;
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
      return { i: seal.identifier, s: seal.sequence.toString(16), d: seal.digest };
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
      return { kind: "event", identifier: i, sequence, digest: d };
    }
  }
  if (labels === "d" && typeof d === "string") {
    return { kind: "digest", digest: d };
  }
  // A copy, since anchors are looked up in the body of the log.
  return { kind: "unknown", data: structuredClone(seal) };
}
