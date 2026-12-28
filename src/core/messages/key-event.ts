import { encodeThreshold, isTransferable, type Threshold } from "../keys/main.ts";
import type {
  DelegatedInceptionEventBody,
  DelegatedRotationEventBody,
  InceptionEventBody,
  InteractionEventBody,
  KeyEventBody,
  RotationEventBody,
} from "./body.ts";
import { encodeEvent, KERI_VERSION_STRINGS } from "./encode-event.ts";
import { type KeyEventMessage, keyEventMessage } from "./message.ts";
import { encodeSeal, type Seal } from "./seal.ts";

export interface InceptArgs {
  /** 1 when left out */
  version?: 1 | 2;
  keys: readonly string[];
  /** Every key when left out, where KERIpy takes a majority. So does `nextThreshold`. */
  threshold?: Threshold;
  /** Digests of the next keys: `publicKeyDigest` of a key pair, or `digest(publicKey)` */
  next: readonly string[];
  nextThreshold?: Threshold;
  witnesses?: readonly string[];
  /** The fault-tolerant one when left out: all three of three, and three of four */
  witnessThreshold?: number;
  delegator?: string;
  /** No interaction events, only rotations */
  establishmentOnly?: boolean;
  /** It may not delegate */
  doNotDelegate?: boolean;
}

export interface RotateArgs {
  keys: readonly string[];
  threshold?: Threshold;
  next: readonly string[];
  nextThreshold?: Threshold;
  /** The whole new set. Unchanged when left out. */
  witnesses?: readonly string[];
  witnessThreshold?: number;
  anchors?: readonly Seal[];
}

/** What an event needs of the key state it follows */
export interface Prior {
  id: string;
  version: 1 | 2;
  sequence: number;
  digest: string;
  witnesses: readonly string[];
  witnessThreshold: number;
  delegator: string | null;
}

/**
 * KERI's `ample`: the smallest threshold that still tolerates the largest fault count the witnesses
 * admit. Not a plain majority: three witnesses require all three.
 */
function ampleThreshold(witnesses: number): number {
  if (witnesses === 0) {
    return 0;
  }

  const least = Math.max(1, Math.floor((witnesses - 1) / 3));
  const most = Math.max(1, Math.ceil((witnesses - 1) / 3));
  return Math.min(witnesses, Math.ceil((witnesses + least + 1) / 2), Math.ceil((witnesses + most + 1) / 2));
}

function keyFields({ keys, threshold, next, nextThreshold }: InceptArgs | RotateArgs) {
  return {
    kt: encodeThreshold(threshold ?? keys.length),
    k: [...keys],
    nt: encodeThreshold(nextThreshold ?? next.length),
    n: [...next],
  };
}

/** A delegated one when there is a delegator */
export function createInception(args: InceptArgs): KeyEventMessage<InceptionEventBody | DelegatedInceptionEventBody> {
  const { keys, witnesses = [], delegator } = args;
  const [key] = keys;
  if (key === undefined) {
    throw new Error("No keys provided in inception event");
  }

  const v = KERI_VERSION_STRINGS[args.version ?? 1];
  const fields = {
    s: "0",
    ...keyFields(args),
    bt: (args.witnessThreshold ?? ampleThreshold(witnesses.length)).toString(16),
    b: [...witnesses],
    c: [...(args.establishmentOnly ? ["EO"] : []), ...(args.doNotDelegate ? ["DND"] : [])],
    a: [],
  };

  if (delegator) {
    return keyEventMessage(
      encodeEvent<DelegatedInceptionEventBody>({ v, t: "dip", d: "", i: "", ...fields, di: delegator }),
    );
  }

  const i = keys.length > 1 || isTransferable(key) ? "" : key;
  return keyEventMessage(encodeEvent<InceptionEventBody>({ v, t: "icp", d: "", i, ...fields }));
}

function continuationFields(prior: Prior) {
  return { i: prior.id, s: (prior.sequence + 1).toString(16), p: prior.digest };
}

export function createInteraction(prior: Prior, anchors: readonly Seal[]): KeyEventMessage<InteractionEventBody> {
  return keyEventMessage(
    encodeEvent<InteractionEventBody>({
      v: KERI_VERSION_STRINGS[prior.version],
      t: "ixn",
      d: "",
      ...continuationFields(prior),
      a: anchors.map(encodeSeal),
    }),
  );
}

/** A delegated one when the log has a delegator */
export function createRotation(
  prior: Prior,
  args: RotateArgs,
): KeyEventMessage<RotationEventBody | DelegatedRotationEventBody> {
  const { witnesses = prior.witnesses } = args;
  // Unchanged witnesses keep their threshold, which may not be the one that is worked out from them.
  const unchanged = args.witnesses ? undefined : prior.witnessThreshold;

  const v = KERI_VERSION_STRINGS[prior.version];
  const fields = {
    ...continuationFields(prior),
    ...keyFields(args),
    bt: (args.witnessThreshold ?? unchanged ?? ampleThreshold(witnesses.length)).toString(16),
    br: prior.witnesses.filter((witness) => !witnesses.includes(witness)),
    ba: witnesses.filter((witness) => !prior.witnesses.includes(witness)),
    ...(prior.version === 2 && { c: [] }),
    a: (args.anchors ?? []).map(encodeSeal),
  };

  return prior.delegator
    ? keyEventMessage(encodeEvent<DelegatedRotationEventBody>({ v, t: "drt", d: "", ...fields }))
    : keyEventMessage(encodeEvent<RotationEventBody>({ v, t: "rot", d: "", ...fields }));
}

export function isInception(body: KeyEventBody): body is InceptionEventBody | DelegatedInceptionEventBody {
  return body.t === "icp" || body.t === "dip";
}

export function isRotation(body: KeyEventBody): body is RotationEventBody | DelegatedRotationEventBody {
  return body.t === "rot" || body.t === "drt";
}

export function isDelegated(body: KeyEventBody): body is DelegatedInceptionEventBody | DelegatedRotationEventBody {
  return body.t === "dip" || body.t === "drt";
}
