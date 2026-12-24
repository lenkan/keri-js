import {
  type CredentialMessage,
  type DipEventBody,
  type DrtEventBody,
  encodeEvent,
  type InceptEventBody,
  type InteractEventBody,
  type IssueEventBody,
  KERI_VERSION_STRINGS,
  type KeyEventBody,
  type KeyEventMessage,
  keyEventMessage,
  type RegistryMessage,
  type RotateEventBody,
  signedBody,
} from "../events/main.ts";
import { encodeThreshold, isTransferable, type Threshold } from "../keys/main.ts";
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
  anchors?: Seal[];
}

/** What an event needs of the key state it follows */
export interface Prior {
  identifier: string;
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
  issuance: RegistryMessage<IssueEventBody>,
): CredentialMessage;
export function attachSourceSeal(
  message: KeyEventMessage | RegistryMessage | CredentialMessage,
  source: KeyEventMessage | RegistryMessage,
): KeyEventMessage | RegistryMessage | CredentialMessage {
  const { i: identifier, s, d: digest } = signedBody(source);
  const sequence = Number.parseInt(s, 16);
  // KERIpy ignores a seal on a credential that does not name the log it points to.
  const seal = message.kind === "credential" ? { identifier, sequence, digest } : { sequence, digest };
  return { ...message, sourceSeals: [...message.sourceSeals, seal] };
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
export function createInception(args: InceptArgs): KeyEventMessage<InceptEventBody | DipEventBody> {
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
    return keyEventMessage(encodeEvent<DipEventBody>({ v, t: "dip", d: "", i: "", ...fields, di: delegator }));
  }

  const i = keys.length > 1 || isTransferable(key) ? "" : key;
  return keyEventMessage(encodeEvent<InceptEventBody>({ v, t: "icp", d: "", i, ...fields }));
}

function continuationFields(prior: Prior) {
  return { i: prior.identifier, s: (prior.sequence + 1).toString(16), p: prior.digest };
}

export function createInteraction(prior: Prior, anchors: readonly Seal[]): KeyEventMessage<InteractEventBody> {
  return keyEventMessage(
    encodeEvent<InteractEventBody>({
      v: KERI_VERSION_STRINGS[prior.version],
      t: "ixn",
      d: "",
      ...continuationFields(prior),
      a: anchors.map(encodeSeal),
    }),
  );
}

/** A delegated one when the log has a delegator */
export function createRotation(prior: Prior, args: RotateArgs): KeyEventMessage<RotateEventBody | DrtEventBody> {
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
    ? keyEventMessage(encodeEvent<DrtEventBody>({ v, t: "drt", d: "", ...fields }))
    : keyEventMessage(encodeEvent<RotateEventBody>({ v, t: "rot", d: "", ...fields }));
}

export function isInception(body: KeyEventBody): body is InceptEventBody | DipEventBody {
  return body.t === "icp" || body.t === "dip";
}

export function isRotation(body: KeyEventBody): body is RotateEventBody | DrtEventBody {
  return body.t === "rot" || body.t === "drt";
}

export function isDelegated(body: KeyEventBody): body is DipEventBody | DrtEventBody {
  return body.t === "dip" || body.t === "drt";
}

/** The `t` values that belong in a Key Event Log. `rct` is not one — a receipt is *about* an event. */
const KEL_EVENT_TYPES: ReadonlySet<string> = new Set(["icp", "ixn", "rot", "dip", "drt"]);

export function isKelEventType(t: unknown): boolean {
  return typeof t === "string" && KEL_EVENT_TYPES.has(t);
}
