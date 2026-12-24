import { decodePrimitive, keys, prefixes } from "../cesr/main.ts";
import {
  bodyOf,
  type CredentialMessage,
  type DipEventBody,
  type DrtEventBody,
  encodeEvent,
  type InceptEventBody,
  type InteractEventBody,
  type IssueEventBody,
  KERI_VERSION_STRINGS,
  type KeriVersion,
  type KeyEventMessage,
  keyEventMessage,
  type RegistryMessage,
  type RotateEventBody,
  verifyEventSaid,
} from "../events/main.ts";
import { isTransferable, type Threshold } from "../keys/main.ts";

export interface InceptArgs {
  signingKeys: readonly string[];
  signingThreshold?: Threshold;
  nextKeyDigests: readonly string[];
  nextThreshold?: Threshold;
  backers?: readonly string[];
  backerThreshold?: number;
  /** Configuration traits, from KERI's `TraitDex`: `EO` (establishment only), `DND` (do not delegate). */
  configTraits?: string[];
}

export interface DelegatedInceptArgs extends InceptArgs {
  delegator: string;
}

/** The event that the next one follows */
export interface Prior {
  identifier: string;
  sequence: number;
  digest: string;
  /** The backers after it */
  backers: readonly string[];
}

export interface RotateArgs {
  signingKeys: readonly string[];
  signingThreshold?: Threshold;
  nextKeyDigests: readonly string[];
  nextThreshold?: Threshold;
  removeBackers?: readonly string[];
  addBackers?: readonly string[];
  backerThreshold?: number;
  data?: readonly Record<string, unknown>[];
}

/** KERI writes a threshold in hex: ten is `"a"`, sixteen is `"10"`. */
function toThreshold(count: number): string {
  return count.toString(16);
}

/**
 * Defaults to KERI's `ample`: the smallest threshold that still tolerates the
 * largest fault count the backer set admits. Not a plain majority — three
 * backers require all three.
 */
function backerThreshold(explicit: number | undefined, backers: readonly string[]): string {
  if (explicit !== undefined) {
    return toThreshold(explicit);
  }

  const n = backers.length;
  if (n === 0) {
    return "0";
  }

  const least = Math.max(1, Math.floor((n - 1) / 3));
  const most = Math.max(1, Math.ceil((n - 1) / 3));
  return toThreshold(Math.min(n, Math.ceil((n + least + 1) / 2), Math.ceil((n + most + 1) / 2)));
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
  const { i, s, d } = bodyOf(source);
  // KERIpy ignores a seal on a credential that does not name the log it points to.
  const seal = message.kind === "credential" ? { i, s, d } : { s, d };
  return { ...message, sourceSeals: [...message.sourceSeals, seal] };
}

function inceptionFields(args: InceptArgs) {
  const keys = args.signingKeys;
  if (keys.length === 0) {
    throw new Error("No keys provided in inception event");
  }

  const backers = args.backers ?? [];

  return {
    s: "0",
    kt: args.signingThreshold ?? toThreshold(keys.length),
    k: [...keys],
    nt: args.nextThreshold ?? toThreshold(args.nextKeyDigests.length),
    n: [...args.nextKeyDigests],
    bt: backerThreshold(args.backerThreshold, backers),
    b: [...backers],
    c: [...(args.configTraits ?? [])],
    a: [],
  };
}

export function createInception(version: KeriVersion, args: InceptArgs): KeyEventMessage<InceptEventBody> {
  const fields = inceptionFields(args);
  const [key] = args.signingKeys;
  const transferable = args.signingKeys.length > 1 || isTransferable(key);

  return keyEventMessage(
    encodeEvent<InceptEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "icp",
      d: "",
      i: transferable ? "" : key,
      ...fields,
    }),
  );
}

export function createDelegatedInception(
  version: KeriVersion,
  args: DelegatedInceptArgs,
): KeyEventMessage<DipEventBody> {
  return keyEventMessage(
    encodeEvent<DipEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "dip",
      d: "",
      i: "",
      ...inceptionFields(args),
      di: args.delegator,
    }),
  );
}

function continuationFields(prior: Prior) {
  return { i: prior.identifier, s: (prior.sequence + 1).toString(16), p: prior.digest };
}

export function createInteraction(
  version: KeriVersion,
  prior: Prior,
  data: readonly Record<string, unknown>[],
): KeyEventMessage<InteractEventBody> {
  return keyEventMessage(
    encodeEvent<InteractEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "ixn",
      d: "",
      ...continuationFields(prior),
      a: [...data],
    }),
  );
}

function rotationFields(version: KeriVersion, prior: Prior, args: RotateArgs) {
  const removed = args.removeBackers ?? [];
  const added = args.addBackers ?? [];
  const backers = prior.backers.filter((backer) => !removed.includes(backer)).concat(added);

  return {
    ...continuationFields(prior),
    kt: args.signingThreshold ?? toThreshold(args.signingKeys.length),
    k: [...args.signingKeys],
    nt: args.nextThreshold ?? toThreshold(args.nextKeyDigests.length),
    n: [...args.nextKeyDigests],
    bt: backerThreshold(args.backerThreshold, backers),
    br: [...removed],
    ba: [...added],
    ...(version === 2 && { c: [] }),
    a: [...(args.data ?? [])],
  };
}

export function createRotation(version: KeriVersion, prior: Prior, args: RotateArgs): KeyEventMessage<RotateEventBody> {
  return keyEventMessage(
    encodeEvent<RotateEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "rot",
      d: "",
      ...rotationFields(version, prior, args),
    }),
  );
}

export function createDelegatedRotation(
  version: KeriVersion,
  prior: Prior,
  args: RotateArgs,
): KeyEventMessage<DrtEventBody> {
  return keyEventMessage(
    encodeEvent<DrtEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "drt",
      d: "",
      ...rotationFields(version, prior, args),
    }),
  );
}

/** The `t` values that belong in a Key Event Log. `rct` is not one — a receipt is *about* an event. */
const KEL_EVENT_TYPES: ReadonlySet<string> = new Set(["icp", "ixn", "rot", "dip", "drt"]);

export function isKelEventType(t: unknown): boolean {
  return typeof t === "string" && KEL_EVENT_TYPES.has(t);
}

/** Binds the identifier to the event: either as its SAID, or as the one key that signs it. */
export function verifyInception(body: InceptEventBody | DipEventBody): void {
  if (body.s !== "0") {
    throw new Error(`Inception event must have sequence number 0, got ${body.s}`);
  }

  // Covers `i` too, unless it is a key.
  const said = verifyEventSaid(body);
  if (!said.ok) {
    throw new Error(said.error);
  }

  if (body.t === "dip" || !Object.hasOwn(keys.codes, decodePrimitive(prefixes, body.i).code)) {
    return;
  }

  if (body.k.length !== 1 || body.k[0] !== body.i) {
    throw new Error(`Identifier ${body.i} is a key, so it must be the only signing key`);
  }

  if (!isTransferable(body.i) && (body.n.length > 0 || body.b.length > 0 || body.a.length > 0)) {
    throw new Error(`Non-transferable identifier ${body.i} cannot have next keys, backers or seals`);
  }
}
