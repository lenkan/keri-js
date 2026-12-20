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
  type KeyEventBody,
  type KeyEventMessage,
  keyEventMessage,
  type RegistryMessage,
  type RotateEventBody,
} from "../events/main.ts";
import { isTransferable, type Threshold } from "../keys/main.ts";

export type { DipEventBody, DrtEventBody, InceptEventBody, InteractEventBody, KeyEventBody, RotateEventBody };

export interface KeyState {
  identifier: string;
  signingThreshold: Threshold;
  signingKeys: string[];
  nextThreshold: Threshold;
  nextKeyDigests: string[];
  backerThreshold: string;
  backers: string[];
  configTraits: string[];
  delegator?: string;
  lastEvent: {
    i: string;
    s: string;
    d: string;
  };
  lastEstablishment: {
    i: string;
    s: string;
    d: string;
  };
}

export interface InceptArgs {
  signingKeys: string[];
  signingThreshold?: Threshold;
  /** Digests of the next keys, not the keys themselves — see {@link nextKeyDigest}. */
  nextKeyDigests: string[];
  nextThreshold?: Threshold;
  backers?: string[];
  backerThreshold?: number;
  /** Configuration traits, from KERI's `TraitDex`: `EO` (establishment only), `DND` (do not delegate). */
  configTraits?: string[];
}

/** What an event can anchor: a key event of another identifier, or an event of a registry. */
export type Anchorable = KeyEventMessage | RegistryMessage;

export interface InteractArgs {
  /** Events to anchor, as the seals that commit to them */
  anchors?: readonly Anchorable[];
  /** Other seals, written as they are */
  data?: readonly Record<string, unknown>[];
}

export interface RotateArgs {
  signingKeys: string[];
  signingThreshold?: Threshold;
  /** Digests of the next keys, not the keys themselves — see {@link nextKeyDigest}. */
  nextKeyDigests: string[];
  nextThreshold?: Threshold;
  anchors?: readonly Anchorable[];
  data?: readonly Record<string, unknown>[];
  removeBackers?: string[];
  addBackers?: string[];
  backerThreshold?: number;
}

export interface DelegatedInceptArgs extends InceptArgs {
  delegator: string;
}

export type DelegatedRotateArgs = RotateArgs;

/** KERI writes a threshold in hex: ten is `"a"`, sixteen is `"10"`. */
function toThreshold(count: number): string {
  return count.toString(16);
}

/**
 * Defaults to KERI's `ample`: the smallest threshold that still tolerates the
 * largest fault count the backer set admits. Not a plain majority — three
 * backers require all three.
 */
function backerThreshold(explicit: number | undefined, backers: string[]): string {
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

/** What an anchoring event puts in its `a` to commit to `event`. */
function seal(event: Anchorable): { i: string; s: string; d: string } {
  const { i, s, d } = bodyOf(event);
  return { i, s, d };
}

function seals(args: { anchors?: readonly Anchorable[]; data?: readonly Record<string, unknown>[] }) {
  return [...(args.anchors ?? []).map(seal), ...(args.data ?? [])];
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

/** The backer set a rotation establishes, which is the one that has to receipt it. */
export function applyBackerChanges(backers: string[], removed: string[], added: string[]): string[] {
  return backers.filter((backer) => !removed.includes(backer)).concat(added);
}

/**
 * The backer set that has to receipt `event`, and so the positions its witness signatures are
 * indexed by.
 *
 * A rotation is receipted by the set it establishes, not the one it replaces, so its own `br`/`ba`
 * decide. `state` is the key state the event applies to, and is only needed for a `dip`'s
 * successors — an inception carries its backers itself.
 */
export function backersFor(event: { readonly body: KeyEventBody }, state: KeyState | null): string[] {
  const { body } = event;

  if (body.t === "icp" || body.t === "dip") {
    return body.b;
  }

  if (state === null) {
    throw new Error(`Backers of a ${body.t} come from the key state, which was not given`);
  }

  if (body.t === "rot" || body.t === "drt") {
    return applyBackerChanges(state.backers, body.br, body.ba);
  }

  return state.backers;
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
    k: keys,
    nt: args.nextThreshold ?? toThreshold(args.nextKeyDigests.length),
    n: args.nextKeyDigests,
    bt: backerThreshold(args.backerThreshold, backers),
    b: backers,
    c: args.configTraits ?? [],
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

function continuationFields(state: KeyState) {
  return {
    i: state.identifier,
    s: (parseInt(state.lastEvent.s, 16) + 1).toString(16),
    p: state.lastEvent.d,
  };
}

export function createInteraction(
  version: KeriVersion,
  state: KeyState,
  args: InteractArgs,
): KeyEventMessage<InteractEventBody> {
  return keyEventMessage(
    encodeEvent<InteractEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "ixn",
      d: "",
      ...continuationFields(state),
      a: seals(args),
    }),
  );
}

function rotationFields(version: KeriVersion, state: KeyState, args: RotateArgs) {
  if (!state.nextKeyDigests[0]) {
    throw new Error(`State for id ${state.identifier} does not contain pre-committed next key digest`);
  }

  const removed = args.removeBackers ?? [];
  const added = args.addBackers ?? [];

  return {
    ...continuationFields(state),
    kt: args.signingThreshold ?? toThreshold(args.signingKeys.length),
    k: args.signingKeys,
    nt: args.nextThreshold ?? toThreshold(args.nextKeyDigests.length),
    n: args.nextKeyDigests,
    bt: backerThreshold(args.backerThreshold, applyBackerChanges(state.backers, removed, added)),
    br: removed,
    ba: added,
    ...(version === 2 && { c: [] }),
    a: seals(args),
  };
}

export function createRotation(
  version: KeriVersion,
  state: KeyState,
  args: RotateArgs,
): KeyEventMessage<RotateEventBody> {
  return keyEventMessage(
    encodeEvent<RotateEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "rot",
      d: "",
      ...rotationFields(version, state, args),
    }),
  );
}

export function createDelegatedRotation(
  version: KeriVersion,
  state: KeyState,
  args: DelegatedRotateArgs,
): KeyEventMessage<DrtEventBody> {
  if (state.delegator === undefined) {
    throw new Error(`State for id ${state.identifier} has no delegator; cannot delegated-rotate`);
  }

  return keyEventMessage(
    encodeEvent<DrtEventBody>({
      v: KERI_VERSION_STRINGS[version],
      t: "drt",
      d: "",
      ...rotationFields(version, state, args),
    }),
  );
}

export function incept(args: InceptArgs): KeyEventMessage<InceptEventBody> {
  return createInception(1, args);
}

export function interact(state: KeyState, args: InteractArgs = {}): KeyEventMessage<InteractEventBody> {
  return createInteraction(1, state, args);
}

export function rotate(state: KeyState, args: RotateArgs): KeyEventMessage<RotateEventBody> {
  return createRotation(1, state, args);
}

export function delegatedIncept(args: DelegatedInceptArgs): KeyEventMessage<DipEventBody> {
  return createDelegatedInception(1, args);
}

export function delegatedRotate(state: KeyState, args: DelegatedRotateArgs): KeyEventMessage<DrtEventBody> {
  return createDelegatedRotation(1, state, args);
}

/** The `t` values that belong in a Key Event Log. `rct` is not one — a receipt is *about* an event. */
const KEL_EVENT_TYPES: ReadonlySet<string> = new Set(["icp", "ixn", "rot", "dip", "drt"]);

export function isKelEventType(t: unknown): boolean {
  return typeof t === "string" && KEL_EVENT_TYPES.has(t);
}

/**
 * Whether the event establishes keys — and so is signed by the keys it lists in
 * `k`, which for a rotation are the newly exposed ones. An `ixn` is signed by
 * the current state's keys instead.
 */
export function isEstablishment(t: unknown): boolean {
  return t === "icp" || t === "dip" || t === "rot" || t === "drt";
}
