import { encodePrimitive, Message, salts, VersionString } from "../../cesr/main.ts";
import { encodeThreshold, isTransferable, type Threshold } from "../keys/main.ts";
import {
  type CredentialBody,
  type CredentialEdges,
  type CredentialRules,
  type CredentialSubject,
  type DelegatedInceptionEventBody,
  type DelegatedRotationEventBody,
  type ExchangeEventBody,
  type InceptionEventBody,
  type InteractionEventBody,
  type IssuanceEventBody,
  type QueryEventBody,
  type ReceiptEventBody,
  type RegistryInceptionEventBody,
  type ReplyEventBody,
  type RevocationEventBody,
  type RotationEventBody,
  saidifyBody,
} from "./body.ts";
import { ATTRIBUTE_METADATA } from "./credential-message.ts";
import {
  type CredentialMessage,
  type ExchangeMessage,
  type KeriMessage,
  type KeyEventMessage,
  type NonTransferableSignature,
  type QueryMessage,
  type ReceiptMessage,
  type RegistryMessage,
  type ReplyMessage,
  signedBody,
} from "./message.ts";
import { saidify } from "./said.ts";
import { encodeSeal, type Seal } from "./seal.ts";

/** For the `v` of a new body. {@link saidifyBody} writes the size. */
const KERI_VERSION_STRINGS: Readonly<Record<1 | 2, string>> = {
  1: VersionString.KERI_LEGACY,
  2: VersionString.KERI,
};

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

export interface Sender {
  readonly id: string;
  readonly version: 1 | 2;
}

export interface QueryArgs {
  route: string;
  query: Record<string, unknown>;
  timestamp?: Date;
}

export interface ReplyArgs {
  route: string;
  data: Record<string, unknown>;
  timestamp?: Date;
}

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

export interface IssuanceArgs {
  /** The SAID of the credential */
  credential: string;
  /** The identifier of the registry */
  registry: string;
  timestamp?: Date;
}

export interface RevocationArgs extends IssuanceArgs {
  /** The SAID of the issuance event */
  issuance: string;
}

export interface IssueArgs {
  issuer: string;
  /** The identifier of the registry */
  registry: string;
  schema: string;
  issuee?: string;
  claims: Record<string, unknown>;
  edges?: Record<string, unknown>;
  rules?: Record<string, unknown>;
  /** Of the credential and of its issuance */
  timestamp?: Date;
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
  const i = delegator || keys.length > 1 || isTransferable(key) ? "" : key;

  const body = delegator
    ? saidifyBody<DelegatedInceptionEventBody>({ v, t: "dip", d: "", i, ...fields, di: delegator })
    : saidifyBody<InceptionEventBody>({ v, t: "icp", d: "", i, ...fields });

  return {
    kind: "key-event",
    body,
    raw: new Message(body).raw,
    signatures: [],
    witnessSignatures: [],
    sourceSeals: [],
  };
}

export function createInteraction(prior: Prior, anchors: readonly Seal[]): KeyEventMessage<InteractionEventBody> {
  const body = saidifyBody<InteractionEventBody>({
    v: KERI_VERSION_STRINGS[prior.version],
    t: "ixn",
    d: "",
    ...continuationFields(prior),
    a: anchors.map(encodeSeal),
  });

  return {
    kind: "key-event",
    body,
    raw: new Message(body).raw,
    signatures: [],
    witnessSignatures: [],
    sourceSeals: [],
  };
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

  const body = prior.delegator
    ? saidifyBody<DelegatedRotationEventBody>({ v, t: "drt", d: "", ...fields })
    : saidifyBody<RotationEventBody>({ v, t: "rot", d: "", ...fields });

  return {
    kind: "key-event",
    body,
    raw: new Message(body).raw,
    signatures: [],
    witnessSignatures: [],
    sourceSeals: [],
  };
}

/** A receipt of `event`, in its version. The signatures are over the event. */
export function receipt(
  event: KeyEventMessage,
  nonTransferableSignatures: readonly NonTransferableSignature[] = [],
): ReceiptMessage {
  const { v, d, i, s } = signedBody(event);
  const body = saidifyBody<ReceiptEventBody>({ v, t: "rct", d, i, s });

  return { kind: "receipt", body, raw: new Message(body).raw, witnessSignatures: [], nonTransferableSignatures };
}

export function createQuery(sender: Sender, args: QueryArgs): QueryMessage {
  const body = saidifyBody<QueryEventBody>({
    v: KERI_VERSION_STRINGS[sender.version],
    t: "qry",
    d: "",
    ...(sender.version === 2 && { i: sender.id }),
    dt: timestamp(args.timestamp),
    r: args.route,
    rr: "",
    q: args.query,
  });

  return { kind: "query", body, raw: new Message(body).raw, endorsements: [], nonTransferableSignatures: [] };
}

export function createReply(sender: Sender, args: ReplyArgs): ReplyMessage {
  const body = saidifyBody<ReplyEventBody>({
    v: KERI_VERSION_STRINGS[sender.version],
    t: "rpy",
    d: "",
    ...(sender.version === 2 && { i: sender.id }),
    dt: timestamp(args.timestamp),
    r: args.route,
    a: args.data,
  });

  return { kind: "reply", body, raw: new Message(body).raw, endorsements: [], nonTransferableSignatures: [] };
}

export function createExchange(sender: Sender, args: ExchangeArgs): ExchangeMessage {
  const { embeds = {} } = args;
  const recipient = args.recipient ?? "";
  if (typeof recipient !== "string") {
    throw new Error("The recipient is not a string, such as the `id` of an identifier");
  }
  // Version 2 has no field for embedded messages. It nests them in the attachments instead.
  if (sender.version === 2 && args.embeds) {
    throw new Error("Embedded messages in version 2 are not supported yet");
  }

  const v = KERI_VERSION_STRINGS[sender.version];
  const fields = {
    p: args.prior ?? "",
    dt: timestamp(args.timestamp),
    r: args.route,
    q: args.query ?? {},
    a: args.data ?? {},
  };

  const body =
    sender.version === 2
      ? saidifyBody<ExchangeEventBody>({ v, t: "exn", d: "", i: sender.id, ri: recipient, x: "", ...fields })
      : saidifyBody<ExchangeEventBody>({
          v,
          t: "exn",
          d: "",
          i: sender.id,
          rp: recipient,
          ...fields,
          e: args.embeds ? embedded(args.embeds) : {},
        });

  return {
    kind: "exchange",
    body,
    raw: new Message(body).raw,
    endorsements: [],
    nonTransferableSignatures: [],
    embeds,
  };
}

// The events of registries and credentials are not signed: the issuer anchors them in its log.

export function createRegistryInception(args: {
  issuer: string;
  nonce?: string;
}): RegistryMessage<RegistryInceptionEventBody> {
  const body = saidifyBody<RegistryInceptionEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "vcp",
    d: "",
    i: "",
    ii: args.issuer,
    s: "0",
    c: ["NB"],
    bt: "0",
    b: [],
    n: args.nonce ?? randomNonce(),
  });

  return { kind: "registry", body, raw: new Message(body).raw, sourceSeals: [] };
}

export function createIssuance(args: IssuanceArgs): RegistryMessage<IssuanceEventBody> {
  const body = saidifyBody<IssuanceEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "iss",
    d: "",
    i: args.credential,
    s: "0",
    ri: args.registry,
    dt: timestamp(args.timestamp),
  });

  return { kind: "registry", body, raw: new Message(body).raw, sourceSeals: [] };
}

export function createRevocation(args: RevocationArgs): RegistryMessage<RevocationEventBody> {
  const body = saidifyBody<RevocationEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "rev",
    d: "",
    i: args.credential,
    s: "1",
    ri: args.registry,
    p: args.issuance,
    dt: timestamp(args.timestamp),
  });

  return { kind: "registry", body, raw: new Message(body).raw, sourceSeals: [] };
}

export function createCredential(args: IssueArgs): CredentialMessage {
  const metadata = Object.keys(args.claims).find((name) => ATTRIBUTE_METADATA.includes(name));
  if (metadata) {
    throw new Error(`"${metadata}" is not a claim, it is a field of the attribute section`);
  }

  if (typeof args.issuer !== "string") {
    throw new Error("The issuer is not a string, such as the `id` of an identifier");
  }
  if (typeof args.registry !== "string") {
    throw new Error("The registry is not a string, such as the `id` of a registry");
  }

  // An object here would be written as `{}` without complaint
  if (args.issuee && typeof args.issuee !== "string") {
    throw new Error("The issuee is not a string, such as the `id` of an identifier");
  }

  const claims = Object.entries(args.claims).map(([name, value]) => [
    name,
    value instanceof Date ? timestamp(value) : value,
  ]);

  const body = saidifyBody<CredentialBody>({
    v: VersionString.ACDC_LEGACY,
    d: "",
    i: args.issuer,
    ri: args.registry,
    s: args.schema,
    a: section<CredentialSubject>({
      ...(args.issuee && { i: args.issuee }),
      dt: timestamp(args.timestamp),
      ...Object.fromEntries(claims),
    }),
    ...(args.edges && { e: section<CredentialEdges>(args.edges) }),
    r: section<CredentialRules>(args.rules ?? {}),
  });

  return { kind: "credential", body, raw: new Message(body).raw, sourceSeals: [] };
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

function continuationFields(prior: Prior) {
  return { i: prior.id, s: (prior.sequence + 1).toString(16), p: prior.digest };
}

function embedded(embeds: Record<string, KeriMessage>) {
  const bodies: Record<string, Record<string, unknown>> = Object.fromEntries(
    Object.entries(embeds).map(([label, { body }]) => [label, { ...body }]),
  );
  // KERIpy writes the labels first, and the SAID after them.
  return saidify({ ...bodies, d: "" }, ["d"]);
}

/** A SAID given in `fields` is replaced, since it is computed over the placeholder */
function section<T extends { d: string }>(fields: Record<string, unknown>): T {
  const { d: _, ...rest } = fields;
  return saidify({ d: "", ...rest }, ["d"]) as T;
}

/** KERI writes microseconds, and a `Date` holds milliseconds. */
function timestamp(date: Date = new Date()): string {
  return date.toISOString().replace("Z", "000+00:00");
}

function randomNonce(): string {
  return encodePrimitive(salts, { code: "0A", value: crypto.getRandomValues(new Uint8Array(16)) });
}
