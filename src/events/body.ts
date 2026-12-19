import type { Threshold } from "../keys/main.ts";

type Fields = Record<string, unknown>;

export type InceptEventBody = {
  v: string;
  t: "icp";
  d: string;
  i: string;
  s: string;
  kt: Threshold;
  k: string[];
  nt: Threshold;
  n: string[];
  bt: string;
  b: string[];
  c: string[];
  a: Fields[];
};

export type DipEventBody = Omit<InceptEventBody, "t"> & { t: "dip"; di: string };

export type InteractEventBody = {
  v: string;
  t: "ixn";
  d: string;
  i: string;
  s: string;
  p: string;
  a: Fields[];
};

export type RotateEventBody = {
  v: string;
  t: "rot";
  d: string;
  i: string;
  s: string;
  p: string;
  kt: Threshold;
  k: string[];
  nt: Threshold;
  n: string[];
  bt: string;
  br: string[];
  ba: string[];
  a: Fields[];
};

/** No `di`: v1 gives `drt` the same fields as `rot`. The delegator is established by the `dip`. */
export type DrtEventBody = Omit<RotateEventBody, "t"> & { t: "drt" };

export type KeyEventBody = InceptEventBody | DipEventBody | InteractEventBody | RotateEventBody | DrtEventBody;

export type ReceiptEventBody = {
  v: string;
  t: "rct";
  d: string;
  i: string;
  s: string;
};

export type QueryEventBody = {
  v: string;
  t: "qry";
  d: string;
  dt: string;
  r: string;
  rr: string;
  q: Fields;
};

export type ReplyEventBody = {
  v: string;
  t: "rpy";
  d: string;
  dt: string;
  r: string;
  a: Fields;
};

export type ExchangeEventBody = {
  v: string;
  t: "exn";
  d: string;
  i: string;
  rp: string;
  p: string;
  dt: string;
  r: string;
  q: Fields;
  a: Fields;
  e: Record<string, string | Fields>;
};

export type RoutedEventBody = ExchangeEventBody | QueryEventBody | ReplyEventBody;

export type RegistryInceptEventBody = {
  v: string;
  t: "vcp";
  d: string;
  i: string;
  ii: string;
  s: string;
  c: string[];
  bt: string;
  b: string[];
  n: string;
};

export type IssueEventBody = {
  v: string;
  t: "iss";
  d: string;
  /** Credential SAID */
  i: string;
  s: string;
  /** Registry SAID */
  ri: string;
  dt: string;
};

export type RevokeEventBody = {
  v: string;
  t: "rev";
  d: string;
  i: string;
  s: string;
  ri: string;
  p: string;
  dt: string;
};

export type RegistryEventBody = RegistryInceptEventBody | IssueEventBody | RevokeEventBody;

export interface CredentialSubject {
  /** Subject SAID */
  d: string;
  /** Issuee AID */
  i?: string;
  /** Issuance timestamp */
  dt?: string;
  [key: string]: string | undefined;
}

export interface CredentialRules {
  /** Rules SAID */
  d: string;
  [key: string]: string | Fields | undefined;
}

export interface CredentialEdges {
  /** Edges SAID */
  d: string;
  [key: string]: string | Fields | undefined;
}

export type CredentialBody = {
  v: string;
  /** Credential SAID */
  d: string;
  u?: string;
  /** Issuer AID */
  i: string;
  /** Registry AID */
  ri: string;
  /** Schema SAID */
  s: string;
  /** Claims, or their SAID when the credential is compact */
  a: string | CredentialSubject;
  e?: string | CredentialEdges;
  r: string | CredentialRules;
};

type Check = (value: unknown) => boolean;
type Shape = Readonly<Record<string, Check>>;

function isString(value: unknown): boolean {
  return typeof value === "string";
}

function isObject(value: unknown): boolean {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isList(check: Check): Check {
  return (value) => Array.isArray(value) && value.every(check);
}

function isOptional(check: Check): Check {
  return (value) => value === undefined || check(value);
}

function isEither(...checks: Check[]): Check {
  return (value) => checks.some((check) => check(value));
}

const isStrings = isList(isString);
const isThreshold = isEither(isString, isStrings);
const isSection = isEither(isString, isObject);

const establishment: Shape = {
  i: isString,
  s: isString,
  kt: isThreshold,
  k: isStrings,
  nt: isThreshold,
  n: isStrings,
  bt: isString,
  a: isList(isObject),
};
const inception: Shape = { ...establishment, b: isStrings, c: isStrings };
const rotation: Shape = { ...establishment, p: isString, br: isStrings, ba: isStrings };

const KEY_EVENTS: Record<string, Shape> = {
  icp: inception,
  dip: { ...inception, di: isString },
  ixn: { i: isString, s: isString, p: isString, a: isList(isObject) },
  rot: rotation,
  drt: rotation,
};

const RECEIPTS: Record<string, Shape> = { rct: { i: isString, s: isString } };

const ROUTED: Record<string, Shape> = {
  exn: { i: isString, rp: isString, p: isString, dt: isString, r: isString, q: isObject, a: isObject, e: isObject },
  qry: { dt: isString, r: isString, rr: isString, q: isObject },
  rpy: { dt: isString, r: isString, a: isObject },
};

const REGISTRY: Record<string, Shape> = {
  vcp: { i: isString, ii: isString, s: isString, c: isStrings, bt: isString, b: isStrings, n: isString },
  iss: { i: isString, s: isString, ri: isString, dt: isString },
  rev: { i: isString, s: isString, ri: isString, p: isString, dt: isString },
};

const CREDENTIAL: Shape = {
  u: isOptional(isString),
  i: isString,
  ri: isString,
  s: isString,
  a: isSection,
  e: isOptional(isSection),
  r: isSection,
};

function matches(body: Fields, shape: Shape | undefined): boolean {
  return (
    shape !== undefined &&
    isString(body.v) &&
    isString(body.d) &&
    Object.entries(shape).every(([name, check]) => check(body[name]))
  );
}

function shapeOf(shapes: Record<string, Shape>, body: Fields): Shape | undefined {
  return typeof body.t === "string" && Object.hasOwn(shapes, body.t) ? shapes[body.t] : undefined;
}

export function isKeyEventBody(body: Fields): body is KeyEventBody {
  return matches(body, shapeOf(KEY_EVENTS, body));
}

export function isReceiptBody(body: Fields): body is ReceiptEventBody {
  return matches(body, shapeOf(RECEIPTS, body));
}

export function isRoutedBody(body: Fields): body is RoutedEventBody {
  return matches(body, shapeOf(ROUTED, body));
}

export function isRegistryBody(body: Fields): body is RegistryEventBody {
  return matches(body, shapeOf(REGISTRY, body));
}

export function isCredentialBody(body: Fields): body is CredentialBody {
  return matches(body, CREDENTIAL);
}
