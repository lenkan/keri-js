import { encodeBase64Int, Message } from "../src/cesr/main.ts";
import { type KeriMessage, type ParseInput, parse } from "../src/core/messages/main.ts";

export const AID = `D${"B".repeat(43)}`;
export const KEY = `B${"C".repeat(43)}`;
export const SAID = `E${"B".repeat(43)}`;
export const OTHER_SAID = `E${"C".repeat(43)}`;
export const SIGNATURE = `0B${"B".repeat(86)}`;

/** An indexed signature with arbitrary content */
export function indexedSig(index: number, fill = "B"): string {
  return `A${encodeBase64Int(index, 1)}${fill.repeat(86)}`;
}

const LEGACY = "KERI10JSON000000_";

/** One well formed body of every type. The SAIDs are not computed. */
export function bodies() {
  const inception = {
    v: LEGACY,
    t: "icp",
    d: SAID,
    i: SAID,
    s: "0",
    kt: "1",
    k: [AID],
    nt: "1",
    n: [SAID],
    bt: "0",
    b: [],
    c: [],
    a: [],
  };
  const rotation = {
    v: LEGACY,
    t: "rot",
    d: SAID,
    i: SAID,
    s: "1",
    p: OTHER_SAID,
    kt: "1",
    k: [AID],
    nt: ["1/2", "1/2"],
    n: [SAID],
    bt: "0",
    br: [],
    ba: [],
    a: [],
  };

  return {
    icp: inception,
    dip: { ...inception, t: "dip", di: AID },
    ixn: { v: LEGACY, t: "ixn", d: SAID, i: SAID, s: "2", p: OTHER_SAID, a: [{ i: SAID, s: "0", d: SAID }] },
    rot: rotation,
    drt: { ...rotation, t: "drt" },
    rct: { v: LEGACY, t: "rct", d: SAID, i: SAID, s: "0" },
    qry: { v: LEGACY, t: "qry", d: SAID, dt: "2024-01-01T00:00:00.000000+00:00", r: "mbx", rr: "", q: { i: AID } },
    rpy: { v: LEGACY, t: "rpy", d: SAID, dt: "2024-01-01T00:00:00.000000+00:00", r: "/loc/scheme", a: { eid: AID } },
    exn: {
      v: LEGACY,
      t: "exn",
      d: SAID,
      i: AID,
      rp: "",
      p: "",
      dt: "2024-01-01T00:00:00.000000+00:00",
      r: "/ipex/grant",
      q: {},
      a: {},
      e: {},
    },
    vcp: { v: LEGACY, t: "vcp", d: SAID, i: SAID, ii: AID, s: "0", c: ["NB"], bt: "0", b: [], n: SAID },
    iss: { v: LEGACY, t: "iss", d: SAID, i: SAID, s: "0", ri: OTHER_SAID, dt: "2024-01-01T00:00:00.000000+00:00" },
    rev: {
      v: LEGACY,
      t: "rev",
      d: SAID,
      i: SAID,
      s: "1",
      ri: OTHER_SAID,
      p: OTHER_SAID,
      dt: "2024-01-01T00:00:00.000000+00:00",
    },
    acdc: {
      v: "ACDC10JSON000000_",
      d: SAID,
      u: "0AAAAAAAAAAAAAAAAAAAAAAB",
      i: AID,
      ri: OTHER_SAID,
      s: SAID,
      a: { d: SAID, i: AID, LEI: "5493001KJTIIGC8Y1R17" },
      e: { d: SAID },
      r: { d: SAID },
    },
  };
}

const V2 = "KERICAACAAJSONAAAA.";

/** One well formed body of every type in version 2. The SAIDs are not computed. */
export function bodiesV2() {
  const { icp, dip, ixn, rot, rct } = bodies();
  const { a: seals, ...rotation } = { ...rot, v: V2 };
  const dt = "2024-01-01T00:00:00.000000+00:00";

  return {
    icp: { ...icp, v: V2 },
    dip: { ...dip, v: V2 },
    ixn: { ...ixn, v: V2 },
    rot: { ...rotation, c: [], a: seals },
    drt: { ...rotation, t: "drt", c: [], a: seals },
    rct: { ...rct, v: V2 },
    qry: { v: V2, t: "qry", d: SAID, i: AID, dt, r: "mbx", rr: "", q: { i: AID } },
    rpy: { v: V2, t: "rpy", d: SAID, i: AID, dt, r: "/loc/scheme", a: { eid: AID } },
    xip: {
      v: V2,
      t: "xip",
      d: SAID,
      u: "0AAAAAAAAAAAAAAAAAAAAAAB",
      i: AID,
      ri: "",
      dt,
      r: "/ipex/apply",
      q: {},
      a: {},
    },
    exn: { v: V2, t: "exn", d: SAID, i: AID, ri: AID, x: SAID, p: OTHER_SAID, dt, r: "/ipex/offer", q: {}, a: {} },
  };
}

export function readAll(input: ParseInput): Promise<KeriMessage[]> {
  return Array.fromAsync(parse(input));
}

/** The message a stream carrying only `body` reads as */
export async function readOne(body: { readonly v: string; readonly [key: string]: unknown }): Promise<KeriMessage> {
  const [message] = await readAll(new Message(body).raw);
  return message;
}
