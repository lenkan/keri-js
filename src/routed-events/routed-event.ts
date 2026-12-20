import {
  type ExchangeEventBody,
  encodeEvent,
  KERI_VERSION_STRINGS,
  type KeriMessage,
  type QueryEventBody,
  type ReplyEventBody,
  type RoutedEventBody,
  type RoutedMessage,
  routedMessage,
  saidify,
  timestamp,
} from "../events/main.ts";

export type { ExchangeEventBody, QueryEventBody, ReplyEventBody, RoutedEventBody };

export interface QueryEventArgs {
  dt?: Date | string;
  r?: string;
  rr?: string;
  q: Record<string, unknown>;
}

export interface ReplyEventArgs {
  dt?: Date | string;
  r: string;
  a: Record<string, unknown>;
}

export function query(args: QueryEventArgs): RoutedMessage<QueryEventBody> {
  const body = encodeEvent<QueryEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "qry",
    d: "",
    dt: timestamp(args.dt),
    r: args.r ?? "",
    rr: args.rr ?? "",
    q: args.q,
  });

  return routedMessage(body);
}

export function queryV2(sender: string, args: QueryEventArgs): RoutedMessage<QueryEventBody> {
  const body = encodeEvent<QueryEventBody>({
    v: KERI_VERSION_STRINGS[2],
    t: "qry",
    d: "",
    i: sender,
    dt: timestamp(args.dt),
    r: args.r ?? "",
    rr: args.rr ?? "",
    q: args.q,
  });

  return routedMessage(body);
}

export function reply(args: ReplyEventArgs): RoutedMessage<ReplyEventBody> {
  const body = encodeEvent<ReplyEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "rpy",
    d: "",
    dt: timestamp(args.dt),
    r: args.r,
    a: args.a,
  });

  return routedMessage(body);
}

export function replyV2(sender: string, args: ReplyEventArgs): RoutedMessage<ReplyEventBody> {
  const body = encodeEvent<ReplyEventBody>({
    v: KERI_VERSION_STRINGS[2],
    t: "rpy",
    d: "",
    i: sender,
    dt: timestamp(args.dt),
    r: args.r,
    a: args.a,
  });

  return routedMessage(body);
}

export interface ExchangeEventArgs {
  sender: string;
  recipient?: string;
  p?: string;
  timestamp?: Date | string;
  route: string;
  query?: Record<string, unknown>;
  anchor?: Record<string, unknown>;
  embeds?: Record<string, KeriMessage>;
}

/** Version 2 has no field for embedded messages. It nests them in the attachments instead. */
export interface ExchangeV2EventArgs extends Omit<ExchangeEventArgs, "embeds"> {
  /** SAID of the `xip` that started the exchange */
  exchange?: string;
}

export interface ExchangeEmbedding {
  d: string;
  [key: string]: string | Record<string, unknown>;
}

export const IPEX_GRANT_ROUTE = "/ipex/grant";
export const CHALLENGE_RESPONSE_ROUTE = "/challenge/response";

export function exchange(args: ExchangeEventArgs): RoutedMessage<ExchangeEventBody> {
  const embeds = args.embeds ?? {};
  const block: ExchangeEmbedding = { d: "" };

  for (const [label, message] of Object.entries(embeds)) {
    block[label] = message.body;
  }

  const body = encodeEvent<ExchangeEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "exn",
    d: "",
    i: args.sender,
    rp: args.recipient ?? "",
    p: args.p ?? "",
    dt: timestamp(args.timestamp),
    r: args.route,
    q: args.query ?? {},
    a: args.anchor ?? {},
    e: args.embeds ? saidify(block, ["d"]) : {},
  });

  return routedMessage(body, embeds);
}

export function exchangeV2(args: ExchangeV2EventArgs): RoutedMessage<ExchangeEventBody> {
  const body = encodeEvent<ExchangeEventBody>({
    v: KERI_VERSION_STRINGS[2],
    t: "exn",
    d: "",
    i: args.sender,
    ri: args.recipient ?? "",
    x: args.exchange ?? "",
    p: args.p ?? "",
    dt: timestamp(args.timestamp),
    r: args.route,
    q: args.query ?? {},
    a: args.anchor ?? {},
  });

  return routedMessage(body);
}
