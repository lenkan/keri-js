import type { ExchangeEventBody, QueryEventBody, ReplyEventBody } from "./body.ts";
import { encodeEvent, KERI_VERSION_STRINGS, timestamp } from "./encode-event.ts";
import { verifyKeyOrder } from "./key-order.ts";
import {
  type ExchangeMessage,
  exchangeMessage,
  type KeriMessage,
  type QueryMessage,
  queryMessage,
  type ReplyMessage,
  replyMessage,
} from "./message.ts";
import { saidify } from "./said.ts";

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

export interface ReplyArgs {
  route: string;
  data: Record<string, unknown>;
  timestamp?: Date;
}

export interface QueryArgs {
  route: string;
  query: Record<string, unknown>;
  timestamp?: Date;
}

export interface Sender {
  readonly id: string;
  readonly version: 1 | 2;
}

export function createQuery(sender: Sender, args: QueryArgs): QueryMessage {
  verifyKeyOrder(args.query, "query");

  return queryMessage(
    encodeEvent<QueryEventBody>({
      v: KERI_VERSION_STRINGS[sender.version],
      t: "qry",
      d: "",
      ...(sender.version === 2 && { i: sender.id }),
      dt: timestamp(args.timestamp),
      r: args.route,
      rr: "",
      q: args.query,
    }),
  );
}

export function createReply(sender: Sender, args: ReplyArgs): ReplyMessage {
  verifyKeyOrder(args.data, "data");

  return replyMessage(
    encodeEvent<ReplyEventBody>({
      v: KERI_VERSION_STRINGS[sender.version],
      t: "rpy",
      d: "",
      ...(sender.version === 2 && { i: sender.id }),
      dt: timestamp(args.timestamp),
      r: args.route,
      a: args.data,
    }),
  );
}

export function createExchange(sender: Sender, args: ExchangeArgs): ExchangeMessage {
  verifyKeyOrder(args.data, "data");
  verifyKeyOrder(args.query, "query");

  const recipient = args.recipient ?? "";
  if (typeof recipient !== "string") {
    throw new Error("The recipient is not a string, such as the `id` of an identifier");
  }
  const fields = {
    p: args.prior ?? "",
    dt: timestamp(args.timestamp),
    r: args.route,
    q: args.query ?? {},
    a: args.data ?? {},
  };

  if (sender.version === 2) {
    // Version 2 has no field for embedded messages. It nests them in the attachments instead.
    if (args.embeds) {
      throw new Error("Embedded messages in version 2 are not supported yet");
    }

    const v = KERI_VERSION_STRINGS[2];
    return exchangeMessage(
      encodeEvent<ExchangeEventBody>({ v, t: "exn", d: "", i: sender.id, ri: recipient, x: "", ...fields }),
    );
  }

  const v = KERI_VERSION_STRINGS[1];
  const e = args.embeds ? embedded(args.embeds) : {};
  return exchangeMessage(
    encodeEvent<ExchangeEventBody>({ v, t: "exn", d: "", i: sender.id, rp: recipient, ...fields, e }),
    args.embeds,
  );
}

function embedded(embeds: Record<string, KeriMessage>) {
  const bodies: Record<string, Record<string, unknown>> = Object.fromEntries(
    Object.entries(embeds).map(([label, { body }]) => [label, { ...body }]),
  );
  // KERIpy writes the labels first, and the SAID after them.
  return saidify({ ...bodies, d: "" }, ["d"]);
}
