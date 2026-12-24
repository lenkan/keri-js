import { decodeUtf8 } from "../cesr/main.ts";
import { encode, type KeriMessage, parse } from "../main.ts";
import { type Logger, logger } from "./logger.ts";
import { createMailboxResponse } from "./sse.ts";
import { keriTimestamp } from "./timestamp.ts";
import type { MailboxReply, Witness, WitnessEvent } from "./witness.ts";
import { WitnessError } from "./witness-error.ts";

export interface RouterOptions {
  logger?: Logger;
}

function withFirstSeen(message: KeriMessage, timestamp: Date): KeriMessage {
  if (message.kind !== "key-event") {
    return message;
  }

  return {
    ...message,
    firstSeen: { fn: message.body.s, dt: keriTimestamp(timestamp) },
  };
}

/** Only key events are stamped as first seen. `trailing` messages are written as they are. */
function createResponse(events: readonly WitnessEvent[], trailing: readonly KeriMessage[] = []): Response {
  const body = decodeUtf8(
    encode([...events.map(({ message, timestamp }) => withFirstSeen(message, timestamp)), ...trailing]),
  );

  return new Response(body, {
    status: 200,
    headers: { "Content-Type": "application/json+cesr" },
  });
}

/**
 * Names who the OOBI is *about*. KERIpy prefers this header over the AID in the
 * URL and binds the contact alias to it, so answering a controller's OOBI with
 * the witness's own AID makes the resolver treat the controller as the witness
 * — and peer traffic then goes to the witness's controller endpoint instead of
 * into the controller's mailbox.
 */
function withSubject(response: Response, aid: string): Response {
  response.headers.set("Keri-Aid", aid);
  return response;
}

/** Any origin, since there are no cookies to protect: what is not public is asked for with a signature. */
function withCors(response: Response): Response {
  response.headers.set("Access-Control-Allow-Origin", "*");
  response.headers.set("Access-Control-Allow-Methods", "GET, POST");
  response.headers.set("Access-Control-Allow-Headers", "Content-Type, CESR-ATTACHMENT");
  response.headers.set("Access-Control-Expose-Headers", "Keri-Aid");
  response.headers.set("Access-Control-Max-Age", "86400");
  return response;
}

export function createRouter(witness: Witness, options: RouterOptions = {}): (request: Request) => Promise<Response> {
  const log = logger(options.logger);

  /** The messages of the body and its detached attachments, which are one CESR stream. */
  async function* readMessages(request: Request): AsyncGenerator<KeriMessage> {
    const atc = request.headers.get("CESR-ATTACHMENT");
    if (atc === null) {
      throw new WitnessError("Missing the CESR-ATTACHMENT header");
    }

    const stream = (await request.text()) + atc;
    try {
      yield* parse(stream);
    } catch (error) {
      throw new WitnessError(`Malformed message: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  async function handleReceiptRequest(request: Request): Promise<Response> {
    const receipts: WitnessEvent[] = [];

    for await (const message of readMessages(request)) {
      if (message.kind !== "key-event") {
        throw new WitnessError(`Expected a key event, got a ${message.kind} message`);
      }

      receipts.push({ message: await witness.receipt(message), timestamp: new Date() });
    }

    log.debug("POST /receipts: issued receipts", { count: receipts.length });
    return createResponse(receipts);
  }

  async function handleOobiRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const aid = url.pathname.split("/")[2];

    if (aid === undefined || aid === witness.identifier) {
      log.debug("GET /oobi: serving self", { count: witness.events.length });
      return withSubject(createResponse(witness.events), witness.identifier);
    }

    const events = (await Array.fromAsync(witness.getKeyEvents(aid))).map((event) => ({
      message: event,
      timestamp: new Date(event.firstSeen?.dt ?? 0),
    }));

    if (events.length === 0) {
      log.debug("GET /oobi: not found", { aid });
      return new Response("Not Found", { status: 404 });
    }

    // KERIpy's emit order: the KEL, then this witness's location, then the
    // role that points at it. The location is pointless without the role.
    const role = await witness.mailboxRole(aid);
    const trailing = role ? [...witness.location, role] : [];
    log.debug("GET /oobi: serving events", { aid, count: events.length, mailbox: role !== null });
    return withSubject(createResponse(events, trailing), aid);
  }

  async function handleMessageRequest(request: Request): Promise<Response> {
    const replies: MailboxReply[] = [];
    let count = 0;
    let queried = false;

    for await (const event of readMessages(request)) {
      queried ||= event.kind === "query" && event.body.r === "mbx";
      replies.push(...(await witness.handleMessage(event)));
      count++;
    }

    // A poll answers with the SSE snapshot even when it is empty — a 204 is how
    // KERIpy learns there is nothing new. Plain intake keeps its bare 200.
    if (queried) {
      log.debug("POST /: answered mailbox query", { count, replies: replies.length });
      return createMailboxResponse(replies);
    }

    log.debug("POST /: handled messages", { count });
    return new Response(null, { status: 200 });
  }

  async function route(request: Request): Promise<Response> {
    const { method } = request;
    const pathname = new URL(request.url).pathname;

    if (pathname === "/") {
      switch (method) {
        case "GET":
          return Response.json({ status: "OK" });
        case "POST":
          return handleMessageRequest(request);
        default:
          return new Response("Method Not Allowed", { status: 405 });
      }
    }

    if (pathname.startsWith("/oobi")) {
      switch (method) {
        case "GET":
          return handleOobiRequest(request);
        default:
          return new Response("Method Not Allowed", { status: 405 });
      }
    }

    if (pathname === "/receipts") {
      switch (method) {
        case "POST":
          return handleReceiptRequest(request);
        default:
          return new Response("Method Not Allowed", { status: 405 });
      }
    }

    return new Response("Not Found", { status: 404 });
  }

  async function answer(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    try {
      return await route(request);
    } catch (error) {
      if (error instanceof WitnessError) {
        log.warn(`rejecting ${request.method} ${new URL(request.url).pathname}`, { error: error.message });
        return Response.json({ error: error.message }, { status: 400 });
      }
      throw error;
    }
  }

  return async function handler(request: Request): Promise<Response> {
    return withCors(await answer(request));
  };
}
