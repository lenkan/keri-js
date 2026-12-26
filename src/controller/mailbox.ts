import { type KeriMessage, parse } from "../core/main.ts";
import { readRejection } from "./request.ts";

export interface MailboxReply {
  readonly id: number;
  readonly topic: string;
  readonly message: KeriMessage;
}

/**
 * What a witness answers to a `mbx` query, as it arrives. To get only what is new the next time, ask for each topic
 * from the last `id` plus one.
 */
export async function* readMailbox(response: Response): AsyncGenerator<MailboxReply> {
  if (!response.ok) {
    throw await readRejection(response);
  }

  const decoder = new TextDecoder();
  let buffer = "";
  for await (const chunk of readChunks(response)) {
    buffer += decoder.decode(chunk, { stream: true }).replaceAll("\r", "");

    const events = buffer.split("\n\n");
    buffer = events.pop() ?? "";
    for (const event of events) {
      yield* readReply(event);
    }
  }
}

/** Not every browser can iterate a stream */
async function* readChunks(response: Response): AsyncGenerator<Uint8Array> {
  const reader = response.body?.getReader();
  if (!reader) {
    return;
  }

  try {
    for (let next = await reader.read(); !next.done; next = await reader.read()) {
      yield next.value;
    }
  } finally {
    await reader.cancel();
  }
}

async function* readReply(event: string): AsyncGenerator<MailboxReply> {
  const fields = new Map<string, string>();
  for (const line of event.split("\n")) {
    const [, name, value] = /^(\w+): ?(.*)$/.exec(line) ?? [];
    if (name !== undefined) {
      fields.set(name, value);
    }
  }

  // KERIpy starts with an event that only has `retry`
  const data = fields.get("data");
  if (!data) {
    return;
  }

  for await (const message of parse(data)) {
    yield { id: Number(fields.get("id")), topic: fields.get("event") ?? "", message };
  }
}
