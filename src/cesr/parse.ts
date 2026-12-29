import type { Message } from "./message.ts";
import { FrameReader, type Reader } from "./reader.ts";
import { Source } from "./source.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { encodeUtf8 } from "./utf8.ts";

const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;

export type ParseInput = Uint8Array | ArrayBuffer | string | ReadableStream<Uint8Array> | AsyncIterable<Uint8Array>;

export interface ParseOptions {
  /** Largest number of bytes to hold for an unfinished message. Defaults to 16 MiB. */
  maxBuffer?: number;
}

async function* toChunks(input: ParseInput): AsyncIterable<Uint8Array> {
  if (typeof input === "string") {
    yield encodeUtf8(input);
  } else if (input instanceof Uint8Array) {
    yield input;
  } else if (input instanceof ArrayBuffer) {
    yield new Uint8Array(input);
  } else if (input instanceof ReadableStream) {
    // Safari's ReadableStream is not async iterable.
    const reader = input.getReader();
    let finished = false;
    try {
      for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
        yield chunk.value;
      }
      finished = true;
    } finally {
      if (!finished) {
        await reader.cancel();
      }
      reader.releaseLock();
    }
  } else if (typeof input === "object" && input !== null && Symbol.asyncIterator in input) {
    yield* input;
  } else {
    throw new TypeError(`Cannot parse ${Object.prototype.toString.call(input)}`);
  }
}

/**
 * Reads the messages of a stream. It starts as v1, and follows the genus codes and version strings in
 * it. A message is complete when the next one starts or the input ends, since nothing says how many
 * attachments it has. Throws after the last complete message if the rest is malformed or cut off.
 *
 * @example
 *
 * ```ts
 * for await (const message of parse(stream)) {
 *   console.log(message.body, message.attachments);
 * }
 * ```
 */
export async function* parse(input: ParseInput, options: ParseOptions = {}): AsyncGenerator<Message> {
  const { maxBuffer = DEFAULT_MAX_BUFFER } = options;
  const source = new Source();
  const reader = new FrameReader(source, [v1, v2]);
  let active: Reader<Message> | null = null;

  for await (const chunk of toChunks(input)) {
    source.push(chunk);

    while (active || source.length > 0) {
      active ??= reader.readMessage();

      const result = active.next();
      if (!result.done) {
        break;
      }

      active = null;
      source.mark();
      yield result.value;
    }

    if (source.consumed + source.length > maxBuffer) {
      throw new Error(`Unfinished message exceeds ${maxBuffer} bytes`);
    }
  }

  // The last message is complete now, or throws if it is cut off.
  source.close();
  const last = active?.next();
  if (last?.done) {
    yield last.value;
  }
}
