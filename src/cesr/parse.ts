import type { Frame } from "./frames.ts";
import { FrameReader, type Reader } from "./reader.ts";
import { Source } from "./source.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { encodeUtf8 } from "./utf8.ts";

const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;

export type ParseInput = Uint8Array | string | AsyncIterable<Uint8Array>;

export interface ParseOptions {
  /** Largest number of bytes to hold for an unfinished frame. Defaults to 16 MiB. */
  maxBuffer?: number;
}

async function* toChunks(input: ParseInput): AsyncIterable<Uint8Array> {
  if (typeof input === "string") {
    yield encodeUtf8(input);
  } else if (input instanceof Uint8Array) {
    yield input;
  } else {
    yield* input;
  }
}

/**
 * Reads the frames of a stream. It starts as v1, and follows the genus codes and version strings in
 * it. Throws after the last complete frame if the rest is malformed or cut off.
 *
 * @example
 *
 * ```ts
 * for await (const frame of parse(stream)) {
 *   console.log(frame.type);
 * }
 * ```
 */
export async function* parse(input: ParseInput, options: ParseOptions = {}): AsyncGenerator<Frame> {
  const { maxBuffer = DEFAULT_MAX_BUFFER } = options;
  const source = new Source();
  const reader = new FrameReader(source, [v1, v2]);
  let active: Reader<unknown> | null = null;

  for await (const chunk of toChunks(input)) {
    source.push(chunk);

    while (active || source.length > 0) {
      active ??= reader.read();

      const result = active.next();
      if (!result.done) {
        break;
      }

      active = null;
      source.mark();
      yield result.value as Frame;
    }

    if (source.consumed + source.length > maxBuffer) {
      throw new Error(`Unfinished frame exceeds ${maxBuffer} bytes`);
    }
  }

  // A frame that still waits for more throws now.
  source.close();
  active?.next();
}
