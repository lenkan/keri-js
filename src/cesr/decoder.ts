import type { Frame } from "./frames.ts";
import { FrameReader } from "./reader.ts";
import { Source } from "./source.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import type { Table } from "./tables/table.ts";
import { encodeUtf8 } from "./utf8.ts";

export interface DecoderOptions<T extends Table> {
  /** Defaults to v1. */
  table?: T;
}

/**
 * Decodes the frames of complete input with one table. For messages, in a stream or of any version,
 * use `parse`.
 *
 * @example
 *
 * ```ts
 * const decoder = new Decoder({ table: v2 });
 * const frames = decoder.decode(bytes);
 * ```
 */
export class Decoder<const T extends Table = typeof v1> {
  readonly #table: Table;

  constructor(options: DecoderOptions<T> = {}) {
    this.#table = options.table ?? v1;
  }

  decode(input: Uint8Array | string): Frame<T>[] {
    const source = new Source();
    source.push(typeof input === "string" ? encodeUtf8(input) : input);
    source.close();

    const reader = new FrameReader(source, [this.#table]);
    const frames: Frame<T>[] = [];
    while (source.length > 0) {
      // The source is closed, so this throws instead of waiting for more.
      frames.push(reader.read().next().value as Frame<T>);
    }

    return frames;
  }
}
