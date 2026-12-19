import type { Item } from "./items.ts";
import { ItemReader, type Reader } from "./reader.ts";
import { Source } from "./source.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { encodeUtf8 } from "./utf8.ts";

const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;

export interface ParserOptions {
  /** Largest number of bytes to hold for an unfinished item. Defaults to 16 MiB. */
  maxBuffer?: number;
}

/**
 * Reads a stream in chunks. It starts as v1, and follows the genus codes and version strings in it.
 *
 * @example
 *
 * ```ts
 * const parser = new Parser();
 *
 * for await (const chunk of stream) {
 *   for (const item of parser.push(chunk)) {
 *     console.log(item);
 *   }
 * }
 *
 * parser.end(); // throws if the stream was cut off
 * ```
 */
export class Parser {
  readonly #maxBuffer: number;
  readonly #source = new Source();
  readonly #reader = new ItemReader(this.#source, [v1, v2]);

  #active: Reader<unknown> | null = null;
  #error: unknown = null;

  constructor(options: ParserOptions = {}) {
    this.#maxBuffer = options.maxBuffer ?? DEFAULT_MAX_BUFFER;
  }

  /**
   * Returns the items that the chunk completes. If a malformed item follows complete ones, those are
   * returned and the next call throws.
   */
  push(chunk: Uint8Array | string): Item[] {
    if (this.#error) {
      throw this.#error;
    }

    this.#source.push(typeof chunk === "string" ? encodeUtf8(chunk) : chunk);
    const items: Item[] = [];

    try {
      while (this.#active || this.#source.length > 0) {
        this.#active ??= this.#reader.read();

        const result = this.#active.next();
        if (!result.done) {
          break;
        }

        items.push(result.value as Item);
        this.#active = null;
        this.#source.mark();
      }

      if (this.#source.consumed + this.#source.length > this.#maxBuffer) {
        throw new Error(`Unfinished item exceeds ${this.#maxBuffer} bytes`);
      }
    } catch (error) {
      this.#error = error;
      if (items.length === 0) {
        throw error;
      }
    }

    return items;
  }

  /** Throws if the stream ended in the middle of an item, or was malformed. */
  end(): void {
    if (this.#error) {
      throw this.#error;
    }

    this.#source.close();
    this.#active?.next();
  }
}
