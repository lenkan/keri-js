import type { Item } from "./items.ts";
import { ItemReader } from "./reader.ts";
import { Source } from "./source.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import type { Table } from "./tables/table.ts";
import { encodeUtf8 } from "./utf8.ts";

export interface DecoderOptions<T extends Table> {
  /** Defaults to v1. */
  table?: T;
}

/**
 * Decodes complete input with one table. For a stream, or input that can be of any version, use a
 * `Parser`.
 *
 * @example
 *
 * ```ts
 * const decoder = new Decoder({ table: v2 });
 * const items = decoder.decode(bytes);
 * ```
 */
export class Decoder<const T extends Table = typeof v1> {
  readonly #table: Table;

  constructor(options: DecoderOptions<T> = {}) {
    this.#table = options.table ?? v1;
  }

  decode(input: Uint8Array | string): Item<T>[] {
    const source = new Source();
    source.push(typeof input === "string" ? encodeUtf8(input) : input);
    source.close();

    const reader = new ItemReader(source, [this.#table]);
    const items: Item<T>[] = [];
    while (source.length > 0) {
      // The source is closed, so this throws instead of waiting for more.
      items.push(reader.read().next().value as Item<T>);
    }

    return items;
  }
}
