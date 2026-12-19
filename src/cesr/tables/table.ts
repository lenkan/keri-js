/** A named piece of the soft part of a code, in the order it is written. */
export interface SoftPart {
  readonly name: "size" | "text" | "pad" | "head" | "index" | "ondex";
  readonly chars: number;
}

/** How to read a code, given its first character. */
export interface Selector {
  /** Length of the code, excluding its soft part */
  readonly hard: number;
  readonly soft?: readonly SoftPart[];
  /** Number of lead bytes */
  readonly lead?: number;
}

export interface Code {
  readonly name: string;
  /** Total length in characters. Left out when the soft part carries the size. */
  readonly size?: number;
  /** Replaces the soft part of the selector */
  readonly soft?: readonly SoftPart[];
  /** Replaces the lead bytes of the selector */
  readonly lead?: number;
  /** How the raw bytes hold text */
  readonly text?: "base64" | "utf8";
  /**
   * The second index of an indexed signature. `same` is not written and equals the index, `own` has
   * its own characters, and `none` has no ondex: any characters for it must be zero.
   */
  readonly ondex?: "same" | "own" | "none";
}

export interface CodeTable {
  /** Keyed by the first character of a code, or `default` for a letter */
  readonly selectors: Readonly<Record<string, Selector>>;
  readonly codes: Readonly<Record<string, Code>>;
}

/** What a primitive means in the place it appears: which codes it may have, and what they hold. */
export interface PrimitiveType {
  readonly table: string;
  readonly format: "bytes" | "integer" | "datetime" | "text";
  readonly codes: readonly string[];
}

export interface Primitives {
  readonly tables: Readonly<Record<string, CodeTable>>;
  readonly types: Readonly<Record<string, PrimitiveType>>;
}

/** Either a primitive, or a nested group. The group `*` is any groups up to the end of the parent. */
export type Field =
  { readonly name: string; readonly type: string } | { readonly name: string; readonly group: string };

/**
 * `items` counts repetitions of `item`, so the length is only known by reading them. `quadlets`
 * counts the size of the content, which makes `item` optional: without it the content is opaque.
 */
export type Group =
  | { readonly code: string; readonly count: "items"; readonly item: readonly Field[] }
  | { readonly code: string; readonly count: "quadlets"; readonly item?: readonly Field[] };

export interface Table extends Primitives {
  /** The genus as written in a genus code. `AAA` is the KERI/ACDC protocol stack. */
  readonly genus: string;
  /** Version of the genus, so of these tables. Not the protocol version in a version string. */
  readonly major: number;
  /** What comes before the genus in a genus code. The first is written, all are read. */
  readonly genusPrefix: readonly string[];
  /**
   * The character between `-` and the letter of a large group. The first is written, all are read.
   * Only groups that count quadlets have a large form.
   */
  readonly big: readonly string[];
  readonly groups: Readonly<Record<string, Group>>;
}
