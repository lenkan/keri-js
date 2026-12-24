export type SoftPart = "size" | "pad" | "text" | "head";

/** The number of characters of each part between the code and the value, in order */
export type Soft = { readonly [K in SoftPart]?: number };

export interface BaseCode {
  readonly name: string;
  /** In characters, with the code. Left out when it is in the soft part. */
  readonly size?: number;
  /** Zero bytes before the value */
  readonly lead?: number;
  readonly soft?: { readonly [part: string]: number | undefined };
}

export interface Code extends BaseCode {
  readonly soft?: Soft;
  readonly text?: "base64" | "utf8";
}

/** A code of a signature that says which key made it */
export interface IndexedCode extends BaseCode {
  readonly size: number;
  readonly soft: { readonly index: number; readonly ondex?: number };
  /**
   * The signature has no ondex, the position of its key in the next keys of the prior event. Without
   * this, an ondex that is not in the soft part equals the index.
   */
  readonly currentOnly?: boolean;
}

/** The type of the values. `indexed` is bytes with an index. */
export type Format = "bytes" | "integer" | "datetime" | "text" | "indexed";

/** The codes of one kind of primitive */
export interface CodeTable<F extends Format = Format, C extends string = string> {
  readonly name: string;
  readonly format: F;
  readonly codes: Readonly<Record<C, F extends "indexed" ? IndexedCode : Code>>;
}

/** Keeps the format and the codes in the type, but not the sizes, since each use repeats them in the `.d.ts` files. */
export function codeTable<F extends Format, C extends string>(table: CodeTable<F, C>): CodeTable<F, C> {
  return table;
}

/** One primitive, one group, or all the groups that are left in the parent */
export type Field =
  | { readonly name: string; readonly table: CodeTable }
  | { readonly name: string; readonly group: GroupDefinition }
  | { readonly name: string; readonly anyGroups: true };

export type GroupDefinition =
  | { readonly code: string; readonly count: "items"; readonly item: readonly Field[] }
  | { readonly code: string; readonly count: "quadlets"; readonly item?: readonly Field[] };

export interface Table {
  readonly genus: string;
  readonly major: number;
  /** The first is written, all are read. */
  readonly genusPrefix: readonly string[];
  /** The first is written, all are read. Only groups that count quadlets have a large form. */
  readonly big: readonly string[];
  readonly groups: Readonly<Record<string, GroupDefinition>>;
}
