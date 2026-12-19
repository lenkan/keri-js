export interface SoftPart {
  readonly name: "size" | "text" | "pad" | "head" | "index" | "ondex";
  readonly chars: number;
}

export interface Selector {
  readonly hard: number;
  readonly soft?: readonly SoftPart[];
  readonly lead?: number;
}

export interface Code {
  readonly name: string;
  readonly size?: number;
  readonly soft?: readonly SoftPart[];
  readonly lead?: number;
  readonly text?: "base64" | "utf8";
  /** `same` is not written and equals the index. With `none`, any characters for it must be zero. */
  readonly ondex?: "same" | "own" | "none";
}

/** The type of the values. `indexed` is bytes with an index. */
export type Format = "bytes" | "integer" | "datetime" | "text" | "indexed";

/** The codes of one kind of primitive */
export interface CodeTable<F extends Format = Format, C extends string = string> {
  readonly name: string;
  readonly format: F;
  readonly selectors: Readonly<Record<string, Selector>>;
  readonly codes: Readonly<Record<C, Code>>;
}

/** Keeps the format and the codes in the type, but not the sizes, since each use repeats them in the `.d.ts` files. */
export function codeTable<F extends Format, C extends string>(table: CodeTable<F, C>): CodeTable<F, C> {
  return table;
}

/** The group `*` is any groups up to the end of the parent. */
export type Field =
  { readonly name: string; readonly table: CodeTable } | { readonly name: string; readonly group: string };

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
