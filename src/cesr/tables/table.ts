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

export interface CodeTable {
  readonly selectors: Readonly<Record<string, Selector>>;
  readonly codes: Readonly<Record<string, Code>>;
}

export interface PrimitiveType {
  readonly table: string;
  readonly format: "bytes" | "integer" | "datetime" | "text";
  readonly codes: readonly string[];
}

export interface Primitives {
  readonly tables: Readonly<Record<string, CodeTable>>;
  readonly types: Readonly<Record<string, PrimitiveType>>;
}

/** The group `*` is any groups up to the end of the parent. */
export type Field =
  { readonly name: string; readonly type: string } | { readonly name: string; readonly group: string };

export type GroupDefinition =
  | { readonly code: string; readonly count: "items"; readonly item: readonly Field[] }
  | { readonly code: string; readonly count: "quadlets"; readonly item?: readonly Field[] };

export interface Table extends Primitives {
  readonly genus: string;
  readonly major: number;
  /** The first is written, all are read. */
  readonly genusPrefix: readonly string[];
  /** The first is written, all are read. Only groups that count quadlets have a large form. */
  readonly big: readonly string[];
  readonly groups: Readonly<Record<string, GroupDefinition>>;
}
