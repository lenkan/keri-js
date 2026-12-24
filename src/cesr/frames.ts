import type { v1 } from "./tables/keri-acdc-v1.ts";
import type { v2 } from "./tables/keri-acdc-v2.ts";
import type { CodeTable, Field, Table } from "./tables/table.ts";
import type { VersionString } from "./version-string.ts";

export type Domain = "text" | "binary";

export interface Primitive<V = Uint8Array | bigint | string, C extends string = string> {
  readonly code: C;
  readonly value: V;
}

export interface IndexedSignature<C extends string = string> extends Primitive<Uint8Array, C> {
  readonly index: number;
  readonly ondex?: number;
}

interface Formats<C extends string> {
  bytes: Primitive<Uint8Array, C>;
  integer: Primitive<bigint, C>;
  datetime: Primitive<string, C>;
  text: Primitive<string, C>;
  indexed: IndexedSignature<C>;
}

/** A primitive with a code of the table, and a value of its format */
export type TablePrimitive<T> = T extends CodeTable<infer F, infer C> ? Formats<C>[F] : never;

export interface Body {
  readonly type: "body";
  readonly version: VersionString;
  readonly raw: Uint8Array;
}

export interface GenusVersion {
  readonly type: "genus";
  readonly genus: string;
  readonly major: number;
  readonly minor: number;
}

/** A group with a code that the table does not have. `raw` is its content in the binary domain. */
export interface UnknownGroup {
  readonly type: "unknown";
  readonly code: string;
  readonly raw: Uint8Array;
}

type GroupName<T extends Table> = keyof T["groups"] & string;

type FieldValue<T extends Table, F> = F extends { readonly table: infer K }
  ? TablePrimitive<K>
  : F extends { readonly anyGroups: true }
    ? readonly GroupContent<T>[]
    : F extends { readonly group: infer D }
      ? { [N in GroupName<T>]: T["groups"][N] extends D ? Group<T, N> : never }[GroupName<T>]
      : never;

type GroupItem<T extends Table, D extends readonly Field[]> = {
  readonly [F in D[number] as F["name"]]: FieldValue<T, F>;
};

/** Without `items`, `raw` is the content in the binary domain. */
export type Group<T extends Table, N extends GroupName<T> = GroupName<T>> = {
  [K in N]: T["groups"][K] extends { readonly item: infer D extends readonly Field[] }
    ? { readonly type: "group"; readonly name: K; readonly items: readonly GroupItem<T, D>[] }
    : { readonly type: "group"; readonly name: K; readonly raw: Uint8Array };
}[N];

export type GroupContent<T extends Table = typeof v1 | typeof v2> =
  GenusVersion | UnknownGroup | (T extends Table ? Group<T> : never);
/** What a stream consists of: a body, a group of primitives, or a genus code */
export type Frame<T extends Table = typeof v1 | typeof v2> = Body | GroupContent<T>;

export interface AnyGroup {
  readonly type: "group";
  readonly name: string;
  readonly items?: readonly AnyGroupItem[];
  readonly raw?: Uint8Array;
}

export type AnyContent = GenusVersion | UnknownGroup | AnyGroup;
export type AnyValue = Primitive | IndexedSignature | AnyGroup | readonly AnyContent[];
export type AnyGroupItem = Readonly<Record<string, AnyValue>>;
