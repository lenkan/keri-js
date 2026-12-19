import type { Field, Table } from "./tables/table.ts";
import type { VersionString } from "./version-string.ts";

export type Domain = "text" | "binary";

interface Formats {
  bytes: Uint8Array;
  integer: bigint;
  datetime: string;
  text: string;
}

export interface Primitive<V = Uint8Array | bigint | string> {
  readonly code: string;
  readonly value: V;
}

export interface IndexedSignature extends Primitive<Uint8Array> {
  readonly index: number;
  readonly ondex?: number;
}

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

export type TypeName<T extends Table> = keyof T["types"] & string;
type GroupName<T extends Table> = keyof T["groups"] & string;

export type PrimitiveOf<T extends Table, K> =
  K extends TypeName<T>
    ? T["types"][K]["table"] extends "indexed"
      ? IndexedSignature
      : Primitive<Formats[T["types"][K]["format"]]>
    : never;

type FieldValue<T extends Table, F> = F extends { readonly type: infer K }
  ? PrimitiveOf<T, K>
  : F extends { readonly group: "*" }
    ? readonly GroupContent<T>[]
    : F extends { readonly group: infer N extends GroupName<T> }
      ? Group<T, N>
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

export type GroupContent<T extends Table> = GenusVersion | UnknownGroup | (T extends Table ? Group<T> : never);
export type Item<T extends Table> = Body | GroupContent<T>;

export interface AnyGroup {
  readonly type: "group";
  readonly name: string;
  readonly items?: readonly AnyGroupItem[];
  readonly raw?: Uint8Array;
}

export type AnyContent = GenusVersion | UnknownGroup | AnyGroup;
export type AnyValue = Primitive | IndexedSignature | AnyGroup | readonly AnyContent[];
export type AnyGroupItem = Readonly<Record<string, AnyValue>>;
