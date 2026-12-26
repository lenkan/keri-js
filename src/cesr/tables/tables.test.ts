import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { indexedSignatures } from "./indexed-signatures.ts";
import { v1 } from "./keri-acdc-v1.ts";
import { v2 } from "./keri-acdc-v2.ts";
import {
  dates,
  digests,
  identifiers,
  keys,
  numbers,
  others,
  paths,
  salts,
  seeds,
  signatures,
  tags,
} from "./primitives.ts";
import { softLength } from "./resolve.ts";
import type { Code, CodeTable, Format, IndexedCode, Table } from "./table.ts";

const PRIMITIVES: CodeTable<Exclude<Format, "indexed">>[] = [
  keys,
  digests,
  identifiers,
  signatures,
  seeds,
  salts,
  numbers,
  dates,
  tags,
  paths,
  others,
];

/** The tables of each code, for codes that are in several */
function findShared(tables: CodeTable[]): Record<string, string[]> {
  const names: Record<string, string[]> = {};
  for (const table of tables) {
    for (const code of Object.keys(table.codes)) {
      names[code] = [...(names[code] ?? []), table.name];
    }
  }
  return Object.fromEntries(Object.entries(names).filter(([, tables]) => tables.length > 1));
}

/** What the first character says about a primitive, unless it is a letter */
const SELECTORS: Record<string, { length: number; lead: number; size?: number }> = {
  "0": { length: 2, lead: 0, size: undefined },
  "1": { length: 4, lead: 0, size: undefined },
  "2": { length: 4, lead: 1, size: undefined },
  "3": { length: 4, lead: 2, size: undefined },
  "4": { length: 2, lead: 0, size: 2 },
  "5": { length: 2, lead: 1, size: 2 },
  "6": { length: 2, lead: 2, size: 2 },
  "7": { length: 4, lead: 0, size: 4 },
  "8": { length: 4, lead: 1, size: 4 },
  "9": { length: 4, lead: 2, size: 4 },
};

describe(basename(import.meta.url), () => {
  describe("codes", () => {
    test("should be one character when it is a letter", () => {
      for (const table of [...PRIMITIVES, indexedSignatures]) {
        const codes = Object.keys(table.codes).filter((code) => /^[A-Za-z]/.test(code));
        assert.ok(codes.every((code) => code.length === 1));
      }
    });

    test("should follow the first character of a primitive when it is a digit", () => {
      for (const table of PRIMITIVES) {
        for (const [code, entry] of Object.entries(table.codes).filter(([code]) => /^\d/.test(code))) {
          const actual = { length: code.length, lead: entry.lead ?? 0, size: entry.soft?.size };
          assert.deepEqual(actual, SELECTORS[code[0]], code);
        }
      }
    });

    test("should be two characters in indexed signatures when it starts with a digit", () => {
      const codes = Object.keys(indexedSignatures.codes).filter((code) => /^\d/.test(code));
      assert.ok(codes.every((code) => code.length === 2));
    });

    test("should have one size, fixed or in the soft part", () => {
      for (const table of PRIMITIVES) {
        for (const [code, entry] of Object.entries<Code>(table.codes)) {
          assert.notEqual(entry.size === undefined, entry.soft?.size === undefined, code);
          assert.equal((entry.size ?? 0) % 4, 0, code);
          assert.ok(entry.size === undefined || entry.size >= code.length + softLength(entry), code);
        }
      }
      for (const [code, entry] of Object.entries<IndexedCode>(indexedSignatures.codes)) {
        assert.equal(entry.size % 4, 0, code);
        assert.ok(entry.size >= code.length + softLength(entry), code);
      }
    });

    test("should say how they hold text only in tables of text", () => {
      for (const table of PRIMITIVES) {
        for (const [code, entry] of Object.entries<Code>(table.codes)) {
          const isText = entry.text !== undefined || entry.soft?.text !== undefined;
          assert.equal(isText, table.format === "text", `${table.name} ${code}`);
        }
      }
    });

    test("should be in one table, apart from 0A", () => {
      const tables = PRIMITIVES.filter((table) => table !== identifiers);
      assert.deepEqual(findShared(tables), { "0A": ["salt", "number"] });
    });

    test("should be identifiers when they are keys or digests", () => {
      assert.deepEqual(identifiers.codes, { ...keys.codes, ...digests.codes });
    });
  });

  describe("groups", () => {
    test("should give every group a letter of its own", () => {
      const letters1 = Object.values(v1.groups).map((group) => group.code);
      const letters2 = Object.values(v2.groups).map((group) => group.code);

      assert.equal(new Set(letters1).size, letters1.length);
      assert.equal(new Set(letters2).size, letters2.length);
      assert.match(letters1.join(""), /^[A-Za-z]+$/);
      assert.match(letters2.join(""), /^[A-Za-z]+$/);
    });

    test("should only refer to groups of the same table", () => {
      for (const table of [v1, v2] as Table[]) {
        for (const [name, group] of Object.entries(table.groups)) {
          for (const field of group.item ?? []) {
            if ("group" in field) {
              assert.ok(Object.values(table.groups).includes(field.group), `${name}.${field.name}`);
            }
          }
        }
      }
    });

    test("should have any groups only at the end of a group with a length", () => {
      for (const table of [v1, v2] as Table[]) {
        for (const [name, group] of Object.entries(table.groups)) {
          const index = group.item?.findIndex((field) => "anyGroups" in field) ?? -1;
          if (index >= 0) {
            assert.equal(group.count, "quadlets", name);
            assert.equal(index, (group.item?.length ?? 0) - 1, name);
          }
        }
      }
    });
  });
});
