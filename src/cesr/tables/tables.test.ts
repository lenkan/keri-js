import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { resolveCode, sumChars } from "./resolve.ts";
import type { Code, Table } from "./table.ts";
import { v1, v2 } from "./tables.ts";

async function readJson(url: string) {
  return JSON.parse(await readFile(new URL(url, import.meta.url), "utf8"));
}

/** The path from `name` back to a group that is already on it */
function findCycle(table: Table, name: string, parents: string[] = []): string[] | null {
  if (parents.includes(name)) {
    return [...parents, name];
  }

  for (const field of table.groups[name].item ?? []) {
    const cycle = "group" in field && field.group !== "*" ? findCycle(table, field.group, [...parents, name]) : null;
    if (cycle) {
      return cycle;
    }
  }

  return null;
}

describe(basename(import.meta.url), () => {
  test("should match the JSON files", async () => {
    const primitives = await readJson("./primitives.json");
    assert.deepEqual(v1, { ...primitives, ...(await readJson("./keri-acdc-v1.json")) });
    assert.deepEqual(v2, { ...primitives, ...(await readJson("./keri-acdc-v2.json")) });
  });

  describe("primitives, which both versions share", () => {
    const { tables, types }: Table = v1;

    test("should give every code the length its selector says", () => {
      for (const table of Object.values(tables)) {
        for (const [code, entry] of Object.entries(table.codes)) {
          const { hard, soft } = resolveCode(table, code);
          assert.equal(code.length, hard, code);
          assert.notEqual(entry.size === undefined, !soft.some((part) => part.name === "size"), code);
          assert.equal((entry.size ?? 0) % 4, 0, code);
          assert.ok(entry.size === undefined || entry.size >= hard + sumChars(soft), code);
        }
      }
    });

    test("should name every code once", () => {
      const master = Object.values(tables.master.codes).map((code) => code.name);
      const indexed = Object.values(tables.indexed.codes).map((code) => code.name);

      assert.equal(new Set(master).size, master.length);
      assert.equal(new Set(indexed).size, indexed.length);
    });

    test("should only give types codes that can hold their format", () => {
      for (const [type, { table, format, codes }] of Object.entries(types)) {
        assert.ok(codes.length > 0, type);
        for (const code of codes) {
          const entry: Code | undefined = tables[table]?.codes[code];
          assert.ok(entry, `${type} ${code}`);
          const isText = entry.text !== undefined || entry.soft?.some((part) => part.name === "text") === true;
          assert.equal(isText, format === "text", `${type} ${code}`);
        }
      }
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

    test("should only refer to types and groups that exist", () => {
      for (const table of [v1, v2] as Table[]) {
        for (const [name, group] of Object.entries(table.groups)) {
          for (const [index, field] of (group.item ?? []).entries()) {
            if ("type" in field) {
              assert.ok(field.type in table.types, `${name}.${field.name}`);
            } else if (field.group === "*") {
              assert.equal(group.count, "quadlets", `${name}.${field.name}`);
              assert.equal(index, (group.item?.length ?? 0) - 1, `${name}.${field.name}`);
            } else {
              assert.ok(field.group in table.groups, `${name}.${field.name}`);
            }
          }
        }
      }
    });

    test("should not nest a group in itself", () => {
      for (const table of [v1, v2] as Table[]) {
        for (const name of Object.keys(table.groups)) {
          assert.equal(findCycle(table, name), null);
        }
      }
    });
  });
});
