import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { resolveCode, sumChars } from "./resolve.ts";
import type { Code, Table } from "./table.ts";
import { v1, v2 } from "./tables.ts";

const json = async (url: string) => JSON.parse(await readFile(new URL(url, import.meta.url), "utf8"));

const tables: [string, Table][] = [
  ["v1", v1],
  ["v2", v2],
];

describe(basename(import.meta.url), () => {
  test("should match the JSON files", async () => {
    const primitives = await json("./primitives.json");
    assert.deepEqual(v1, { ...primitives, ...(await json("./keri-acdc-v1.json")) });
    assert.deepEqual(v2, { ...primitives, ...(await json("./keri-acdc-v2.json")) });
  });

  for (const [name, table] of tables) {
    describe(name, () => {
      test("should give every code the length its selector says", () => {
        for (const codes of Object.values(table.tables)) {
          for (const [code, entry] of Object.entries<Code>(codes.codes)) {
            const { hard, soft } = resolveCode(codes, code);
            assert.equal(code.length, hard, code);
            assert.notEqual(entry.size === undefined, !soft.some((part) => part.name === "size"), code);
            assert.equal((entry.size ?? 0) % 4, 0, code);
            assert.ok(entry.size === undefined || entry.size >= hard + sumChars(soft), code);
          }
        }
      });

      test("should name every code and group once", () => {
        for (const codes of Object.values(table.tables)) {
          const names = Object.values<Code>(codes.codes).map((code) => code.name);
          assert.equal(new Set(names).size, names.length);
        }

        const letters = Object.values(table.groups).map((group) => group.code);
        assert.equal(new Set(letters).size, letters.length);
        assert.ok(letters.every((letter) => /^[A-Za-z]$/.test(letter)));
      });

      test("should only give types codes that can hold their format", () => {
        for (const [type, { table: name, format, codes }] of Object.entries(table.types)) {
          assert.ok(codes.length > 0, type);
          for (const code of codes) {
            const entry: Code | undefined = table.tables[name]?.codes[code];
            assert.ok(entry, `${type} ${code}`);
            const isText = entry.text !== undefined || entry.soft?.some((part) => part.name === "text") === true;
            assert.equal(isText, format === "text", `${type} ${code}`);
          }
        }
      });

      test("should only refer to types and groups that exist", () => {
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
      });

      test("should not nest a group in itself", () => {
        const visit = (name: string, parents: string[]): void => {
          assert.ok(!parents.includes(name), [...parents, name].join(" > "));
          for (const field of table.groups[name].item ?? []) {
            if ("group" in field && field.group !== "*") {
              visit(field.group, [...parents, name]);
            }
          }
        };

        for (const name of Object.keys(table.groups)) {
          visit(name, []);
        }
      });
    });
  }
});
