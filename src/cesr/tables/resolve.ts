import type { Code, CodeTable, Table } from "./table.ts";

/** Whether a group can be skipped without knowing its code */
export function countsOnlyQuadlets(table: Table): boolean {
  return Object.values(table.groups).every((group) => group.count === "quadlets");
}

export function softLength({ soft = {} }: Code): number {
  return Object.values<number>(soft).reduce((total, chars) => total + chars, 0);
}

/** Finds the code at the start of a text. The first character determines the length, so only one can match. */
export function findCode(table: CodeTable, text: string): string | undefined {
  return [1, 2, 4].map((length) => text.slice(0, length)).find((code) => Object.hasOwn(table.codes, code));
}

export function getCode(table: CodeTable, code: string): Code {
  if (!Object.hasOwn(table.codes, code)) {
    throw new Error(`Unexpected code ${code}`);
  }
  return table.codes[code];
}
