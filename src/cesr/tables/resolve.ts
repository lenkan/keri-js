import type { Code, CodeTable, Format, IndexedCode, Table } from "./table.ts";

/** Whether a group can be skipped without knowing its code */
export function countsOnlyQuadlets(table: Table): boolean {
  return Object.values(table.groups).every((group) => group.count === "quadlets");
}

export function softLength({ soft = {} }: Code | IndexedCode): number {
  return Object.values<number>(soft).reduce((total, chars) => total + chars, 0);
}

/** Reads the code at the start of a text. The first character determines the length, so only one can match. */
export function readCode(table: CodeTable, text: string): string {
  const code = [1, 2, 4].map((length) => text.slice(0, length)).find((code) => Object.hasOwn(table.codes, code));
  if (code === undefined) {
    throw new Error(`Expected ${table.name}, got ${text.slice(0, 4)}`);
  }
  return code;
}

export function getCode<F extends Format>(table: CodeTable<F>, code: string): CodeTable<F>["codes"][string] {
  if (!Object.hasOwn(table.codes, code)) {
    throw new Error(`Unexpected code ${code}`);
  }
  return table.codes[code];
}
