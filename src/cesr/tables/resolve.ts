import type { Code, CodeTable, SoftPart, Table } from "./table.ts";

export interface ResolvedCode {
  hard: number;
  soft: readonly SoftPart[];
  lead: number;
}

/** Whether a group can be skipped without knowing its code */
export function countsOnlyQuadlets(table: Table): boolean {
  return Object.values(table.groups).every((group) => group.count === "quadlets");
}

export function sumChars(parts: readonly SoftPart[]): number {
  return parts.reduce((total, part) => total + part.chars, 0);
}

/** Reads the code at the start of a text */
export function readCode(table: CodeTable, text: string): string {
  const selector = table.selectors[/^[A-Za-z]/.test(text) ? "default" : text[0]];
  return text.slice(0, selector?.hard ?? 4);
}

export function resolveCode(table: CodeTable, code: string): ResolvedCode {
  const selector = table.selectors[/^[A-Za-z]/.test(code) ? "default" : code[0]];
  const entry: Code | undefined = table.codes[code];

  if (!selector || !entry) {
    throw new Error(`Unknown code ${code}`);
  }

  return {
    hard: selector.hard,
    soft: entry.soft ?? selector.soft ?? [],
    lead: entry.lead ?? selector.lead ?? 0,
  };
}
