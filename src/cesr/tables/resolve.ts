import type { Code, CodeTable, SoftPart } from "./table.ts";

export interface ResolvedCode {
  hard: number;
  soft: readonly SoftPart[];
  lead: number;
}

export function sumChars(parts: readonly SoftPart[]): number {
  return parts.reduce((total, part) => total + part.chars, 0);
}

/** Combines a code with the defaults of its selector */
export function resolveCode(table: CodeTable, code: string): ResolvedCode {
  const selector = table.selectors[/[A-Za-z]/.test(code[0]) ? "default" : code[0]];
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
