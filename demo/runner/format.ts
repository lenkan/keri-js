/** One line of `console.log`. Strings are printed as they are, and the rest as JSON. */
export function formatLine(values: readonly unknown[]): string {
  return values.map(formatValue).join(" ");
}

function formatValue(value: unknown): string {
  if (typeof value === "string") {
    return value;
  }
  if (value instanceof Error || typeof value === "function") {
    return String(value);
  }

  try {
    return JSON.stringify(value, replaceValue, 2) ?? String(value);
  } catch {
    // It refers to itself
    return String(value);
  }
}

function replaceValue(_key: string, value: unknown): unknown {
  if (value instanceof Map) {
    return Object.fromEntries(value);
  }
  if (value instanceof Set) {
    return [...value];
  }
  if (value instanceof Uint8Array) {
    return `Uint8Array(${value.length})`;
  }
  return typeof value === "bigint" ? String(value) : value;
}
