// JS puts a key like "2024" before all others, so the message would not be serialized, nor its SAID
// computed, in the order it was written in, as KERIpy does.
export function verifyKeyOrder(value: unknown, name: string): void {
  if (typeof value !== "object" || value === null) {
    return;
  }

  for (const [key, child] of Object.entries(value)) {
    if (!Array.isArray(value) && isArrayIndex(key)) {
      throw new Error(`${name} has the key "${key}", and a key cannot be a whole number`);
    }
    verifyKeyOrder(child, `${name}.${key}`);
  }
}

function isArrayIndex(key: string): boolean {
  return /^(0|[1-9]\d*)$/.test(key) && Number(key) < 2 ** 32 - 1;
}
