/** Where two streams part. An assertion would print a few thousand characters twice instead. */
export function streamDifference(actual: string, expected: string): string {
  let at = 0;
  while (at < actual.length && at < expected.length && actual[at] === expected[at]) {
    at++;
  }

  const from = Math.max(0, at - 60);
  const prefix = from > 0 ? "…" : "";

  return (
    `streams diverge at offset ${at} (expected ${expected.length} characters, got ${actual.length})\n` +
    `  expected: ${prefix}${expected.slice(from, at + 60)}…\n` +
    `  actual:   ${prefix}${actual.slice(from, at + 60)}…`
  );
}
