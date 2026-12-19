/** Splits `input` in chunks of `size` bytes. The last one can be shorter. */
export function chunk(input: Uint8Array, size: number): Uint8Array[] {
  const chunks: Uint8Array[] = [];
  for (let start = 0; start < input.length; start += size) {
    chunks.push(input.slice(start, start + size));
  }
  return chunks;
}
