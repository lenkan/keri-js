/** The chunks, one at a time, as a stream delivers them */
export async function* streamOf(chunks: Uint8Array[]): AsyncGenerator<Uint8Array> {
  yield* chunks;
}
