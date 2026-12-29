/** A queue of bytes */
export class Source {
  #buffer = new Uint8Array(0);
  #start = 0;
  #end = 0;
  #consumed = 0;
  #closed = false;

  get length(): number {
    return this.#end - this.#start;
  }

  /** Bytes taken since the last call to {@link mark} */
  get consumed(): number {
    return this.#consumed;
  }

  mark(): void {
    this.#consumed = 0;
  }

  close(): void {
    this.#closed = true;
  }

  push(chunk: Uint8Array): void {
    if (this.#closed) {
      throw new Error("The stream has ended");
    }

    if (this.#end + chunk.length > this.#buffer.length) {
      const length = this.length + chunk.length;
      const buffer = new Uint8Array(this.#buffer.length === 0 ? length : Math.max(length, 2 * this.length));
      buffer.set(this.#buffer.subarray(this.#start, this.#end));
      this.#end = this.length;
      this.#start = 0;
      this.#buffer = buffer;
    }

    this.#buffer.set(chunk, this.#end);
    this.#end += chunk.length;
  }

  /** Waits for a byte, or for the end */
  *atEnd(): Generator<undefined, boolean> {
    while (this.length === 0) {
      if (this.#closed) {
        return true;
      }
      yield;
    }

    return false;
  }

  *peek(length: number): Generator<undefined, Uint8Array> {
    while (this.length < length) {
      if (this.#closed) {
        throw new Error("Unexpected end of input");
      }
      yield;
    }

    return this.#buffer.slice(this.#start, this.#start + length);
  }

  *take(length: number): Generator<undefined, Uint8Array> {
    const bytes = yield* this.peek(length);
    this.#start += length;
    this.#consumed += length;
    return bytes;
  }
}
