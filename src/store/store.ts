export interface Entry {
  key: string;
  value: string;
}

export interface ScanOptions {
  /** Inclusive lower bound. Must sort at or after `prefix`. */
  start?: string;
  limit?: number;
}

/**
 * All the storage that a witness or a controller needs. Values are opaque: only
 * what writes them knows what is inside.
 *
 * Async because the backends are: Deno KV and DynamoDB have no synchronous API
 * at all. Durable Object SQLite and `node:sqlite` are synchronous underneath and
 * lose nothing by returning already-resolved promises.
 *
 * Several workers can share a store, as long as `create` is atomic across them
 * and `get` then reads what it wrote. Without that, two workers can receipt or
 * sign different events at the same sequence number. Workers KV does not qualify.
 */
export interface Store {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;

  /** Ascending by key. Callers must not write to `prefix` while reading, so an adapter may stream. */
  scan(prefix: string, options?: ScanOptions): AsyncIterable<Entry>;

  last(prefix: string): Promise<string | null>;

  /**
   * Writes only when the key does not exist, atomically. False when it does. Use the conditional write of the
   * backend, such as `ON CONFLICT DO NOTHING`, a versionstamp check or `attribute_not_exists`.
   *
   * It decides which event is the first one seen at a sequence number, which is
   * the only one that gets a receipt. For a controller, it is the only one that
   * leaves it. It also keeps two concurrent deposits in a mailbox from getting
   * the same ordinal, where one would replace the other.
   */
  create(key: string, value: string): Promise<boolean>;
}
