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
   * `put` for a key that must not already exist — false when it did, rather than
   * a throw. The same split Elasticsearch draws between `op_type=index` and
   * `op_type=create`.
   *
   * It decides which event is the first one seen at a sequence number, which is
   * the only one that gets a receipt. For a controller, it is the only one that
   * leaves it.
   *
   * Mailbox ordinals are allocated by reading the tail and writing the next one,
   * which two concurrent deposits would both resolve to the same value — the
   * later write silently replacing the earlier deposit. Every backend worth
   * storing a witness in has a conditional write (`ON CONFLICT DO NOTHING`, a
   * versionstamp check, `attribute_not_exists`), so this is not optional: a
   * store with one writer simply never loses the race.
   */
  create(key: string, value: string): Promise<boolean>;
}
