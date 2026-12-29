import { Encoder } from "./encoder.ts";
import type { GroupContent } from "./frames.ts";
import { v1 } from "./tables/keri-acdc-v1.ts";
import { v2 } from "./tables/keri-acdc-v2.ts";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

/** What a JSON body needs to be in a stream */
export interface MessageBody {
  /** Its size does not have to be correct. */
  readonly v: string;
  readonly [label: string]: unknown;
}

export interface MessageInit {
  attachments?: readonly GroupContent[];
}

/** Writes a body with its size in the version string, which comes first. */
function serialize({ v, ...fields }: MessageBody): Uint8Array<ArrayBuffer> {
  const version = VersionString.parse(v);
  const size = encodeUtf8(JSON.stringify({ v, ...fields })).length;
  return encodeUtf8(JSON.stringify({ v: new VersionString({ ...version, size }).text, ...fields }));
}

function freeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    Object.values(value).forEach(freeze);
    Object.freeze(value);
  }
  return value;
}

/**
 * @example
 *
 * ```ts
 * const message = new Message({ v: VersionString.KERI_LEGACY, t: "icp" });
 * const signed = new Message(message, { attachments: [group] });
 * const bytes = signed.encode();
 * ```
 */
export class Message<B extends MessageBody = MessageBody> {
  readonly version: VersionString;
  /** What is signed. Exactly as received, when it was. */
  readonly raw: Uint8Array<ArrayBuffer>;
  /** Frozen, so that it always says what `raw` does */
  readonly body: B;
  readonly attachments: readonly GroupContent[];

  /** From a body, from the bytes of one, or from another message with other attachments */
  constructor(input: B | Uint8Array | Message<B>, init: MessageInit = {}) {
    if (input instanceof Message) {
      this.version = input.version;
      this.raw = input.raw;
      this.body = input.body;
      this.attachments = Object.freeze([...(init.attachments ?? input.attachments)]);
      return;
    }

    // TODO: Support other formats than JSON, such as CBOR and CESR
    this.raw = input instanceof Uint8Array ? new Uint8Array(input) : serialize(input);
    if (this.raw[0] !== "{".charCodeAt(0)) {
      throw new Error("Only messages in JSON are supported");
    }
    this.body = freeze(JSON.parse(this.text));
    this.attachments = Object.freeze([...(init.attachments ?? [])]);

    if (typeof this.body.v !== "string") {
      throw new Error("The message has no version string");
    }
    this.version = VersionString.parse(this.body.v);
    if (this.version.size !== this.raw.length) {
      throw new Error(`Version string ${this.version.text} says ${this.version.size} bytes, got ${this.raw.length}`);
    }
  }

  /** The body in its text representation, without the attachments */
  get text(): string {
    return decodeUtf8(this.raw);
  }

  /** The body and its attachments, as they are in a stream */
  encode(): Uint8Array {
    const table = this.version.genus.major === 2 ? v2 : v1;
    const body = { type: "body", version: this.version, raw: this.raw } as const;
    return new Encoder({ table, genus: false }).encode([body, ...this.attachments]);
  }
}
