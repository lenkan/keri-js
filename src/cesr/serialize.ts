import { encodeUtf8 } from "./utf8.ts";
import { VersionString } from "./version-string.ts";

/** What a JSON body needs to be in a stream. `v` has to come first. */
export interface MessageBody {
  /** Its size does not have to be correct. */
  readonly v: string;
  readonly [label: string]: unknown;
}

/** Writes a body with its size in the version string. */
export function serialize(body: MessageBody): Uint8Array<ArrayBuffer> {
  const version = VersionString.parse(body.v);
  const size = encodeUtf8(JSON.stringify(body)).length;
  return encodeUtf8(JSON.stringify({ ...body, v: new VersionString({ ...version, size }).text }));
}
