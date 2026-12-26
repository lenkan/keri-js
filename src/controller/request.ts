import { decodeUtf8 } from "../cesr/main.ts";
import { encodeAttachments, type KeriMessage } from "../core/main.ts";

export interface CreateRequestOptions {
  /** The identifier of the witness it is for, since there can be several at one URL */
  destination?: string;
}

/** Posts one message, the way KERIpy and this witness take it: the attachments are in a header. */
export function createRequest(url: string, message: KeriMessage, options: CreateRequestOptions = {}): Request {
  const headers = new Headers({
    // KERIpy refuses any other
    "Content-Type": "application/cesr+json",
    "CESR-ATTACHMENT": encodeAttachments(message),
  });
  if (options.destination !== undefined) {
    headers.set("CESR-DESTINATION", options.destination);
  }
  return new Request(url, { method: "POST", body: decodeUtf8(message.raw), headers });
}

/** Why a request was refused. KERIpy has it in `description`. */
export async function readRejection(response: Response): Promise<Error> {
  const text = await response.text();
  let reason = text;
  try {
    const { error, description, title } = JSON.parse(text);
    reason = error ?? description ?? title ?? text;
  } catch {
    // Not JSON, so the text is all there is
  }
  return new Error(reason ? `${response.status}: ${reason}` : `${response.status}`);
}
