import { encodePrimitive } from "../cesr/internal.ts";
import {
  type Body,
  Decoder,
  decodeUtf8,
  digests,
  encodeUtf8,
  type GroupContent,
  indexedSignatures,
  keys,
  prefixes,
  signatures,
  VersionString,
  type v1,
  type v2,
} from "../cesr/main.ts";
import type { Signature } from "../keys/main.ts";
import { isCredentialBody, isKeyEventBody, isReceiptBody, isRegistryBody, isRoutedBody } from "./body.ts";
import { toHex } from "./codec.ts";
import type { Endorsement, KeriMessage, SourceSeal } from "./message.ts";
import { serialize } from "./message.ts";

type Content = GroupContent<typeof v1 | typeof v2>;

export type ParseInput = Uint8Array | string | AsyncIterable<Uint8Array>;

const MAX_EMBED_DEPTH = 8;

function flatten(content: readonly Content[]): Content[] {
  return content.flatMap((group) => {
    if (group.type !== "group" || group.name !== "AttachmentGroup") {
      return [group];
    }
    const inner: Content[] = [];
    for (const item of group.items) {
      inner.push(...item.attachments);
    }
    return flatten(inner);
  });
}

interface Attachments {
  signatures: string[];
  witnessSignatures: string[];
  sourceSeals: SourceSeal[];
  couples: Signature[];
  endorsements: Endorsement[];
  firstSeen?: { fn: string; dt: string };
  pathed: Map<string, Content[]>;
}

function readAttachments(content: readonly Content[]): Attachments {
  const result: Attachments = {
    signatures: [],
    witnessSignatures: [],
    sourceSeals: [],
    couples: [],
    endorsements: [],
    pathed: new Map(),
  };

  for (const group of flatten(content)) {
    if (group.type !== "group") {
      continue;
    }

    switch (group.name) {
      case "ControllerIdxSigs":
        result.signatures.push(...group.items.map((item) => encodePrimitive(indexedSignatures, item.sig)));
        break;
      case "WitnessIdxSigs":
        result.witnessSignatures.push(...group.items.map((item) => encodePrimitive(indexedSignatures, item.sig)));
        break;
      case "NonTransReceiptCouples":
        result.couples.push(
          ...group.items.map((item) => ({
            publicKey: encodePrimitive(keys, item.prefix),
            signature: encodePrimitive(signatures, item.sig),
          })),
        );
        break;
      case "SealSourceCouples":
        result.sourceSeals.push(
          ...group.items.map((item) => ({ s: toHex(item.snu), d: encodePrimitive(digests, item.digest) })),
        );
        break;
      case "SealSourceTriples":
        result.sourceSeals.push(
          ...group.items.map((item) => ({
            i: encodePrimitive(prefixes, item.prefix),
            s: toHex(item.snu),
            d: encodePrimitive(digests, item.digest),
          })),
        );
        break;
      case "TransIdxSigGroups":
        result.endorsements.push(
          ...group.items.map((item) => ({
            i: encodePrimitive(prefixes, item.prefix),
            establishment: { s: toHex(item.snu), d: encodePrimitive(digests, item.digest) },
            signatures: item.sigs.items.map((sig) => encodePrimitive(indexedSignatures, sig.sig)),
          })),
        );
        break;
      case "TransLastIdxSigGroups":
        result.endorsements.push(
          ...group.items.map((item) => ({
            i: encodePrimitive(prefixes, item.prefix),
            signatures: item.sigs.items.map((sig) => encodePrimitive(indexedSignatures, sig.sig)),
          })),
        );
        break;
      case "FirstSeenReplayCouples":
        for (const item of group.items) {
          result.firstSeen = { fn: toHex(item.fnu), dt: item.dt.value };
        }
        break;
      case "PathedMaterialCouples":
        for (const item of group.items) {
          result.pathed.set(item.path.value, [...(result.pathed.get(item.path.value) ?? []), ...item.attachments]);
        }
        break;
    }
  }

  return result;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readEmbeds(
  entries: Record<string, unknown>,
  attachments: Attachments,
  depth: number,
): Record<string, KeriMessage> {
  const embeds: Record<string, KeriMessage> = {};

  for (const [label, embed] of Object.entries(entries)) {
    if (!isObject(embed) || typeof embed.v !== "string" || depth >= MAX_EMBED_DEPTH) {
      continue;
    }

    try {
      const { protocol } = VersionString.parse(embed.v);
      embeds[label] = readMessage(
        serialize({ ...embed, v: embed.v }),
        protocol,
        attachments.pathed.get(`-e-${label}`) ?? [],
        depth + 1,
      );
    } catch {
      // Not a message: the `e` block of an exchange can carry other things.
    }
  }

  return embeds;
}

function readMessage(raw: Uint8Array, protocol: string, content: readonly Content[], depth = 0): KeriMessage {
  const body: unknown = JSON.parse(decodeUtf8(raw));
  if (!isObject(body)) {
    throw new Error("Expected a message body to be an object");
  }

  const attachments = readAttachments(content);

  if (protocol === "ACDC") {
    return isCredentialBody(body)
      ? { kind: "credential", body, raw, sourceSeals: attachments.sourceSeals }
      : { kind: "unknown", body, raw };
  }

  if (isKeyEventBody(body)) {
    return {
      kind: "key-event",
      body,
      raw,
      signatures: attachments.signatures,
      witnessSignatures: attachments.witnessSignatures,
      sourceSeals: attachments.sourceSeals,
      ...(attachments.firstSeen && { firstSeen: attachments.firstSeen }),
    };
  }

  if (isReceiptBody(body)) {
    return {
      kind: "receipt",
      body,
      raw,
      witnessSignatures: attachments.witnessSignatures,
      couples: attachments.couples,
    };
  }

  if (isRegistryBody(body)) {
    return { kind: "registry", body, raw, sourceSeals: attachments.sourceSeals };
  }

  if (isRoutedBody(body)) {
    return {
      kind: "routed",
      body,
      raw,
      endorsements: attachments.endorsements,
      couples: attachments.couples,
      embeds: body.t === "exn" ? readEmbeds(body.e, attachments, depth) : {},
    };
  }

  return { kind: "unknown", body, raw };
}

/**
 * A message is complete when the next body arrives or the input ends, since attachments that are not
 * in a group have no length.
 */
export class MessageReader {
  readonly #decoder = new Decoder();
  #body: Body | null = null;
  #content: Content[] = [];

  push(chunk: Uint8Array): KeriMessage[] {
    return this.#collect(this.#decoder.decode(chunk, { stream: true }));
  }

  end(): KeriMessage[] {
    return [...this.#collect(this.#decoder.decode()), ...this.#flush()];
  }

  #collect(items: readonly (Body | Content)[]): KeriMessage[] {
    const messages: KeriMessage[] = [];

    for (const item of items) {
      if (item.type === "body") {
        messages.push(...this.#flush());
        this.#body = item;
      } else if (item.type !== "genus") {
        if (!this.#body) {
          throw new Error("Found attachments before a message");
        }
        this.#content.push(item);
      }
    }

    return messages;
  }

  #flush(): KeriMessage[] {
    const body = this.#body;
    const content = this.#content;
    this.#body = null;
    this.#content = [];
    return body ? [readMessage(body.raw, body.version.protocol, content)] : [];
  }
}

async function* chunks(input: ParseInput): AsyncIterable<Uint8Array> {
  if (typeof input === "string") {
    yield encodeUtf8(input);
  } else if (input instanceof Uint8Array) {
    yield input;
  } else {
    yield* input;
  }
}

export async function* parse(input: ParseInput): AsyncGenerator<KeriMessage> {
  const reader = new MessageReader();

  for await (const chunk of chunks(input)) {
    yield* reader.push(chunk);
  }

  yield* reader.end();
}

export function parseAll(input: Uint8Array | string): KeriMessage[] {
  const reader = new MessageReader();
  return [...reader.push(typeof input === "string" ? encodeUtf8(input) : input), ...reader.end()];
}
