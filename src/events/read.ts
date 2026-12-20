import {
  type Body,
  decodeUtf8,
  digests,
  encodePrimitive,
  type GroupContent,
  indexedSignatures,
  keys,
  type ParseInput,
  parse as parseFrames,
  prefixes,
  signatures,
} from "../cesr/main.ts";
import { type CheckedBody, checkBody, isFieldMap } from "./body.ts";
import { toHex } from "./codec.ts";
import type { Couple, Endorsement, KeriMessage, SourceSeal } from "./message.ts";
import { serialize } from "./message.ts";

type Content = GroupContent;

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
  couples: Couple[];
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

function readEmbeds(
  entries: Record<string, unknown>,
  attachments: Attachments,
  depth: number,
): Record<string, KeriMessage> {
  const embeds: Record<string, KeriMessage> = {};

  for (const [label, embed] of Object.entries(entries)) {
    if (!isFieldMap(embed) || typeof embed.v !== "string" || depth >= MAX_EMBED_DEPTH) {
      continue;
    }

    try {
      embeds[label] = readMessage(
        serialize({ ...embed, v: embed.v }),
        attachments.pathed.get(`-e-${label}`) ?? [],
        depth + 1,
      );
    } catch {
      // Not a message: the `e` block of an exchange can carry other things.
    }
  }

  return embeds;
}

function readMessage(bytes: Uint8Array, content: readonly Content[], depth = 0): KeriMessage {
  // A copy, so that a message does not hold on to the buffer of the stream it came in.
  const raw = new Uint8Array(bytes);
  const body: unknown = JSON.parse(decodeUtf8(raw));
  if (!isFieldMap(body)) {
    throw new Error("Expected a message body to be an object");
  }

  const attachments = readAttachments(content);

  let checked: CheckedBody;
  try {
    checked = checkBody(body);
  } catch (error) {
    return { kind: "unknown", body, raw, problem: error instanceof Error ? error.message : String(error) };
  }

  switch (checked.kind) {
    case "key-event":
      return {
        ...checked,
        raw,
        signatures: attachments.signatures,
        witnessSignatures: attachments.witnessSignatures,
        sourceSeals: attachments.sourceSeals,
        ...(attachments.firstSeen && { firstSeen: attachments.firstSeen }),
      };
    case "receipt":
      return {
        ...checked,
        raw,
        witnessSignatures: attachments.witnessSignatures,
        couples: attachments.couples,
      };
    case "registry":
    case "credential":
      return { ...checked, raw, sourceSeals: attachments.sourceSeals };
    case "query":
    case "reply":
    case "exchange":
      return {
        ...checked,
        raw,
        endorsements: attachments.endorsements,
        couples: attachments.couples,
        embeds: "e" in checked.body ? readEmbeds(checked.body.e, attachments, depth) : {},
      };
  }
}

/**
 * Reads the messages of a stream. A message is complete when the next body arrives or the input ends,
 * since attachments that are not in a group have no length.
 */
export async function* parse(input: ParseInput): AsyncGenerator<KeriMessage> {
  let body: Body | null = null;
  let content: Content[] = [];

  for await (const frame of parseFrames(input)) {
    if (frame.type === "body") {
      if (body) {
        yield readMessage(body.raw, content);
      }
      body = frame;
      content = [];
    } else if (frame.type !== "genus") {
      if (!body) {
        throw new Error("Found attachments before a message");
      }
      content.push(frame);
    }
  }

  if (body) {
    yield readMessage(body.raw, content);
  }
}
