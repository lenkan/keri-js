import {
  digests,
  encodePrimitive,
  type GroupContent,
  identifiers,
  indexedSignatures,
  keys,
  Message,
  type ParseInput,
  type Primitive,
  parse as parseMessages,
  signatures,
} from "../../cesr/main.ts";
import { type CheckedBody, checkBody, isFieldMap } from "./body.ts";
import type { Endorsement, KeriMessage, KeyEventMessage, NonTransferableSignature, SourceSeal } from "./message.ts";

type Content = GroupContent;

const MAX_EMBED_DEPTH = 8;

function readNumber({ value }: Primitive<bigint>): number {
  const number = Number(value);
  if (!Number.isSafeInteger(number)) {
    throw new Error(`Number ${value} in the attachments is too large`);
  }
  return number;
}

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
  nonTransferableSignatures: NonTransferableSignature[];
  endorsements: Endorsement[];
  firstSeen?: KeyEventMessage["firstSeen"];
  pathed: Map<string, Content[]>;
}

function readAttachments(content: readonly Content[]): Attachments {
  const result: Attachments = {
    signatures: [],
    witnessSignatures: [],
    sourceSeals: [],
    nonTransferableSignatures: [],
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
        result.nonTransferableSignatures.push(
          ...group.items.map((item) => ({
            publicKey: encodePrimitive(keys, item.id),
            signature: encodePrimitive(signatures, item.sig),
          })),
        );
        break;
      case "SealSourceCouples":
        result.sourceSeals.push(
          ...group.items.map((item) => ({
            sequence: readNumber(item.snu),
            digest: encodePrimitive(digests, item.digest),
          })),
        );
        break;
      case "SealSourceTriples":
        result.sourceSeals.push(
          ...group.items.map((item) => ({
            id: encodePrimitive(identifiers, item.id),
            sequence: readNumber(item.snu),
            digest: encodePrimitive(digests, item.digest),
          })),
        );
        break;
      case "TransIdxSigGroups":
        result.endorsements.push(
          ...group.items.map((item) => ({
            id: encodePrimitive(identifiers, item.id),
            establishment: { sequence: readNumber(item.snu), digest: encodePrimitive(digests, item.digest) },
            signatures: item.sigs.items.map((sig) => encodePrimitive(indexedSignatures, sig.sig)),
          })),
        );
        break;
      case "TransLastIdxSigGroups":
        result.endorsements.push(
          ...group.items.map((item) => ({
            id: encodePrimitive(identifiers, item.id),
            signatures: item.sigs.items.map((sig) => encodePrimitive(indexedSignatures, sig.sig)),
          })),
        );
        break;
      case "FirstSeenReplayCouples":
        for (const item of group.items) {
          result.firstSeen = { ordinal: readNumber(item.fnu), timestamp: item.dt.value };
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
        new Message({ ...embed, v: embed.v }, { attachments: attachments.pathed.get(`-e-${label}`) }),
        depth + 1,
      );
    } catch {
      // Not a message: the `e` block of an exchange can carry other things.
    }
  }

  return embeds;
}

function readMessage(message: Message, depth = 0): KeriMessage {
  const { body, raw } = message;

  let checked: CheckedBody;
  let attachments: Attachments;
  try {
    checked = checkBody(body);
    attachments = readAttachments(message.attachments);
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
        nonTransferableSignatures: attachments.nonTransferableSignatures,
      };
    case "registry":
    case "credential":
      return { ...checked, raw, sourceSeals: attachments.sourceSeals };
    case "query":
    case "reply":
      return {
        ...checked,
        raw,
        endorsements: attachments.endorsements,
        nonTransferableSignatures: attachments.nonTransferableSignatures,
      };
    case "exchange":
      return {
        ...checked,
        raw,
        endorsements: attachments.endorsements,
        nonTransferableSignatures: attachments.nonTransferableSignatures,
        embeds: "e" in checked.body ? readEmbeds(checked.body.e, attachments, depth) : {},
      };
  }
}

/** Reads the messages of a stream. A message is complete when the next one starts or the input ends. */
export async function* parse(input: ParseInput): AsyncGenerator<KeriMessage> {
  for await (const message of parseMessages(input)) {
    yield readMessage(message);
  }
}
