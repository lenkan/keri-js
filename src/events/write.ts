import { concat } from "../cesr/internal.ts";
import {
  decodePrimitive,
  decodeUtf8,
  digests,
  Encoder,
  encodeUtf8,
  type Group,
  type GroupContent,
  indexedSignatures,
  keys,
  type numbers,
  type paths,
  prefixes,
  signatures,
  type TablePrimitive,
  VersionString,
  v1,
  v2,
} from "../cesr/main.ts";
import type { Endorsement, KeriMessage, KeyEventMessage, NonTransferableSignature, SourceSeal } from "./message.ts";

type V1 = typeof v1;
type Out = GroupContent<V1>;

const SMALL_COUNT = 64 ** 2;

const encoders = {
  1: new Encoder({ table: v1, genus: false }),
  2: new Encoder({ table: v2, genus: false }),
};

function tableVersion(message: KeriMessage): 1 | 2 {
  const { major } = VersionString.parse(message.body.v as string).genus;

  if (major !== 1 && major !== 2) {
    throw new Error(`Unsupported version of the code tables: ${major}`);
  }
  return major;
}

/** Version 1 always has the 16 byte form. Version 2 has the shortest one that KERIpy picks from. */
function numberPrimitive(value: number, major: 1 | 2): TablePrimitive<typeof numbers> {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Expected a whole number from 0, got ${value}`);
  }
  if (major === 1) {
    return { code: "0A", value: BigInt(value) };
  }
  return { code: value < 2 ** 16 ? "M" : value < 2 ** 40 ? "R" : "N", value: BigInt(value) };
}

const BASE64 = /^[A-Za-z0-9\-_]+$/;

function pathPrimitive(text: string): TablePrimitive<typeof paths> {
  // The base64 form cannot start with an A, which it would read as padding
  return { code: BASE64.test(text) && !text.startsWith("A") ? "4A" : "4B", value: text };
}

function controllerSignatures(signatures: readonly string[]): Group<V1, "ControllerIdxSigs"> {
  return {
    type: "group",
    name: "ControllerIdxSigs",
    items: signatures.map((sig) => ({ sig: decodePrimitive(indexedSignatures, sig) })),
  };
}

function witnessSignatures(signatures: readonly string[]): Out[] {
  if (signatures.length === 0) {
    return [];
  }
  return [
    {
      type: "group",
      name: "WitnessIdxSigs",
      items: signatures.map((sig) => ({ sig: decodePrimitive(indexedSignatures, sig) })),
    },
  ];
}

function sourceSeals(seals: readonly SourceSeal[], major: 1 | 2): Out[] {
  const triples = seals.flatMap(({ identifier, sequence, digest }) =>
    identifier === undefined
      ? []
      : [
          {
            prefix: decodePrimitive(prefixes, identifier),
            snu: numberPrimitive(sequence, major),
            digest: decodePrimitive(digests, digest),
          },
        ],
  );
  const couples = seals.flatMap(({ identifier, sequence, digest }) =>
    identifier === undefined
      ? [{ snu: numberPrimitive(sequence, major), digest: decodePrimitive(digests, digest) }]
      : [],
  );

  return [
    ...(triples.length > 0 ? [{ type: "group", name: "SealSourceTriples", items: triples } as const] : []),
    ...(couples.length > 0 ? [{ type: "group", name: "SealSourceCouples", items: couples } as const] : []),
  ];
}

function nonTransferableSignatures(couples: readonly NonTransferableSignature[]): Out[] {
  if (couples.length === 0) {
    return [];
  }
  return [
    {
      type: "group",
      name: "NonTransReceiptCouples",
      items: couples.map((couple) => ({
        prefix: decodePrimitive(keys, couple.publicKey),
        sig: decodePrimitive(signatures, couple.signature),
      })),
    },
  ];
}

function endorsementGroups(endorsements: readonly Endorsement[], major: 1 | 2): Out[] {
  const pinned = endorsements.flatMap(({ identifier, establishment, signatures }) =>
    establishment
      ? [
          {
            prefix: decodePrimitive(prefixes, identifier),
            snu: numberPrimitive(establishment.sequence, major),
            digest: decodePrimitive(digests, establishment.digest),
            sigs: controllerSignatures(signatures),
          },
        ]
      : [],
  );
  const latest = endorsements.flatMap(({ identifier, establishment, signatures }) =>
    establishment ? [] : [{ prefix: decodePrimitive(prefixes, identifier), sigs: controllerSignatures(signatures) }],
  );

  return [
    ...(pinned.length > 0 ? [{ type: "group", name: "TransIdxSigGroups", items: pinned } as const] : []),
    ...(latest.length > 0 ? [{ type: "group", name: "TransLastIdxSigGroups", items: latest } as const] : []),
  ];
}

function firstSeen(seen: KeyEventMessage["firstSeen"], major: 1 | 2): Out[] {
  return seen
    ? [
        {
          type: "group",
          name: "FirstSeenReplayCouples",
          items: [{ fnu: numberPrimitive(seen.ordinal, major), dt: { code: "1AAG", value: seen.timestamp } }],
        },
      ]
    : [];
}

function attachmentGroups(message: KeriMessage, major: 1 | 2): Out[] {
  switch (message.kind) {
    case "key-event":
      return [
        ...(message.signatures.length > 0 ? [controllerSignatures(message.signatures)] : []),
        ...witnessSignatures(message.witnessSignatures),
        ...sourceSeals(message.sourceSeals, major),
        ...firstSeen(message.firstSeen, major),
      ];
    case "receipt":
      return [
        ...witnessSignatures(message.witnessSignatures),
        ...nonTransferableSignatures(message.nonTransferableSignatures),
      ];
    case "registry":
    case "credential":
      return sourceSeals(message.sourceSeals, major);
    case "query":
    case "reply":
      return [
        ...endorsementGroups(message.endorsements, major),
        ...nonTransferableSignatures(message.nonTransferableSignatures),
      ];
    case "exchange":
      return [
        ...endorsementGroups(message.endorsements, major),
        ...nonTransferableSignatures(message.nonTransferableSignatures),
        ...Object.entries(message.embeds).flatMap(([label, embed]): Out[] => {
          const attachments = wrap(attachmentGroups(embed, major), major);
          const path = pathPrimitive(`-e-${label}`);
          return attachments.length === 0
            ? []
            : [{ type: "group", name: "PathedMaterialCouples", items: [{ path, attachments }] }];
        }),
      ];
    case "unknown":
      return [];
  }
}

/** KERIpy 1.x cannot read a large attachment group, in either form, so it is left out above the small limit. */
function wrap(groups: Out[], major: 1 | 2): Out[] {
  if (groups.length === 0) {
    return [];
  }
  if (major === 1 && encoders[1].encode(groups).length / 4 >= SMALL_COUNT) {
    return groups;
  }
  return [{ type: "group", name: "AttachmentGroup", items: [{ attachments: groups }] }];
}

/** For a `CESR-ATTACHMENT` header, or to follow the body in a stream. */
export function encodeAttachments(message: KeriMessage): string {
  const major = tableVersion(message);
  const groups = attachmentGroups(message, major);
  // KERIpy 1.x does not group the attachments of a receipt or an exchange, and its controller
  // depends on it for a receipt.
  const bare = major === 1 && (message.kind === "receipt" || message.kind === "exchange");
  return decodeUtf8(encoders[major].encode((bare ? groups : wrap(groups, major)) as never));
}

/** A message, or anything that has messages, such as a log */
export type Encodable = KeriMessage | { readonly messages: readonly KeriMessage[] };

export function encode(items: readonly Encodable[]): Uint8Array {
  const messages = items.flatMap((item) => ("messages" in item ? item.messages : [item]));
  return concat(messages.flatMap((message) => [message.raw, encodeUtf8(encodeAttachments(message))]));
}
