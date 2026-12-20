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
  prefixes,
  signatures,
  VersionString,
  v1,
  v2,
} from "../cesr/main.ts";
import { fromHex, path } from "./codec.ts";
import type { Couple, Endorsement, KeriMessage, SourceSeal } from "./message.ts";

type V1 = typeof v1;
type Out = GroupContent<V1>;

const SMALL_COUNT = 64 ** 2;

const encoders = {
  1: new Encoder({ table: v1, genus: false }),
  2: new Encoder({ table: v2, genus: false }),
};

function majorOf(message: KeriMessage): 1 | 2 {
  const version = VersionString.parse(message.body.v as string);
  const major = version.legacy ? 1 : (version.genus?.major ?? 2);

  if (major !== 1 && major !== 2) {
    throw new Error(`Unsupported version of the code tables: ${major}`);
  }
  return major;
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
  const triples = seals.flatMap(({ i, s, d }) =>
    i === undefined
      ? []
      : [{ prefix: decodePrimitive(prefixes, i), snu: fromHex(s, major), digest: decodePrimitive(digests, d) }],
  );
  const couples = seals.flatMap(({ i, s, d }) =>
    i === undefined ? [{ snu: fromHex(s, major), digest: decodePrimitive(digests, d) }] : [],
  );

  return [
    ...(triples.length > 0 ? [{ type: "group", name: "SealSourceTriples", items: triples } as const] : []),
    ...(couples.length > 0 ? [{ type: "group", name: "SealSourceCouples", items: couples } as const] : []),
  ];
}

function receiptCouples(couples: readonly Couple[]): Out[] {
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
  const pinned = endorsements.flatMap(({ i, establishment, signatures }) =>
    establishment
      ? [
          {
            prefix: decodePrimitive(prefixes, i),
            snu: fromHex(establishment.s, major),
            digest: decodePrimitive(digests, establishment.d),
            sigs: controllerSignatures(signatures),
          },
        ]
      : [],
  );
  const latest = endorsements.flatMap(({ i, establishment, signatures }) =>
    establishment ? [] : [{ prefix: decodePrimitive(prefixes, i), sigs: controllerSignatures(signatures) }],
  );

  return [
    ...(pinned.length > 0 ? [{ type: "group", name: "TransIdxSigGroups", items: pinned } as const] : []),
    ...(latest.length > 0 ? [{ type: "group", name: "TransLastIdxSigGroups", items: latest } as const] : []),
  ];
}

function firstSeen(seen: { fn: string; dt: string } | undefined, major: 1 | 2): Out[] {
  return seen
    ? [
        {
          type: "group",
          name: "FirstSeenReplayCouples",
          items: [{ fnu: fromHex(seen.fn, major), dt: { code: "1AAG", value: seen.dt } }],
        },
      ]
    : [];
}

function groupsOf(message: KeriMessage, major: 1 | 2): Out[] {
  switch (message.kind) {
    case "key-event":
      return [
        ...(message.signatures.length > 0 ? [controllerSignatures(message.signatures)] : []),
        ...witnessSignatures(message.witnessSignatures),
        ...sourceSeals(message.sourceSeals, major),
        ...firstSeen(message.firstSeen, major),
      ];
    case "receipt":
      return [...witnessSignatures(message.witnessSignatures), ...receiptCouples(message.couples)];
    case "registry":
    case "credential":
      return sourceSeals(message.sourceSeals, major);
    case "query":
    case "reply":
    case "exchange":
      return [
        ...endorsementGroups(message.endorsements, major),
        ...receiptCouples(message.couples),
        ...Object.entries(message.embeds).flatMap(([label, embed]): Out[] => {
          const attachments = wrap(groupsOf(embed, major), major);
          return attachments.length === 0
            ? []
            : [{ type: "group", name: "PathedMaterialCouples", items: [{ path: path(`-e-${label}`), attachments }] }];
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
  const major = majorOf(message);
  const groups = groupsOf(message, major);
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
