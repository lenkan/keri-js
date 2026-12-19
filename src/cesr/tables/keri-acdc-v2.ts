import { indexedSignatures } from "./indexed-signatures.ts";
import { dates, digests, keys, numbers, paths, prefixes, signatures } from "./primitives.ts";
import type { Table } from "./table.ts";

export const v2 = {
  genus: "AAA",
  major: 2,
  genusPrefix: ["-_"],
  big: ["-"],
  groups: {
    GenericGroup: { code: "A", count: "quadlets" },
    BodyWithAttachmentGroup: { code: "B", count: "quadlets" },
    AttachmentGroup: { code: "C", count: "quadlets", item: [{ name: "attachments", group: "*" }] },
    DatagramSegmentGroup: { code: "D", count: "quadlets" },
    ESSRWrapperGroup: { code: "E", count: "quadlets" },
    FixBodyGroup: { code: "F", count: "quadlets" },
    MapBodyGroup: { code: "G", count: "quadlets" },
    NonNativeBodyGroup: { code: "H", count: "quadlets" },
    GenericMapGroup: { code: "I", count: "quadlets" },
    GenericListGroup: { code: "J", count: "quadlets" },
    ControllerIdxSigs: { code: "K", count: "quadlets", item: [{ name: "sig", table: indexedSignatures }] },
    WitnessIdxSigs: { code: "L", count: "quadlets", item: [{ name: "sig", table: indexedSignatures }] },
    NonTransReceiptCouples: {
      code: "M",
      count: "quadlets",
      item: [
        { name: "prefix", table: keys },
        { name: "sig", table: signatures },
      ],
    },
    TransReceiptQuadruples: { code: "N", count: "quadlets" },
    FirstSeenReplayCouples: {
      code: "O",
      count: "quadlets",
      item: [
        { name: "fnu", table: numbers },
        { name: "dt", table: dates },
      ],
    },
    PathedMaterialCouples: {
      code: "P",
      count: "quadlets",
      item: [
        { name: "path", table: paths },
        { name: "attachments", group: "*" },
      ],
    },
    DigestSealSingles: { code: "Q", count: "quadlets" },
    MerkleRootSealSingles: { code: "R", count: "quadlets" },
    SealSourceCouples: {
      code: "S",
      count: "quadlets",
      item: [
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
      ],
    },
    SealSourceTriples: {
      code: "T",
      count: "quadlets",
      item: [
        { name: "prefix", table: prefixes },
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
      ],
    },
    SealSourceLastSingles: { code: "U", count: "quadlets" },
    BackerRegistrarSealCouples: { code: "V", count: "quadlets" },
    TypedDigestSealCouples: { code: "W", count: "quadlets" },
    TransIdxSigGroups: {
      code: "X",
      count: "quadlets",
      item: [
        { name: "prefix", table: prefixes },
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
        { name: "sigs", group: "ControllerIdxSigs" },
      ],
    },
    TransLastIdxSigGroups: {
      code: "Y",
      count: "quadlets",
      item: [
        { name: "prefix", table: prefixes },
        { name: "sigs", group: "ControllerIdxSigs" },
      ],
    },
    ESSRPayloadGroup: { code: "Z", count: "quadlets" },
    BlindedStateQuadruples: { code: "a", count: "quadlets" },
    BoundStateSextuples: { code: "b", count: "quadlets" },
    TypedMediaQuadruples: { code: "c", count: "quadlets" },
  },
} as const satisfies Table;
