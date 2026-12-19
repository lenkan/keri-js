import { indexedSignatures } from "./indexed-signatures.ts";
import { dates, digests, keys, numbers, paths, prefixes, signatures } from "./primitives.ts";
import type { Table } from "./table.ts";

export const v1 = {
  genus: "AAA",
  major: 1,
  genusPrefix: ["-_"],
  big: ["0", "-"],
  groups: {
    ControllerIdxSigs: { code: "A", count: "items", item: [{ name: "sig", table: indexedSignatures }] },
    WitnessIdxSigs: { code: "B", count: "items", item: [{ name: "sig", table: indexedSignatures }] },
    NonTransReceiptCouples: {
      code: "C",
      count: "items",
      item: [
        { name: "prefix", table: keys },
        { name: "sig", table: signatures },
      ],
    },
    TransReceiptQuadruples: {
      code: "D",
      count: "items",
      item: [
        { name: "prefix", table: prefixes },
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
        { name: "sig", table: indexedSignatures },
      ],
    },
    FirstSeenReplayCouples: {
      code: "E",
      count: "items",
      item: [
        { name: "fnu", table: numbers },
        { name: "dt", table: dates },
      ],
    },
    TransIdxSigGroups: {
      code: "F",
      count: "items",
      item: [
        { name: "prefix", table: prefixes },
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
        { name: "sigs", group: "ControllerIdxSigs" },
      ],
    },
    SealSourceCouples: {
      code: "G",
      count: "items",
      item: [
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
      ],
    },
    TransLastIdxSigGroups: {
      code: "H",
      count: "items",
      item: [
        { name: "prefix", table: prefixes },
        { name: "sigs", group: "ControllerIdxSigs" },
      ],
    },
    SealSourceTriples: {
      code: "I",
      count: "items",
      item: [
        { name: "prefix", table: prefixes },
        { name: "snu", table: numbers },
        { name: "digest", table: digests },
      ],
    },
    PathedMaterialCouples: {
      code: "L",
      count: "quadlets",
      item: [
        { name: "path", table: paths },
        { name: "attachments", group: "*" },
      ],
    },
    AttachmentGroup: { code: "V", count: "quadlets", item: [{ name: "attachments", group: "*" }] },
  },
} as const satisfies Table;
