import { indexedSignatures } from "./indexed-signatures.ts";
import { dates, digests, keys, numbers, paths, prefixes, signatures } from "./primitives.ts";
import type { Table } from "./table.ts";

const controllerIdxSigs = { code: "A", count: "items", item: [{ name: "sig", table: indexedSignatures }] } as const;

export const v1 = {
  genus: "AAA",
  major: 1,
  genusPrefix: ["-_"],
  // KERIpy 1.3.6 has `-0L`, and 2.x has `--L`.
  big: ["0", "-"],
  groups: {
    ControllerIdxSigs: controllerIdxSigs,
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
        { name: "sigs", group: controllerIdxSigs },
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
        { name: "sigs", group: controllerIdxSigs },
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
        { name: "attachments", anyGroups: true },
      ],
    },
    AttachmentGroup: { code: "V", count: "quadlets", item: [{ name: "attachments", anyGroups: true }] },
  },
} as const satisfies Table;
