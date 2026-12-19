import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { CountCode_10, CountCode_20, IndexCode, IndexTableInit, MatterCode, MatterTableInit } from "../codes.ts";
import { resolveCode, sumChars } from "./resolve.ts";
import type { CodeTable, Table } from "./table.ts";
import { v1, v2 } from "./tables.ts";

interface Size {
  hs: number;
  ss: number;
  xs: number;
  os: number;
  fs: number;
  ls: number;
}

interface CodeDump {
  codes: Record<string, string>;
  sizes: Record<string, Size>;
}

interface Dump {
  keripy: string;
  counters: Record<"1" | "2", Record<string, string>>;
  master: CodeDump;
  indexed: CodeDump & { currentOnly: string[] };
  types: Record<string, string[]>;
}

async function dump(version: string): Promise<Dump> {
  const url = new URL(`../../../fixtures/codes/keri-${version}.json`, import.meta.url);
  return JSON.parse(await readFile(url, "utf8"));
}

/** Our entry for a code, in the terms KERIpy and `codes.ts` use. */
function resolveSize(table: CodeTable, code: string): Size {
  const { hard, soft, lead } = resolveCode(table, code);
  const chars = (name: string) => sumChars(soft.filter((part) => part.name === name));
  return {
    hs: hard,
    ss: sumChars(soft),
    xs: chars("pad"),
    os: chars("ondex"),
    fs: table.codes[code].size ?? 0,
    ls: lead,
  };
}

const describeSize = (size: Size) => `${size.hs}/${size.ss}/${size.xs}/${size.os}/${size.fs}/${size.ls}`;

/** Lists what differs as `code: ours -> theirs`, where `-` is a code that side does not have. */
function diff(ours: Map<string, string>, theirs: Map<string, string>): string[] {
  return [...new Set([...ours.keys(), ...theirs.keys()])]
    .filter((code) => ours.get(code) !== theirs.get(code))
    .sort()
    .map((code) => `${code}: ${ours.get(code) ?? "-"} -> ${theirs.get(code) ?? "-"}`);
}

function diffGroups(table: Table, dump: Dump): string[] {
  const codes = Object.entries(dump.counters[table.major === 1 ? "1" : "2"]);
  return diff(
    new Map(Object.entries(table.groups).map(([name, group]) => [group.code, name])),
    new Map(codes.filter(([, code]) => code.length === 2).map(([name, code]) => [code[1], name])),
  );
}

function diffCodes(table: CodeTable, dump: CodeDump): string[] {
  const describe = (name: string, size: Size) => `${name} ${describeSize(size)}`;
  return diff(
    new Map(Object.entries(table.codes).map(([code, { name }]) => [code, describe(name, resolveSize(table, code))])),
    new Map(
      Object.entries(dump.codes)
        .filter(([name]) => !name.startsWith("TBD"))
        .map(([name, code]) => [code, describe(name, dump.sizes[code])]),
    ),
  );
}

function diffTypes(table: Table, dump: Dump): string[] {
  return Object.entries(dump.types).flatMap(([type, codes]) => {
    const ours = new Map(table.types[type].codes.map((code) => [code, type]));
    return diff(ours, new Map(codes.map((code) => [code, type])));
  });
}

/** Paths may hold any text. KERIpy 2.x falls back to these too, outside the codex that is dumped. */
const BYTES_PATHS = [
  "4B: path -> -",
  "5B: path -> -",
  "6B: path -> -",
  "7AAB: path -> -",
  "8AAB: path -> -",
  "9AAB: path -> -",
];

interface Differences {
  v1: string[];
  /** Left out for 1.x, whose v2 table is incompatible with the spec */
  v2?: string[];
  master: string[];
  indexed: string[];
  types: string[];
}

/**
 * Every known difference from KERIpy, so that a new one fails. Primitives are written as their name
 * and `hs/ss/xs/os/fs/ls`.
 */
const expected: Record<string, Differences> = {
  "1.2.14": {
    v1: [
      "J: - -> SadPathSigGroups",
      "K: - -> RootSadPathSigGroups",
      "L: PathedMaterialCouples -> PathedMaterialGroup",
      "Z: - -> ESSRPayloadGroup",
    ],
    master: [
      "0P: GramHeadNeck 2/22/0/0/32/0 -> -",
      "0Q: GramHead 2/22/0/0/28/0 -> -",
      "0R: GramHeadAIDNeck 2/22/0/0/76/0 -> -",
      "0S: GramHeadAID 2/22/0/0/72/0 -> -",
      "1AAO: Escape 4/0/0/0/4/0 -> -",
      "1AAP: Empty 4/0/0/0/4/0 -> -",
      "4F: HPKEBase_Cipher_L0 2/2/0/0/0/0 -> -",
      "4H: Decimal_L0 2/2/0/0/0/0 -> -",
      "5F: HPKEBase_Cipher_L1 2/2/0/0/0/1 -> -",
      "5H: Decimal_L1 2/2/0/0/0/1 -> -",
      "6F: HPKEBase_Cipher_L2 2/2/0/0/0/2 -> -",
      "6H: Decimal_L2 2/2/0/0/0/2 -> -",
      "7AAF: HPKEBase_Cipher_Big_L0 4/4/0/0/0/0 -> -",
      "7AAH: Decimal_Big_L0 4/4/0/0/0/0 -> -",
      "8AAF: HPKEBase_Cipher_Big_L1 4/4/0/0/0/1 -> -",
      "8AAH: Decimal_Big_L1 4/4/0/0/0/1 -> -",
      "9AAF: HPKEBase_Cipher_Big_L2 4/4/0/0/0/2 -> -",
      "9AAH: Decimal_Big_L2 4/4/0/0/0/2 -> -",
      "Z: Tag11 1/11/0/0/12/0 -> Blind 1/0/0/0/44/0",
      "a: Salt_256 1/0/0/0/44/0 -> -",
    ],
    indexed: [],
    types: ["1AAE: - -> aid", "Z: tag -> -", ...BYTES_PATHS],
  },
  "1.3.6": {
    v1: [
      "J: - -> SadPathSigGroups",
      "K: - -> RootSadPathSigGroups",
      "L: PathedMaterialCouples -> PathedMaterialGroup",
      "W: - -> GenericGroup",
      "Z: - -> ESSRPayloadGroup",
    ],
    master: [
      "1AAO: Escape 4/0/0/0/4/0 -> -",
      "1AAP: Empty 4/0/0/0/4/0 -> -",
      "4G: - -> HPKEAuth_Cipher_L0 2/2/0/0/0/0",
      "4H: Decimal_L0 2/2/0/0/0/0 -> -",
      "5G: - -> HPKEAuth_Cipher_L1 2/2/0/0/0/1",
      "5H: Decimal_L1 2/2/0/0/0/1 -> -",
      "6G: - -> HPKEAuth_Cipher_L2 2/2/0/0/0/2",
      "6H: Decimal_L2 2/2/0/0/0/2 -> -",
      "7AAG: - -> HPKEAuth_Cipher_Big_L0 4/4/0/0/0/0",
      "7AAH: Decimal_Big_L0 4/4/0/0/0/0 -> -",
      "8AAG: - -> HPKEAuth_Cipher_Big_L1 4/4/0/0/0/1",
      "8AAH: Decimal_Big_L1 4/4/0/0/0/1 -> -",
      "9AAG: - -> HPKEAuth_Cipher_Big_L2 4/4/0/0/0/2",
      "9AAH: Decimal_Big_L2 4/4/0/0/0/2 -> -",
      "Z: Tag11 1/11/0/0/12/0 -> Blind 1/0/0/0/44/0",
      "a: Salt_256 1/0/0/0/44/0 -> -",
    ],
    indexed: [],
    types: ["1AAE: - -> aid", "Z: tag -> -", ...BYTES_PATHS],
  },
  "2.1.0.dev3": {
    v1: [
      "D: TransReceiptQuadruples -> -",
      "T: - -> GenericGroup",
      "U: - -> BodyWithAttachmentGroup",
      "W: - -> NonNativeBodyGroup",
      "Z: - -> ESSRPayloadGroup",
    ],
    v2: ["N: TransReceiptQuadruples -> NonceSealSingles", "d: - -> TypedStructs"],
    master: [
      "0P: GramHeadNeck 2/22/0/0/32/0 -> ECDSA_384r1N 2/0/0/0/68/0",
      "0Q: GramHead 2/22/0/0/28/0 -> ECDSA_384r1 2/0/0/0/68/0",
      "0R: GramHeadAIDNeck 2/22/0/0/76/0 -> ECDSA_521r1N 2/0/0/0/92/0",
      "0S: GramHeadAID 2/22/0/0/72/0 -> ECDSA_521r1 2/0/0/0/92/0",
      "0T: - -> LegalDate 2/10/0/0/12/0",
      "1AAQ: - -> Ed448_Seed 4/0/0/0/80/0",
      "1AAR: - -> ECDSA_384r1_Seed 4/0/0/0/68/0",
      "1AAS: - -> ECDSA_384r1_Sig 4/0/0/0/132/0",
      "1AAT: - -> ECDSA_521r1_Seed 4/0/0/0/92/0",
      "1AAU: - -> ECDSA_521r1_Sig 4/0/0/0/180/0",
      "1AAV: - -> MLDSA_65_Sig 4/0/0/0/4416/0",
      "1AAW: - -> MLDSA_87N 4/0/0/0/3460/0",
      "1AAX: - -> MLDSA_87 4/0/0/0/3460/0",
      "2AAA: - -> MLDSA_44_Seed 4/0/0/0/48/1",
      "2AAB: - -> MLDSA_44_Sig 4/0/0/0/3232/1",
      "2AAC: - -> MLDSA_65_Seed 4/0/0/0/48/1",
      "2AAD: - -> MLDSA_65N 4/0/0/0/2608/1",
      "2AAE: - -> MLDSA_65 4/0/0/0/2608/1",
      "2AAF: - -> MLDSA_87_Seed 4/0/0/0/48/1",
      "3AAA: - -> MLDSA_44N 4/0/0/0/1756/2",
      "3AAB: - -> MLDSA_44 4/0/0/0/1756/2",
      "3AAC: - -> MLDSA_87_Sig 4/0/0/0/6176/2",
      "K: Ed448_Seed 1/0/0/0/76/0 -> X448_Seed 1/0/0/0/76/0",
      "b: - -> GramHead 1/3/0/0/8/0",
    ],
    indexed: [
      "0C: - -> ECDSA_384r1_Sig 2/2/0/1/132/0",
      "0D: - -> ECDSA_384r1_Crt_Sig 2/2/0/1/132/0",
      "0E: - -> ECDSA_521r1_Sig 2/2/0/1/180/0",
      "0F: - -> ECDSA_521r1_Crt_Sig 2/2/0/1/180/0",
      "0G: - -> MLDSA_65_Sig 2/2/0/1/4416/0",
      "0H: - -> MLDSA_65_Crt_Sig 2/2/0/1/4416/0",
      "1A: - -> MLDSA_44_Sig 2/2/0/1/3232/1",
      "1B: - -> MLDSA_44_Crt_Sig 2/2/0/1/3232/1",
      "2G: - -> MLDSA_87_Big_Sig 2/4/0/2/6176/0",
      "2H: - -> MLDSA_87_Big_Crt_Sig 2/4/0/2/6176/0",
      "3C: - -> ECDSA_384r1_Big_Sig 2/6/0/3/136/0",
      "3D: - -> ECDSA_384r1_Big_Crt_Sig 2/6/0/3/136/0",
      "3E: - -> ECDSA_521r1_Big_Sig 2/6/0/3/184/0",
      "3F: - -> ECDSA_521r1_Big_Crt_Sig 2/6/0/3/184/0",
      "3G: - -> MLDSA_65_Big_Sig 2/6/0/3/4420/0",
      "3H: - -> MLDSA_65_Big_Crt_Sig 2/6/0/3/4420/0",
      "4A: - -> MLDSA_44_Big_Sig 2/6/0/3/3236/1",
      "4B: - -> MLDSA_44_Big_Crt_Sig 2/6/0/3/3236/1",
      "G: - -> MLDSA_87_Sig 1/1/0/0/6172/0",
      "H: - -> MLDSA_87_Crt_Sig 1/1/0/0/6172/0",
    ],
    types: [
      "0P: - -> aid",
      "0Q: - -> aid",
      "0R: - -> aid",
      "0S: - -> aid",
      "1AAW: - -> aid",
      "1AAX: - -> aid",
      "2AAD: - -> aid",
      "2AAE: - -> aid",
      "3AAA: - -> aid",
      "3AAB: - -> aid",
      "0P: - -> key",
      "0Q: - -> key",
      "0R: - -> key",
      "0S: - -> key",
      "1AAW: - -> key",
      "1AAX: - -> key",
      "2AAD: - -> key",
      "2AAE: - -> key",
      "3AAA: - -> key",
      "3AAB: - -> key",
      ...BYTES_PATHS,
    ],
  },
};

describe(basename(import.meta.url), () => {
  test("should hold the same codes as codes.ts", () => {
    for (const [table, codes, sizes] of [
      [v1.tables.master, MatterCode, MatterTableInit],
      [v1.tables.indexed, IndexCode, IndexTableInit],
    ] as const) {
      assert.deepEqual(diffCodes(table, { codes, sizes }), []);
    }

    const letters = (table: Table) => Object.entries(table.groups).map(([name, group]) => [name, group.code]);
    assert.deepEqual(Object.fromEntries(letters(v2)), CountCode_20);
    for (const [name, code] of letters(v1)) {
      assert.equal(CountCode_10[name as keyof typeof CountCode_10], code);
    }
  });

  for (const [version, differences] of Object.entries(expected)) {
    describe(`KERIpy ${version}`, () => {
      const compared = differences.v2 ? [v1, v2] : [v1];

      test("should have the known differences in groups", async () => {
        assert.deepEqual(diffGroups(v1, await dump(version)), differences.v1);
        if (differences.v2) {
          assert.deepEqual(diffGroups(v2, await dump(version)), differences.v2);
        }
      });

      test("should have the known differences in primitives", async () => {
        const { master, indexed } = await dump(version);
        assert.deepEqual(diffCodes(v1.tables.master, master), differences.master);
        assert.deepEqual(diffCodes(v1.tables.indexed, indexed), differences.indexed);
      });

      test("should have the known differences in types", async () => {
        assert.deepEqual(diffTypes(v1, await dump(version)), differences.types);
      });

      test("should agree on which signatures have no ondex", async () => {
        const { currentOnly } = (await dump(version)).indexed;
        for (const [code, { ondex }] of Object.entries(v1.tables.indexed.codes)) {
          assert.equal(currentOnly.includes(code), ondex === "none", code);
        }
      });

      test("should only have a large form of groups that count quadlets", async () => {
        const { counters } = await dump(version);
        for (const table of compared) {
          const codes = Object.values(counters[table.major === 1 ? "1" : "2"]);
          for (const [name, group] of Object.entries(table.groups)) {
            if (codes.includes(`-${group.code}`)) {
              const big = codes.some((code) => table.big.some((prefix) => code === `-${prefix}${group.code}`));
              assert.equal(big, group.count === "quadlets", name);
            }
          }
        }
      });

      test("should read its genus code", async () => {
        const { counters } = await dump(version);
        for (const table of compared) {
          const code = counters[table.major === 1 ? "1" : "2"].KERIACDCGenusVersion;
          assert.ok(table.genusPrefix.some((prefix) => code === `${prefix}${table.genus}`));
        }
      });
    });
  }
});
