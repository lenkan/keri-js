import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { CountCode_10, CountCode_20, IndexCode, IndexTableInit, MatterCode, MatterTableInit } from "../codes.ts";
import { indexedSignatures } from "./indexed-signatures.ts";
import { v1 } from "./keri-acdc-v1.ts";
import { v2 } from "./keri-acdc-v2.ts";
import {
  dates,
  digests,
  keys,
  numbers,
  others,
  paths,
  prefixes,
  salts,
  seeds,
  signatures,
  tags,
} from "./primitives.ts";
import { resolveCode, sumChars } from "./resolve.ts";
import type { Code, CodeTable, Table } from "./table.ts";

/** KERIpy has all primitives in one table, where `0A` has its name as a salt. */
const ALL: CodeTable = {
  ...others,
  codes: {
    ...keys.codes,
    ...digests.codes,
    ...signatures.codes,
    ...seeds.codes,
    ...numbers.codes,
    ...salts.codes,
    ...dates.codes,
    ...tags.codes,
    ...paths.codes,
    ...others.codes,
  },
};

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

function resolveSize(table: CodeTable, code: string): Size {
  const { hard, soft, lead } = resolveCode(table, code);

  function chars(name: string): number {
    return sumChars(soft.filter((part) => part.name === name));
  }

  return {
    hs: hard,
    ss: sumChars(soft),
    xs: chars("pad"),
    os: chars("ondex"),
    fs: table.codes[code].size ?? 0,
    ls: lead,
  };
}

function describeCode(name: string, size: Size): string {
  return `${name} ${size.hs}/${size.ss}/${size.xs}/${size.os}/${size.fs}/${size.ls}`;
}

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
  return diff(
    new Map(
      Object.entries<Code>(table.codes).map(([code, { name }]) => [code, describeCode(name, resolveSize(table, code))]),
    ),
    new Map(
      Object.entries(dump.codes)
        .filter(([name]) => !name.startsWith("TBD"))
        .map(([name, code]) => [code, describeCode(name, dump.sizes[code])]),
    ),
  );
}

function diffTypes(dump: Dump): string[] {
  const types: Record<string, CodeTable> = {
    aid: prefixes,
    key: keys,
    digest: digests,
    number: numbers,
    tag: tags,
    path: paths,
  };
  return Object.entries(dump.types).flatMap(([type, codes]) => {
    const ours = new Map(Object.keys(types[type].codes).map((code) => [code, type]));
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

function lettersWithLargeForm(table: Table, counters: Record<string, string>): string[] {
  const codes = Object.values(counters);
  return Object.values(table.groups)
    .map((group) => group.code)
    .filter((letter) => table.big.some((prefix) => codes.includes(`-${prefix}${letter}`)));
}

function lettersCountingQuadlets(table: Table): string[] {
  return Object.values(table.groups)
    .filter((group) => group.count === "quadlets")
    .map((group) => group.code);
}

function codesWithoutOndex(table: CodeTable): string[] {
  return Object.keys(table.codes).filter((code) => table.codes[code].ondex === "none");
}

function letters(table: Table): Record<string, string> {
  return Object.fromEntries(Object.entries(table.groups).map(([name, group]) => [name, group.code]));
}

/** Differences are listed as `code: ours -> theirs`, with sizes as `hs/ss/xs/os/fs/ls` */
describe(basename(import.meta.url), () => {
  test("should hold the same codes as codes.ts", () => {
    assert.deepEqual(diffCodes(ALL, { codes: MatterCode, sizes: MatterTableInit }), []);
    assert.deepEqual(diffCodes(indexedSignatures, { codes: IndexCode, sizes: IndexTableInit }), []);
    assert.deepEqual(letters(v2), CountCode_20);
    assert.partialDeepStrictEqual(CountCode_10, letters(v1));
  });

  // Its v2 table is incompatible with the spec, so only v1 is compared.
  describe("KERIpy 1.3.6", () => {
    test("should have the known differences in v1 groups", async () => {
      assert.deepEqual(diffGroups(v1, await dump("1.3.6")), [
        "J: - -> SadPathSigGroups",
        "K: - -> RootSadPathSigGroups",
        "L: PathedMaterialCouples -> PathedMaterialGroup",
        "W: - -> GenericGroup",
        "Z: - -> ESSRPayloadGroup",
      ]);
    });

    test("should have the known differences in primitives", async () => {
      const { master } = await dump("1.3.6");
      assert.deepEqual(diffCodes(ALL, master), [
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
      ]);
    });

    test("should have the known differences in indexed signatures", async () => {
      const { indexed } = await dump("1.3.6");
      assert.deepEqual(diffCodes(indexedSignatures, indexed), []);
    });

    test("should have the known differences in types", async () => {
      assert.deepEqual(diffTypes(await dump("1.3.6")), ["1AAE: - -> aid", "Z: tag -> -", ...BYTES_PATHS]);
    });

    test("should agree on which signatures have no ondex", async () => {
      const { currentOnly } = (await dump("1.3.6")).indexed;
      const shared = currentOnly.filter((code) => code in indexedSignatures.codes);
      assert.deepEqual(codesWithoutOndex(indexedSignatures).sort(), shared.sort());
    });

    test("should only have a large form of groups that count quadlets", async () => {
      const { counters } = await dump("1.3.6");
      assert.deepEqual(lettersWithLargeForm(v1, counters["1"]), lettersCountingQuadlets(v1));
    });

    // Spelled like a large group of the 2.x tables, so it is not read.
    test("should have a genus code of its own", async () => {
      const { counters } = await dump("1.3.6");
      assert.equal(counters["1"].KERIACDCGenusVersion, "--AAA");
    });
  });

  describe("KERIpy 2.1.0.dev3", () => {
    test("should have the known differences in v1 groups", async () => {
      assert.deepEqual(diffGroups(v1, await dump("2.1.0.dev3")), [
        "D: TransReceiptQuadruples -> -",
        "T: - -> GenericGroup",
        "U: - -> BodyWithAttachmentGroup",
        "W: - -> NonNativeBodyGroup",
        "Z: - -> ESSRPayloadGroup",
      ]);
    });

    test("should have the known differences in v2 groups", async () => {
      assert.deepEqual(diffGroups(v2, await dump("2.1.0.dev3")), [
        "N: TransReceiptQuadruples -> NonceSealSingles",
        "d: - -> TypedStructs",
      ]);
    });

    test("should have the known differences in primitives", async () => {
      const { master } = await dump("2.1.0.dev3");
      assert.deepEqual(diffCodes(ALL, master), [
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
      ]);
    });

    test("should have the known differences in indexed signatures", async () => {
      const { indexed } = await dump("2.1.0.dev3");
      assert.deepEqual(diffCodes(indexedSignatures, indexed), [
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
      ]);
    });

    test("should have the known differences in types", async () => {
      assert.deepEqual(diffTypes(await dump("2.1.0.dev3")), [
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
      ]);
    });

    test("should agree on which signatures have no ondex", async () => {
      const { currentOnly } = (await dump("2.1.0.dev3")).indexed;
      const shared = currentOnly.filter((code) => code in indexedSignatures.codes);
      assert.deepEqual(codesWithoutOndex(indexedSignatures).sort(), shared.sort());
    });

    test("should only have a large form of groups that count quadlets", async () => {
      const { counters } = await dump("2.1.0.dev3");
      assert.deepEqual(lettersWithLargeForm(v1, counters["1"]), lettersCountingQuadlets(v1));
      assert.deepEqual(lettersWithLargeForm(v2, counters["2"]), lettersCountingQuadlets(v2));
    });

    test("should have our genus code", async () => {
      const { counters } = await dump("2.1.0.dev3");
      assert.equal(counters["1"].KERIACDCGenusVersion, `${v1.genusPrefix[0]}${v1.genus}`);
      assert.equal(counters["2"].KERIACDCGenusVersion, `${v2.genusPrefix[0]}${v2.genus}`);
    });
  });
});
