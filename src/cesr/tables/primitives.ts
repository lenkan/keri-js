import { codeTable } from "./table.ts";

export const keys = codeTable({
  name: "key",
  format: "bytes",
  codes: {
    B: { name: "Ed25519N", size: 44 },
    D: { name: "Ed25519", size: 44 },
    "1AAA": { name: "ECDSA_256k1N", size: 48 },
    "1AAB": { name: "ECDSA_256k1", size: 48 },
    "1AAC": { name: "Ed448N", size: 80 },
    "1AAD": { name: "Ed448", size: 80 },
    "1AAI": { name: "ECDSA_256r1N", size: 48 },
    "1AAJ": { name: "ECDSA_256r1", size: 48 },
  },
});

export const digests = codeTable({
  name: "digest",
  format: "bytes",
  codes: {
    E: { name: "Blake3_256", size: 44 },
    F: { name: "Blake2b_256", size: 44 },
    G: { name: "Blake2s_256", size: 44 },
    H: { name: "SHA3_256", size: 44 },
    I: { name: "SHA2_256", size: 44 },
    "0D": { name: "Blake3_512", size: 88 },
    "0E": { name: "Blake2b_512", size: 88 },
    "0F": { name: "SHA3_512", size: 88 },
    "0G": { name: "SHA2_512", size: 88 },
  },
});

export const identifiers = codeTable({
  name: "identifier",
  format: "bytes",
  codes: {
    ...keys.codes,
    ...digests.codes,
  },
});

export const signatures = codeTable({
  name: "signature",
  format: "bytes",
  codes: {
    "0B": { name: "Ed25519_Sig", size: 88 },
    "0C": { name: "ECDSA_256k1_Sig", size: 88 },
    "0I": { name: "ECDSA_256r1_Sig", size: 88 },
    "1AAE": { name: "Ed448_Sig", size: 156 },
  },
});

export const seeds = codeTable({
  name: "seed",
  format: "bytes",
  codes: {
    A: { name: "Ed25519_Seed", size: 44 },
    J: { name: "ECDSA_256k1_Seed", size: 44 },
    Q: { name: "ECDSA_256r1_Seed", size: 44 },
    K: { name: "Ed448_Seed", size: 76 },
  },
});

/** `0A` is also a number */
export const salts = codeTable({
  name: "salt",
  format: "bytes",
  codes: {
    "0A": { name: "Salt_128", size: 24 },
    a: { name: "Salt_256", size: 44 },
  },
});

/** `0A` is also a salt */
export const numbers = codeTable({
  name: "number",
  format: "integer",
  codes: {
    M: { name: "Short", size: 4 },
    "0H": { name: "Long", size: 8 },
    R: { name: "Tall", size: 8 },
    N: { name: "Big", size: 12 },
    S: { name: "Large", size: 16 },
    T: { name: "Great", size: 20 },
    "0A": { name: "Huge", size: 24 },
    U: { name: "Vast", size: 24 },
  },
});

export const dates = codeTable({
  name: "date",
  format: "datetime",
  codes: {
    "1AAG": { name: "DateTime", size: 36 },
  },
});

export const tags = codeTable({
  name: "tag",
  format: "text",
  codes: {
    "0J": { name: "Tag1", size: 4, soft: { pad: 1, text: 1 } },
    "0K": { name: "Tag2", size: 4, soft: { text: 2 } },
    X: { name: "Tag3", size: 4, soft: { text: 3 } },
    "1AAF": { name: "Tag4", size: 8, soft: { text: 4 } },
    "0L": { name: "Tag5", size: 8, soft: { pad: 1, text: 5 } },
    "0M": { name: "Tag6", size: 8, soft: { text: 6 } },
    Y: { name: "Tag7", size: 8, soft: { text: 7 } },
    "1AAN": { name: "Tag8", size: 12, soft: { text: 8 } },
    "0N": { name: "Tag9", size: 12, soft: { pad: 1, text: 9 } },
    "0O": { name: "Tag10", size: 12, soft: { text: 10 } },
    Z: { name: "Tag11", size: 12, soft: { text: 11 } },
  },
});

export const paths = codeTable({
  name: "path",
  format: "text",
  codes: {
    "4A": { name: "StrB64_L0", soft: { size: 2 }, text: "base64" },
    "5A": { name: "StrB64_L1", lead: 1, soft: { size: 2 }, text: "base64" },
    "6A": { name: "StrB64_L2", lead: 2, soft: { size: 2 }, text: "base64" },
    "7AAA": { name: "StrB64_Big_L0", soft: { size: 4 }, text: "base64" },
    "8AAA": { name: "StrB64_Big_L1", lead: 1, soft: { size: 4 }, text: "base64" },
    "9AAA": { name: "StrB64_Big_L2", lead: 2, soft: { size: 4 }, text: "base64" },
    "4B": { name: "Bytes_L0", soft: { size: 2 }, text: "utf8" },
    "5B": { name: "Bytes_L1", lead: 1, soft: { size: 2 }, text: "utf8" },
    "6B": { name: "Bytes_L2", lead: 2, soft: { size: 2 }, text: "utf8" },
    "7AAB": { name: "Bytes_Big_L0", soft: { size: 4 }, text: "utf8" },
    "8AAB": { name: "Bytes_Big_L1", lead: 1, soft: { size: 4 }, text: "utf8" },
    "9AAB": { name: "Bytes_Big_L2", lead: 2, soft: { size: 4 }, text: "utf8" },
  },
});

/** Codes that nothing reads yet */
export const others = codeTable({
  name: "other",
  format: "bytes",
  codes: {
    C: { name: "X25519", size: 44 },
    L: { name: "X448", size: 76 },
    O: { name: "X25519_Private", size: 44 },
    P: { name: "X25519_Cipher_Seed", size: 124 },
    V: { name: "Label1", size: 4, lead: 1 },
    W: { name: "Label2", size: 4 },
    "0P": { name: "GramHeadNeck", size: 32, soft: { head: 22 } },
    "0Q": { name: "GramHead", size: 28, soft: { head: 22 } },
    "0R": { name: "GramHeadAIDNeck", size: 76, soft: { head: 22 } },
    "0S": { name: "GramHeadAID", size: 72, soft: { head: 22 } },
    "1AAH": { name: "X25519_Cipher_Salt", size: 100 },
    "1AAK": { name: "Null", size: 4 },
    "1AAL": { name: "No", size: 4 },
    "1AAM": { name: "Yes", size: 4 },
    "1AAO": { name: "Escape", size: 4 },
    "1AAP": { name: "Empty", size: 4 },
    "4C": { name: "X25519_Cipher_L0", soft: { size: 2 } },
    "5C": { name: "X25519_Cipher_L1", lead: 1, soft: { size: 2 } },
    "6C": { name: "X25519_Cipher_L2", lead: 2, soft: { size: 2 } },
    "7AAC": { name: "X25519_Cipher_Big_L0", soft: { size: 4 } },
    "8AAC": { name: "X25519_Cipher_Big_L1", lead: 1, soft: { size: 4 } },
    "9AAC": { name: "X25519_Cipher_Big_L2", lead: 2, soft: { size: 4 } },
    "4D": { name: "X25519_Cipher_QB64_L0", soft: { size: 2 } },
    "5D": { name: "X25519_Cipher_QB64_L1", lead: 1, soft: { size: 2 } },
    "6D": { name: "X25519_Cipher_QB64_L2", lead: 2, soft: { size: 2 } },
    "7AAD": { name: "X25519_Cipher_QB64_Big_L0", soft: { size: 4 } },
    "8AAD": { name: "X25519_Cipher_QB64_Big_L1", lead: 1, soft: { size: 4 } },
    "9AAD": { name: "X25519_Cipher_QB64_Big_L2", lead: 2, soft: { size: 4 } },
    "4E": { name: "X25519_Cipher_QB2_L0", soft: { size: 2 } },
    "5E": { name: "X25519_Cipher_QB2_L1", lead: 1, soft: { size: 2 } },
    "6E": { name: "X25519_Cipher_QB2_L2", lead: 2, soft: { size: 2 } },
    "7AAE": { name: "X25519_Cipher_QB2_Big_L0", soft: { size: 4 } },
    "8AAE": { name: "X25519_Cipher_QB2_Big_L1", lead: 1, soft: { size: 4 } },
    "9AAE": { name: "X25519_Cipher_QB2_Big_L2", lead: 2, soft: { size: 4 } },
    "4F": { name: "HPKEBase_Cipher_L0", soft: { size: 2 } },
    "5F": { name: "HPKEBase_Cipher_L1", lead: 1, soft: { size: 2 } },
    "6F": { name: "HPKEBase_Cipher_L2", lead: 2, soft: { size: 2 } },
    "7AAF": { name: "HPKEBase_Cipher_Big_L0", soft: { size: 4 } },
    "8AAF": { name: "HPKEBase_Cipher_Big_L1", lead: 1, soft: { size: 4 } },
    "9AAF": { name: "HPKEBase_Cipher_Big_L2", lead: 2, soft: { size: 4 } },
    "4H": { name: "Decimal_L0", soft: { size: 2 } },
    "5H": { name: "Decimal_L1", lead: 1, soft: { size: 2 } },
    "6H": { name: "Decimal_L2", lead: 2, soft: { size: 2 } },
    "7AAH": { name: "Decimal_Big_L0", soft: { size: 4 } },
    "8AAH": { name: "Decimal_Big_L1", lead: 1, soft: { size: 4 } },
    "9AAH": { name: "Decimal_Big_L2", lead: 2, soft: { size: 4 } },
  },
});
