import { codeTable } from "./table.ts";

export const indexedSignatures = codeTable({
  name: "indexed signature",
  format: "indexed",
  selectors: {
    "0": {
      hard: 2,
      soft: [
        { name: "index", chars: 1 },
        { name: "ondex", chars: 1 },
      ],
    },
    "2": {
      hard: 2,
      soft: [
        { name: "index", chars: 2 },
        { name: "ondex", chars: 2 },
      ],
    },
    "3": {
      hard: 2,
      soft: [
        { name: "index", chars: 3 },
        { name: "ondex", chars: 3 },
      ],
    },
    default: { hard: 1, soft: [{ name: "index", chars: 1 }] },
  },
  codes: {
    A: { name: "Ed25519_Sig", size: 88, ondex: "same" },
    B: { name: "Ed25519_Crt_Sig", size: 88, ondex: "none" },
    C: { name: "ECDSA_256k1_Sig", size: 88, ondex: "same" },
    D: { name: "ECDSA_256k1_Crt_Sig", size: 88, ondex: "none" },
    E: { name: "ECDSA_256r1_Sig", size: 88, ondex: "same" },
    F: { name: "ECDSA_256r1_Crt_Sig", size: 88, ondex: "none" },
    "0A": { name: "Ed448_Sig", size: 156, ondex: "own" },
    "0B": { name: "Ed448_Crt_Sig", size: 156, ondex: "none" },
    "2A": { name: "Ed25519_Big_Sig", size: 92, ondex: "own" },
    "2B": { name: "Ed25519_Big_Crt_Sig", size: 92, ondex: "none" },
    "2C": { name: "ECDSA_256k1_Big_Sig", size: 92, ondex: "own" },
    "2D": { name: "ECDSA_256k1_Big_Crt_Sig", size: 92, ondex: "none" },
    "2E": { name: "ECDSA_256r1_Big_Sig", size: 92, ondex: "own" },
    "2F": { name: "ECDSA_256r1_Big_Crt_Sig", size: 92, ondex: "none" },
    "3A": { name: "Ed448_Big_Sig", size: 160, ondex: "own" },
    "3B": { name: "Ed448_Big_Crt_Sig", size: 160, ondex: "none" },
  },
});
