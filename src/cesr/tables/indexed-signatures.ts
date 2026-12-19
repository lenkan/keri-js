import { codeTable } from "./table.ts";

export const indexedSignatures = codeTable({
  name: "indexed signature",
  format: "indexed",
  codes: {
    A: { name: "Ed25519_Sig", size: 88, soft: { index: 1 } },
    B: { name: "Ed25519_Crt_Sig", size: 88, soft: { index: 1 }, currentOnly: true },
    C: { name: "ECDSA_256k1_Sig", size: 88, soft: { index: 1 } },
    D: { name: "ECDSA_256k1_Crt_Sig", size: 88, soft: { index: 1 }, currentOnly: true },
    E: { name: "ECDSA_256r1_Sig", size: 88, soft: { index: 1 } },
    F: { name: "ECDSA_256r1_Crt_Sig", size: 88, soft: { index: 1 }, currentOnly: true },
    "0A": { name: "Ed448_Sig", size: 156, soft: { index: 1, ondex: 1 } },
    "0B": { name: "Ed448_Crt_Sig", size: 156, soft: { index: 1, ondex: 1 }, currentOnly: true },
    "2A": { name: "Ed25519_Big_Sig", size: 92, soft: { index: 2, ondex: 2 } },
    "2B": { name: "Ed25519_Big_Crt_Sig", size: 92, soft: { index: 2, ondex: 2 }, currentOnly: true },
    "2C": { name: "ECDSA_256k1_Big_Sig", size: 92, soft: { index: 2, ondex: 2 } },
    "2D": { name: "ECDSA_256k1_Big_Crt_Sig", size: 92, soft: { index: 2, ondex: 2 }, currentOnly: true },
    "2E": { name: "ECDSA_256r1_Big_Sig", size: 92, soft: { index: 2, ondex: 2 } },
    "2F": { name: "ECDSA_256r1_Big_Crt_Sig", size: 92, soft: { index: 2, ondex: 2 }, currentOnly: true },
    "3A": { name: "Ed448_Big_Sig", size: 160, soft: { index: 3, ondex: 3 } },
    "3B": { name: "Ed448_Big_Crt_Sig", size: 160, soft: { index: 3, ondex: 3 }, currentOnly: true },
  },
});
