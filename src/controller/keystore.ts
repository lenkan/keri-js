import type { Signature } from "../core/main.ts";

export interface CreateKeyOptions {
  nonTransferable?: boolean;
}

export interface KeystoreSignArgs {
  publicKey: string;
  payload: Uint8Array;
}

/** Where the private keys are, such as an encrypted file, a KMS or the keychain of a phone. They never leave it. */
export interface Keystore {
  /** Makes a key, and gives the public key in CESR. The key must be stored for good before this returns. */
  create(options?: CreateKeyOptions): Promise<string>;
  /** The public key of each key it has */
  list(): Promise<readonly string[]>;
  /** Throws when it does not have the key */
  sign(args: KeystoreSignArgs): Promise<Signature["signature"]>;
}
