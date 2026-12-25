/**
 * Authentic Chained Data Containers. An ACDC is not a `t`-typed KERI event, which is why it is told apart
 * by its version string. `logs` makes them.
 */
export {
  createCredential,
  credentialIssuee,
  credentialTimestamp,
  disclosedAttributes,
  verifyCredentialSaid,
} from "./credential.ts";
