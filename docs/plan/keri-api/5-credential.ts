// Issue, grant and revoke a credential.

import {
  createCredential,
  createRegistry,
  encode,
  generateKeyPair,
  incept,
  issue,
  type KeyEventLog,
  type PendingEvent,
  type Signer,
  verify,
} from "keri";
import { grant } from "keri/ipex";

declare const holder: string;
declare const schema: string;
declare function send(recipient: string, stream: Uint8Array): Promise<void>;

const key = generateKeyPair();
const next = generateKeyPair();

let issuer = sign(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }), key);

// A registry is a log of its own. The issuer only anchors its seal.
const creating = createRegistry({ issuer: issuer.identifier });
issuer = sign(issuer.interact({ anchors: [creating.seal] }), key);
const registry = creating.addAnchor(issuer).commit();

// A credential is a document, and its issuance is a log of its own
const credential = createCredential({
  registry,
  schema,
  issuee: holder,
  claims: { LEI: "5493001KJTIIGC8Y1R17" },
});
const issuing = issue(credential);
issuer = sign(issuer.interact({ anchors: [issuing.seal] }), key);
const issuance = issuing.addAnchor(issuer).commit();

// Send it to the holder, with everything that proves it
const message = issuer.exchange(grant({ issuance, recipient: holder }));
const signed = message.addSignature(key.sign(message.raw)).commit();
await send(holder, encode([issuer, registry, signed]));

const stored = encode([issuer, registry, issuance]);

// Revoke it, a year later and in another process
const { logs, issuances } = await verify([stored]);
const loadedIssuer = logs.get(issuer.identifier);
const loadedIssuance = issuances.get(credential.said);
if (!loadedIssuer || !loadedIssuance) {
  throw new Error("The stored credential does not verify");
}

const revoking = loadedIssuance.revoke();
const laterIssuer = sign(loadedIssuer.interact({ anchors: [revoking.seal] }), key);
const revoked = revoking.addAnchor(laterIssuer).commit();
// revoked.status is "revoked"

await send(holder, encode([laterIssuer, registry, revoked]));

/** For one key in memory and no witnesses. Goes in the README, not in the library. */
function sign(event: PendingEvent, signer: Signer): KeyEventLog {
  return event.addSignature(signer.sign(event.raw)).commit();
}
