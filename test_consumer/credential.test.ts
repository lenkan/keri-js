import assert from "node:assert";
import { test } from "node:test";
import {
  createCredential,
  createRegistry,
  encode,
  generateKeyPair,
  incept,
  issue,
  type KeyEventLog,
  type PendingEvent,
  parse,
  type Signer,
  verify,
  verifyMessage,
} from "keri";
import { grant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

/** For one key in memory and no witnesses */
function sign(event: PendingEvent, signer: Signer): KeyEventLog {
  return event.addSignature(signer.sign(event.raw)).commit();
}

// Program 5 of docs/plan/keri-api, and the credential example of the README. Keep the two the same.
test("issues, grants, verifies and revokes a credential", async () => {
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
    schema: SCHEMA,
    issuee: HOLDER,
    claims: { LEI: "5493001KJTIIGC8Y1R17" },
  });
  const issuing = issue(credential);
  issuer = sign(issuer.interact({ anchors: [issuing.seal] }), key);
  const issuance = issuing.addAnchor(issuer).commit();

  // Send it to the holder, with everything that proves it
  const message = issuer.exchange(grant({ issuance, recipient: HOLDER }));
  const signed = message.addSignature(key.sign(message.raw)).commit();
  const stream = encode([...issuer.messages, ...registry.messages, ...signed.messages]);

  // The holder
  const report = await verify(stream);
  assert.deepEqual(report.problems, []);
  assert.equal(report.credentials.length, 1);

  const [verification] = report.credentials;
  assert.equal(verification.ok, true);
  assert.equal(verification.status, "issued");
  assert.equal(verification.issuee, HOLDER);
  assert.equal(verification.credential.body.d, credential.said);

  // The grant itself is signed by the issuer
  const received = (await Array.fromAsync(parse(stream))).find((message) => message.kind === "routed");
  assert.ok(received);
  assert.equal(verifyMessage(received, issuer).route, "/ipex/grant");

  // Revoke it
  const revoking = issuance.revoke();
  issuer = sign(issuer.interact({ anchors: [revoking.seal] }), key);
  const revoked = revoking.addAnchor(issuer).commit();
  assert.equal(revoked.status, "revoked");

  const later = await verify(encode([...issuer.messages, ...registry.messages, ...revoked.messages]));
  assert.deepEqual(later.problems, []);
  assert.equal(later.credentials[0].status, "revoked");
});
