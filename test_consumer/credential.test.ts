import assert from "node:assert";
import { test } from "node:test";
import {
  Credential,
  encode,
  generateKeyPair,
  incept,
  type KeyEventLog,
  parse,
  Registry,
  type RegistryMessage,
  verify,
  verifyMessage,
} from "keri";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, verifies and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  const inception = incept({ keys: [key.publicKey], next: [next.publicKeyDigest] });
  let issuer = inception.addSignature(key.sign(inception.raw)).commit();

  function anchor(log: KeyEventLog, message: RegistryMessage): KeyEventLog {
    const interaction = log.interact({ anchors: [Registry.seal(message)] });
    return interaction.addSignature(key.sign(interaction.raw)).commit();
  }

  // A registry, anchored in the issuer's key event log
  const vcp = Registry.incept({ ii: issuer.identifier });
  issuer = anchor(issuer, vcp);
  const registry = Registry.attachSourceSeal(vcp, issuer.messages[1]);

  // The credential, and its issuance, anchored the same way
  const acdc = Credential.create({
    i: issuer.identifier,
    ri: vcp.body.i,
    s: SCHEMA,
    a: { i: HOLDER, dt: new Date(), LEI: "5493001KJTIIGC8Y1R17" },
  });
  const iss = Registry.issue({ i: acdc.body.d, ri: vcp.body.i });
  issuer = anchor(issuer, iss);
  const issAnchor = issuer.messages[2];
  const issuance = Registry.attachSourceSeal(iss, issAnchor);
  const credential = Registry.attachSourceSeal(acdc, iss);

  // Present it
  const pending = issuer.exchange({
    route: "/ipex/grant",
    recipient: HOLDER,
    data: { m: "", i: HOLDER },
    embeds: { acdc: credential, iss: issuance, anc: issAnchor },
  });
  const grant = pending.addSignature(key.sign(pending.raw)).commit();
  const stream = encode([...issuer.messages, registry, ...grant.messages]);

  // The holder
  const report = await verify(stream);
  assert.deepEqual(report.problems, []);
  assert.equal(report.credentials.length, 1);

  const [verification] = report.credentials;
  assert.equal(verification.ok, true);
  assert.equal(verification.status, "issued");
  assert.equal(verification.issuee, HOLDER);
  assert.deepEqual(Credential.disclosedAttributes(verification.credential.body), [["LEI", "5493001KJTIIGC8Y1R17"]]);

  // The grant itself is signed by the issuer
  const messages = await Array.fromAsync(parse(stream));
  const received = messages.find((message) => message.kind === "routed");
  assert.ok(received);
  assert.equal(verifyMessage(received, issuer).sender, issuer.identifier);

  // Revocation
  const rev = Registry.revoke({ i: acdc.body.d, ri: vcp.body.i, p: iss.body.d });
  issuer = anchor(issuer, rev);
  const later = await verify([stream, issuer.messages[3], Registry.attachSourceSeal(rev, issuer.messages[3])]);
  assert.deepEqual(later.problems, []);
  assert.equal(later.credentials[0].status, "revoked");
});
