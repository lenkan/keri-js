import assert from "node:assert";
import { test } from "node:test";
import {
  Credential,
  encode,
  generateKeyPair,
  KeyEvent,
  KeyEventLog,
  parse,
  Registry,
  RoutedEvent,
  sign,
  verify,
} from "keri";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";

// The credential example of the README. Keep the two the same.
test("issues, grants, verifies and revokes a credential", async () => {
  const key = generateKeyPair();
  const next = generateKeyPair();

  const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
    signers: [key],
  });
  let issuer = KeyEventLog.empty().append(icp);

  // A registry, anchored in the issuer's key event log
  const vcp = Registry.incept({ ii: issuer.state.identifier });
  const vcpAnchor = sign(KeyEvent.interact(issuer.state, { anchors: [vcp] }), { signers: [key], state: issuer.state });
  issuer = issuer.append(vcpAnchor);
  const registry = KeyEvent.attachSourceSeal(vcp, vcpAnchor);

  // The credential, and its issuance, anchored the same way
  const acdc = Credential.create({
    i: issuer.state.identifier,
    ri: vcp.body.i,
    s: SCHEMA,
    a: { i: HOLDER, dt: new Date(), LEI: "5493001KJTIIGC8Y1R17" },
  });
  const iss = Registry.issue({ i: acdc.body.d, ri: vcp.body.i });
  const issAnchor = sign(KeyEvent.interact(issuer.state, { anchors: [iss] }), { signers: [key], state: issuer.state });
  issuer = issuer.append(issAnchor);
  const issuance = KeyEvent.attachSourceSeal(iss, issAnchor);
  const credential = KeyEvent.attachSourceSeal(acdc, iss);

  // Present it
  const grant = sign(
    RoutedEvent.exchange({
      sender: issuer.state.identifier,
      recipient: HOLDER,
      route: RoutedEvent.IPEX_GRANT_ROUTE,
      anchor: { m: "", i: HOLDER },
      embeds: { acdc: credential, iss: issuance, anc: issAnchor },
    }),
    { signers: [key], state: issuer.state },
  );
  const stream = encode([...issuer.events, registry, grant]);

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
  const sender = report.identifiers[0];
  assert.ok(received && sender.state);
  assert.deepEqual(RoutedEvent.verify(received, sender.state), { ok: true });

  // Revocation
  const rev = Registry.revoke({ i: acdc.body.d, ri: vcp.body.i, p: iss.body.d });
  const revAnchor = sign(KeyEvent.interact(issuer.state, { anchors: [rev] }), { signers: [key], state: issuer.state });
  const later = await verify([stream, revAnchor, KeyEvent.attachSourceSeal(rev, revAnchor)]);
  assert.deepEqual(later.problems, []);
  assert.equal(later.credentials[0].status, "revoked");
});
