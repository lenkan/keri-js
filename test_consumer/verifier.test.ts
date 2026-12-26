// A verifier that receives a grant, uses what it knows, and stores the result. One process, which holds
// everything in memory.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  createRegistry,
  type Encodable,
  encode,
  generateKeyPair,
  Identifier,
  Issuance,
  incept,
  issue,
  type KeyPair,
  Registry,
  SignedMessage,
  type Verification,
  verify,
} from "keri";
import { admit, grant, readAdmit, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const [issuerKey, holderKey, verifierKey, next] = Array.from({ length: 4 }, () => generateKeyPair());

function createIdentifier(key: KeyPair): Identifier {
  return Identifier.from(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }).sign(key));
}

class Verifier {
  readonly id = createIdentifier(verifierKey).id;
  readonly stored = new Map<string, Uint8Array>();
  #known: Verification;

  constructor(known: Verification) {
    this.#known = known;
  }

  /** What the verifier answers: the claims, or why not */
  async present(stream: Uint8Array): Promise<Record<string, unknown> | string> {
    // With what it knows, since the sender can leave out a revocation
    const result = await verify([this.#known, stream]);

    const message = result.messages.find(({ route }) => route === "/ipex/grant");
    const presented = message && readGrant(message);
    const issuance = presented && result.issuances.get(presented.credentialSaid);
    if (!message || !presented || !issuance) {
      return result.problems.map(({ kind, subject, detail }) => `${kind} ${subject}: ${detail}`).join("\n");
    }

    // Otherwise whoever the holder presented it to could pass the presentation on
    if (presented.recipient !== this.id) {
      return "The presentation is to someone else";
    }

    // A presentation is made now, so with the keys the holder has now. Keys that were rotated away may be stolen.
    if (!message.current) {
      return "The presentation is signed with keys that the holder has rotated away";
    }

    // Before anything is kept. Otherwise anyone can fill the memory with identifiers of their own.
    const { credential, status } = issuance;
    if (!this.#known.identifiers.has(credential.issuer)) {
      return "The issuer is not trusted";
    }

    for (const id of result.changed) {
      // A pending event has the log before it
      const identifier = result.pending.get(id) ?? result.identifiers.get(id);
      const item = identifier ?? result.registries.get(id) ?? result.issuances.get(id);
      if (item) {
        this.stored.set(id, encode([item]));
      }
    }
    this.#known = result;

    if (status !== "issued" || credential.issuee !== presented.sender || credential.schema !== SCHEMA) {
      return "The credential does not give access";
    }
    return credential.claims;
  }
}

/** The issuer, a registry and a credential issued to the holder */
function issued(holder: Identifier) {
  let issuer = createIdentifier(issuerKey);
  const creating = createRegistry(issuer);
  issuer = Identifier.from(issuer.interact([creating.seal]).sign(issuerKey));
  const registry = Registry.from(creating.anchor(issuer));

  const issuing = issue({ registry, schema: SCHEMA, issuee: holder.id, claims: { LEI: "1" } });
  issuer = Identifier.from(issuer.interact([issuing.seal]).sign(issuerKey));
  return { issuer, registry, issuance: Issuance.from(issuing.anchor(issuer)) };
}

function revokeIssuance(issuer: Identifier, issuance: Issuance): { issuer: Identifier; issuance: Issuance } {
  const revoking = issuance.revoke();
  const anchoring = Identifier.from(issuer.interact([revoking.seal]).sign(issuerKey));
  return { issuer: anchoring, issuance: Issuance.from(revoking.anchor(anchoring)) };
}

/** The holder presents the credential to the verifier */
function present(holder: Identifier, issuance: Issuance, recipient: string): Encodable[] {
  return [holder, SignedMessage.from(holder.exchange(grant({ issuance, recipient })).sign(holderKey))];
}

async function trusting(issuer: Identifier, registry: Registry): Promise<Verifier> {
  return new Verifier(await verify([encode([issuer, registry])]));
}

describe("verifier", () => {
  test("should give access to the holder of a credential, and store what it learned", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);

    const answer = await verifier.present(encode(present(holder, issuance, verifier.id)));

    assert.deepEqual(answer, { LEI: "1" });
    assert.deepEqual([...verifier.stored.keys()], [holder.id, issuance.credential.said]);
  });

  test("should refuse a credential that it knows is revoked, when the holder leaves out the revocation", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const revoked = revokeIssuance(issuer, issuance);
    const verifier = new Verifier(await verify([encode([revoked.issuer, registry, revoked.issuance])]));

    const answer = await verifier.present(encode(present(holder, issuance, verifier.id)));

    assert.equal(answer, "The credential does not give access");
  });

  test("should refuse a credential from an issuer that it does not trust", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = new Verifier(await verify([]));

    const answer = await verifier.present(encode([issuer, registry, ...present(holder, issuance, verifier.id)]));

    assert.equal(answer, "The issuer is not trusted");
    assert.equal(verifier.stored.size, 0);
  });

  test("should refuse a credential that is presented by someone else", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);
    const thiefKey = generateKeyPair();
    const thief = createIdentifier(thiefKey);
    const message = thief.exchange(grant({ issuance, recipient: verifier.id }));
    const stolen = encode([thief, SignedMessage.from(message.sign(thiefKey))]);

    const answer = await verifier.present(stolen);

    assert.equal(answer, "The credential does not give access");
  });

  test("should refuse a presentation that was made to someone else", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);

    const answer = await verifier.present(encode(present(holder, issuance, HOLDER)));

    assert.equal(answer, "The presentation is to someone else");
  });

  test("should refuse a presentation signed with keys that the holder has rotated away", async () => {
    let holder = createIdentifier(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);
    const [, signed] = present(holder, issuance, verifier.id);
    holder = Identifier.from(holder.rotate({ keys: [next.publicKey], next: [verifierKey.publicKeyDigest] }).sign(next));

    const answer = await verifier.present(encode([holder, signed]));

    assert.equal(answer, "The presentation is signed with keys that the holder has rotated away");
  });

  test("should give no issuance for a grant whose credential is not verified", async () => {
    const holder = createIdentifier(holderKey);
    const { issuance } = issued(holder);

    const result = await verify([encode(present(holder, issuance, HOLDER))]);

    assert.equal(readGrant(result.messages[0])?.credentialSaid, issuance.credential.said);
    assert.equal(result.issuances.size, 0);
  });

  test("should admit a grant, as KERIpy does", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, issuance } = issued(holder);
    const message = issuer.exchange(grant({ issuance, recipient: holder.id }));
    const signed = SignedMessage.from(message.sign(issuerKey));

    const admitting = holder.exchange(admit(signed.said));

    const { r, p, rp, a } = admitting.message.body as Record<string, unknown>;
    assert.deepEqual({ r, p, rp, a }, { r: "/ipex/admit", p: signed.said, rp: "", a: { m: "" } });
  });

  test("should tell the issuer which grant was admitted", async () => {
    const holder = createIdentifier(holderKey);
    const { issuer, issuance } = issued(holder);
    const granting = issuer.exchange(grant({ issuance, recipient: holder.id, note: "Your LEI" }));
    const granted = SignedMessage.from(granting.sign(issuerKey));
    const admitted = SignedMessage.from(holder.exchange(admit(granted.said, { note: "Thanks" })).sign(holderKey));

    const { messages } = await verify([encode([holder, admitted])]);

    assert.deepEqual(readAdmit(messages[0]), {
      said: admitted.said,
      sender: holder.id,
      grantSaid: granted.said,
      note: "Thanks",
    });
    assert.equal(readAdmit(granted), null);
  });
});
