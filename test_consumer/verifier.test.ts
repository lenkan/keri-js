// Program 6 of docs/plan/keri-api: a verifier that receives a grant, uses what it knows, and stores the
// result. One process, which holds everything in memory.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  createCredential,
  createRegistry,
  type Encodable,
  encode,
  generateKeyPair,
  type Issuance,
  incept,
  issue,
  type KeyEventLog,
  type KeyPair,
  type PendingEvent,
  type Registry,
  type Verification,
  verify,
} from "keri";
import { admit, grant, readAdmit, readGrant } from "keri/ipex";

const SCHEMA = "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao";
const HOLDER = "EK6sRsUxUa4baTVYf_e2ketpucvddhhKHStYA7ho4foC";
const [issuerKey, holderKey, verifierKey, next] = Array.from({ length: 4 }, () => generateKeyPair());

function sign(event: PendingEvent, key: KeyPair): KeyEventLog {
  return event.addSignature(key.sign(event.raw)).commit();
}

function createLog(key: KeyPair): KeyEventLog {
  return sign(incept({ keys: [key.publicKey], next: [next.publicKeyDigest] }), key);
}

class Verifier {
  readonly identifier = createLog(verifierKey).identifier;
  readonly stored = new Map<string, Uint8Array>();
  #known: Verification;

  constructor(known: Verification) {
    this.#known = known;
  }

  /** What the verifier answers: the claims, or why not */
  async present(stream: Uint8Array): Promise<Record<string, unknown> | string> {
    // With what it knows, since the sender can leave out a revocation
    const result = await verify([this.#known, stream]);

    const message = result.messages.find((signed) => readGrant(signed, result)?.recipient === this.identifier);
    const presented = message && readGrant(message, result);
    const issuance = presented?.issuance;
    if (!message || !issuance) {
      return result.problems.map(({ kind, subject, detail }) => `${kind} ${subject}: ${detail}`).join("\n");
    }

    // A presentation is made now, so with the keys the holder has now. Keys that were rotated away may be stolen.
    if (!message.current) {
      return "The presentation is signed with keys that the holder has rotated away";
    }

    // Before anything is kept. Otherwise anyone can fill the memory with identifiers of their own.
    const { credential, status } = issuance;
    if (!this.#known.logs.has(credential.issuer)) {
      return "The issuer is not trusted";
    }

    for (const id of result.changed) {
      // A pending event has the log before it
      const log = result.pending.get(id) ?? result.logs.get(id);
      const item = log ?? result.registries.get(id) ?? result.issuances.get(id);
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
function issued(holder: KeyEventLog) {
  let issuer = createLog(issuerKey);
  const creating = createRegistry({ issuer });
  issuer = sign(issuer.interact({ anchors: [creating.seal] }), issuerKey);
  const registry = creating.addAnchor(issuer).commit();

  const credential = createCredential({ registry, schema: SCHEMA, issuee: holder.identifier, claims: { LEI: "1" } });
  const issuing = issue(credential);
  issuer = sign(issuer.interact({ anchors: [issuing.seal] }), issuerKey);
  return { issuer, registry, issuance: issuing.addAnchor(issuer).commit() };
}

function revoke(issuer: KeyEventLog, issuance: Issuance): { issuer: KeyEventLog; issuance: Issuance } {
  const revoking = issuance.revoke();
  const anchoring = sign(issuer.interact({ anchors: [revoking.seal] }), issuerKey);
  return { issuer: anchoring, issuance: revoking.addAnchor(anchoring).commit() };
}

/** The holder presents the credential to the verifier */
function present(holder: KeyEventLog, issuance: Issuance, recipient: string): Encodable[] {
  const message = holder.exchange(grant({ issuance, recipient }));
  return [holder, message.addSignature(holderKey.sign(message.raw)).commit()];
}

async function trusting(issuer: KeyEventLog, registry: Registry): Promise<Verifier> {
  return new Verifier(await verify([encode([issuer, registry])]));
}

describe("verifier", () => {
  test("should give access to the holder of a credential, and store what it learned", async () => {
    const holder = createLog(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);

    const answer = await verifier.present(encode(present(holder, issuance, verifier.identifier)));

    assert.deepEqual(answer, { LEI: "1" });
    assert.deepEqual([...verifier.stored.keys()], [holder.identifier, issuance.credential.said]);
  });

  test("should refuse a credential that it knows is revoked, when the holder leaves out the revocation", async () => {
    const holder = createLog(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const revoked = revoke(issuer, issuance);
    const verifier = new Verifier(await verify([encode([revoked.issuer, registry, revoked.issuance])]));

    const answer = await verifier.present(encode(present(holder, issuance, verifier.identifier)));

    assert.equal(answer, "The credential does not give access");
  });

  test("should refuse a credential from an issuer that it does not trust", async () => {
    const holder = createLog(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = new Verifier(await verify([]));

    const answer = await verifier.present(
      encode([issuer, registry, ...present(holder, issuance, verifier.identifier)]),
    );

    assert.equal(answer, "The issuer is not trusted");
    assert.equal(verifier.stored.size, 0);
  });

  test("should refuse a credential that is presented by someone else", async () => {
    const holder = createLog(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);
    const thiefKey = generateKeyPair();
    const thief = createLog(thiefKey);
    const message = thief.exchange(grant({ issuance, recipient: verifier.identifier }));
    const stolen = encode([thief, message.addSignature(thiefKey.sign(message.raw)).commit()]);

    const answer = await verifier.present(stolen);

    assert.equal(answer, "The credential does not give access");
  });

  test("should refuse a presentation signed with keys that the holder has rotated away", async () => {
    let holder = createLog(holderKey);
    const { issuer, registry, issuance } = issued(holder);
    const verifier = await trusting(issuer, registry);
    const [, signed] = present(holder, issuance, verifier.identifier);
    holder = sign(holder.rotate({ keys: [next.publicKey], next: [verifierKey.publicKeyDigest] }), next);

    const answer = await verifier.present(encode([holder, signed]));

    assert.equal(answer, "The presentation is signed with keys that the holder has rotated away");
  });

  test("should give no issuance for a grant whose credential is not verified", async () => {
    const holder = createLog(holderKey);
    const { issuance } = issued(holder);

    const result = await verify([encode(present(holder, issuance, HOLDER))]);

    const presented = readGrant(result.messages[0], result);
    assert.equal(presented?.issuance, null);
    assert.equal(presented?.credentialSaid, issuance.credential.said);
  });

  test("should admit a grant, as KERIpy does", async () => {
    const holder = createLog(holderKey);
    const { issuer, issuance } = issued(holder);
    const message = issuer.exchange(grant({ issuance, recipient: holder.identifier }));
    const signed = message.addSignature(issuerKey.sign(message.raw)).commit();

    const admitting = holder.exchange(admit({ grant: signed }));

    const { r, p, rp, a } = admitting.message.body as Record<string, unknown>;
    assert.deepEqual({ r, p, rp, a }, { r: "/ipex/admit", p: signed.said, rp: "", a: { m: "" } });
  });

  test("should tell the issuer which grant was admitted", async () => {
    const holder = createLog(holderKey);
    const { issuer, issuance } = issued(holder);
    const granting = issuer.exchange(grant({ issuance, recipient: holder.identifier, note: "Your LEI" }));
    const granted = granting.addSignature(issuerKey.sign(granting.raw)).commit();
    const admitting = holder.exchange(admit({ grant: granted, note: "Thanks" }));
    const admitted = admitting.addSignature(holderKey.sign(admitting.raw)).commit();

    const { messages } = await verify([encode([holder, admitted])]);

    assert.deepEqual(readAdmit(messages[0]), { sender: holder.identifier, grantSaid: granted.said, note: "Thanks" });
    assert.equal(readAdmit(granted), null);
  });
});
