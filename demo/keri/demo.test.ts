import assert from "node:assert/strict";
import { basename } from "node:path";
import { beforeEach, describe, test } from "node:test";
import { verify } from "keri";
import { createPerson } from "./identifier.ts";
import { createIssuer, type Issuer, issueBadge, openRegistry, revokeBadge, rotateIssuer, settle } from "./issuer.ts";
import { Network } from "./network.ts";
import { askGate, type Gate, lookUp, present } from "./presentation.ts";

const alice = createPerson();
const mallory = createPerson();
const gateIdentifier = createPerson().log.identifier;

let network: Network;

function identifiers(): string[] {
  return network.witnesses.map(({ identifier }) => identifier);
}

async function issued(): Promise<Issuer> {
  let acme = await settle(createIssuer(identifiers()), network.receiptor);
  acme = await settle(openRegistry(acme), network.receiptor);
  return settle(issueBadge(acme, alice.log.identifier, { name: "Alice", role: "guest" }), network.receiptor);
}

async function createGate(acme: Issuer): Promise<Gate> {
  return { identifier: gateIdentifier, trusted: acme.log?.identifier ?? "", known: await verify([]) };
}

function presentBadge({ log, registry, issuance }: Issuer, sender = alice): string {
  if (!log || !registry || !issuance) {
    throw new Error("There is no badge");
  }
  return present({ sender, issuer: log, registry, issuance, recipient: gateIdentifier });
}

describe(basename(import.meta.url), () => {
  beforeEach(() => {
    network = new Network(["Wan", "Wil", "Wes"]);
  });

  describe("settle", () => {
    test("should commit while one of three witnesses is offline", async () => {
      network.setOnline(identifiers()[0], false);

      const acme = await settle(createIssuer(identifiers()), network.receiptor);

      assert.equal(acme.pending, null);
      assert.equal(acme.log?.events[0].receipts.length, 2);
      assert.equal(acme.failures.length, 1);
    });

    test("should wait while two are offline, and commit when one is back", async () => {
      const [wan, wil, wes] = identifiers();
      network.setOnline(wan, false);
      network.setOnline(wil, false);

      const waiting = await settle(createIssuer([wan, wil, wes]), network.receiptor);
      assert.equal(waiting.log, null);
      assert.deepEqual(waiting.pending?.missing.receipts, [wan, wil]);

      network.setOnline(wan, true);
      assert.ok((await settle(waiting, network.receiptor)).log);
    });

    test("should issue a badge after a rotation", async () => {
      const acme = await issued();
      const rotated = await settle(rotateIssuer(acme), network.receiptor);
      const again = await settle(issueBadge(rotated, alice.log.identifier, { role: "guest" }), network.receiptor);

      assert.equal(again.issuance?.status, "issued");
      assert.equal(again.log?.state.sequence, 4);
    });
  });

  describe("askGate", () => {
    test("should open for the badge of Alice", async () => {
      const acme = await issued();

      const answer = await askGate(await createGate(acme), presentBadge(acme));

      assert.deepEqual(answer, { open: true, reasons: [], claims: { name: "Alice", role: "guest" } });
    });

    test("should not open for a badge with a changed claim", async () => {
      const acme = await issued();

      const answer = await askGate(await createGate(acme), presentBadge(acme).replace('"guest"', '"admin"'));

      assert.equal(answer.open, false);
      assert.match(answer.reasons.join(), /SAID/);
    });

    test("should not open for someone who presents the badge of Alice", async () => {
      const acme = await issued();

      const answer = await askGate(await createGate(acme), presentBadge(acme, mallory));

      assert.match(answer.reasons.join(), /someone else/);
    });

    test("should not open for a revoked badge when it has asked Acme", async () => {
      const acme = await issued();
      const revoked = await settle(revokeBadge(acme), network.receiptor);
      const gate = { ...(await createGate(acme)), known: await lookUp(revoked) };

      const answer = await askGate(gate, presentBadge(acme));

      assert.deepEqual(answer.reasons, ["The badge is revoked"]);
    });

    test("should not open when Acme has not issued the badge", async () => {
      const acme = await issued();
      const gate = { ...(await createGate(acme)), trusted: mallory.log.identifier };

      const answer = await askGate(gate, presentBadge(acme));

      assert.match(answer.reasons.join(), /not a badge from Acme/);
    });
  });
});
