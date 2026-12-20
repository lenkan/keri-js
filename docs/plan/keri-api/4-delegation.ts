// A delegated identifier in v2. The delegator is on another machine.

import { encode, incept, type KeyEventLog, type KeyPair, type PendingEvent, type Signer, verify } from "keri";

// ---- The delegate

declare const first: KeyPair;
declare const second: KeyPair;
declare const third: KeyPair;
declare const companyIdentifier: string;
/** Sends a log to the company, and gets the log of the company back when it has approved. */
declare function requestApproval(log: Uint8Array): Promise<Uint8Array>;

let inception = incept({
  version: 2,
  keys: [first.publicKey],
  next: [second.publicKeyDigest],
  delegator: companyIdentifier,
});
inception = inception.addSignature(first.sign(inception.raw));
// inception.missing.anchor is now companyIdentifier

let team = inception.addAnchor(await getApproval(inception)).commit();

// The log knows that it is delegated, so a rotation needs approval too. It also knows that it is v2.
let rotation = team.rotate({ keys: [second.publicKey], next: [third.publicKeyDigest] });
rotation = rotation.addSignature(second.sign(rotation.raw));

team = rotation.addAnchor(await getApproval(rotation)).commit();

async function getApproval(event: PendingEvent): Promise<KeyEventLog> {
  const { logs, problems } = await verify([await requestApproval(encode([event]))]);
  const company = logs.get(companyIdentifier);
  if (!company) {
    throw new Error(`No valid log for the company: ${problems.join(", ")}`);
  }

  return company;
}

// ---- The delegator

declare const companyKey: Signer;

export async function approve(
  request: Uint8Array,
  teamIdentifier: string,
  company: KeyEventLog,
): Promise<{ company: KeyEventLog; team: KeyEventLog }> {
  // With the log of the company, so that the events it has approved before are complete
  const { pending } = await verify([company, request]);
  const event = pending.get(teamIdentifier);

  if (!event || event.missing.signatures.length > 0 || event.missing.anchor !== company.identifier) {
    throw new Error("Nothing that we can approve");
  }

  const approval = company.interact({ anchors: [event.seal] });
  const approved = approval.addSignature(companyKey.sign(approval.raw)).commit();

  return { company: approved, team: event.addAnchor(approved).commit() };
}
