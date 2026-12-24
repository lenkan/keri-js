/**
 * IPEX: exchanges with fixed routes and contents. `grant` and `admit` make the arguments of `exchange` on
 * the log of the sender, so that it is signed like any other. `readGrant` and `readAdmit` read them back.
 */
import type { ExchangeArgs, Issuance, SignedMessage, Verification } from "../main.ts";

export interface Grant {
  /** Who presents the credential. Anyone can, so compare it with the issuee or the issuer. */
  readonly sender: string;
  readonly recipient: string;
  readonly note: string;
  readonly credentialSaid: string;
  /** Null when the credential is not verified, and then `problems` says why */
  readonly issuance: Issuance | null;
}

export interface Admit {
  readonly sender: string;
  readonly grantSaid: string;
  readonly note: string;
}

/** Presents a credential, with the issuance and the event that anchors it, as KERIpy expects them. */
export function grant(args: { issuance: Issuance; recipient: string; note?: string }): ExchangeArgs {
  const { issuance, recipient } = args;
  if (issuance.status !== "issued") {
    throw new Error(`${issuance.credential.said} is ${issuance.status}`);
  }

  const [acdc, iss] = issuance.messages;
  return {
    route: "/ipex/grant",
    recipient,
    data: { m: args.note ?? "", i: recipient },
    embeds: { acdc, iss, anc: issuance.anchor },
  };
}

/** Accepts a grant. Like KERIpy, it names the grant and not its sender. */
export function admit(args: { grant: SignedMessage; note?: string }): ExchangeArgs {
  if (granted(args.grant) === null) {
    throw new Error(`${args.grant.said} is not a grant`);
  }
  return { route: "/ipex/admit", prior: args.grant.said, data: { m: args.note ?? "" } };
}

/** Null when the message is not a grant. The issuance is looked up in `verification`, the result it came from. */
export function readGrant(message: SignedMessage, verification: Pick<Verification, "issuances">): Grant | null {
  const grant = granted(message);
  return grant && { ...grant, issuance: verification.issuances.get(grant.credentialSaid) ?? null };
}

/** Null when the message is not an admit */
export function readAdmit(message: SignedMessage): Admit | null {
  if (message.route !== "/ipex/admit" || message.prior === null) {
    return null;
  }
  return { sender: message.sender, grantSaid: message.prior, note: readNote(message) };
}

function granted(message: SignedMessage): Omit<Grant, "issuance"> | null {
  const { i } = message.data;
  const acdc = message.embeds.acdc;

  if (message.route !== "/ipex/grant" || typeof i !== "string" || acdc?.kind !== "credential") {
    return null;
  }

  return { sender: message.sender, recipient: i, note: readNote(message), credentialSaid: acdc.body.d };
}

function readNote({ data }: SignedMessage): string {
  return typeof data.m === "string" ? data.m : "";
}
