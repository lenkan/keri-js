/**
 * IPEX: exchanges with fixed routes and contents. `grant` and `admit` make the arguments of `exchange` on
 * the log of the sender, so that it is signed like any other. `readGrant` and `readAdmit` read them back.
 */
import type { ExchangeArgs, Issuance, SignedMessage } from "../core/main.ts";

export interface GrantArgs {
  issuance: Issuance;
  recipient: string;
  note?: string;
}

export interface AdmitOptions {
  note?: string;
}

export interface Grant {
  /** The SAID of the message, which an admit names */
  readonly said: string;
  /** Who presents the credential. Anyone can, so compare it with the issuee or the issuer. */
  readonly sender: string;
  readonly recipient: string;
  readonly note: string;
  /** Look it up in the `issuances` that `verify` gave with the message. It is not verified when it is not there. */
  readonly credentialSaid: string;
}

export interface Admit {
  /** The SAID of the message */
  readonly said: string;
  readonly sender: string;
  readonly grantSaid: string;
  readonly note: string;
}

/** Presents a credential, with the issuance and the event that anchors it, as KERIpy expects them. */
export function grant(args: GrantArgs): ExchangeArgs {
  const { issuance, recipient, note = "" } = args;
  if (issuance.status !== "issued") {
    throw new Error(`${issuance.credential.said} is ${issuance.status}`);
  }

  const [acdc, iss] = issuance.messages;
  return {
    route: "/ipex/grant",
    recipient,
    data: { m: note, i: recipient },
    embeds: { acdc, iss, anc: issuance.anchor },
  };
}

/** Accepts the grant with this SAID. Like KERIpy, it names the grant and not its sender. */
export function admit(grantSaid: string, options: AdmitOptions = {}): ExchangeArgs {
  return { route: "/ipex/admit", prior: grantSaid, data: { m: options.note ?? "" } };
}

/** Null when the message is not a grant */
export function readGrant(message: SignedMessage): Grant | null {
  const { said, sender } = message;
  const { i: recipient } = message.data;
  const { acdc } = message.embeds;

  if (message.route !== "/ipex/grant" || typeof recipient !== "string" || acdc?.kind !== "credential") {
    return null;
  }
  return { said, sender, recipient, note: readNote(message), credentialSaid: acdc.body.d };
}

/** Null when the message is not an admit */
export function readAdmit(message: SignedMessage): Admit | null {
  const { said, sender, prior } = message;

  if (message.route !== "/ipex/admit" || prior === null) {
    return null;
  }
  return { said, sender, grantSaid: prior, note: readNote(message) };
}

function readNote({ data }: SignedMessage): string {
  return typeof data.m === "string" ? data.m : "";
}
