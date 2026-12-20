/**
 * IPEX: exchanges with fixed routes and contents. Each function makes the arguments of `exchange` on
 * the log of the sender, so that it is signed like any other.
 */
import type { ExchangeArgs, Issuance, SignedMessage } from "../main.ts";

export interface Grant {
  readonly sender: string;
  readonly recipient: string;
  readonly message: string;
  /** The SAID of the credential */
  readonly credential: string;
}

/** Presents a credential, with the issuance and the event that anchors it, as KERIpy expects them. */
export function grant(args: { issuance: Issuance; recipient: string; message?: string }): ExchangeArgs {
  const { issuance, recipient } = args;
  if (issuance.status !== "issued") {
    throw new Error(`${issuance.credential.said} is ${issuance.status}`);
  }

  const [acdc, iss] = issuance.messages;
  return {
    route: "/ipex/grant",
    recipient,
    data: { m: args.message ?? "", i: recipient },
    embeds: { acdc, iss, anc: issuance.anchor },
  };
}

/** Accepts a grant. Like KERIpy, it names the grant and not its sender. */
export function admit(args: { grant: SignedMessage; message?: string }): ExchangeArgs {
  if (readGrant(args.grant) === null) {
    throw new Error(`${args.grant.said} is not a grant`);
  }
  return { route: "/ipex/admit", prior: args.grant.said, data: { m: args.message ?? "" } };
}

/** Null when the message is not a grant */
export function readGrant(message: SignedMessage): Grant | null {
  const { m, i } = message.data;
  const acdc = message.embeds.acdc;

  if (message.route !== "/ipex/grant" || typeof i !== "string" || acdc?.kind !== "credential") {
    return null;
  }

  return { sender: message.sender, recipient: i, message: typeof m === "string" ? m : "", credential: acdc.body.d };
}
