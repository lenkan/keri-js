/**
 * IPEX: exchanges with fixed routes and contents. Each function makes the arguments of `exchange` on
 * the log of the sender, so that it is signed like any other.
 */
import type { ExchangeArgs, Issuance } from "../main.ts";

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
