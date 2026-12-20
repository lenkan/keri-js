// keri/ipex: exchanges with fixed routes and contents. It needs nothing but the public API of `keri`.

import type { ExchangeArgs, Issuance, SignedMessage } from "keri";

export function grant(args: { issuance: Issuance; recipient: string; message?: string }): ExchangeArgs;
/** Like KERIpy, it names the grant and not its sender. */
export function admit(args: { grant: SignedMessage; message?: string }): ExchangeArgs;

export interface Grant {
  readonly sender: string;
  readonly recipient: string;
  readonly message: string;
  /** SAID */
  readonly credential: string;
}

/** Null when the message is not a grant */
export function readGrant(message: SignedMessage): Grant | null;

// apply, offer, agree and spurn in the same way, when someone needs them
