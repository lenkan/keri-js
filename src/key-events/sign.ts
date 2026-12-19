import { bodyOf, type KeyEventMessage } from "../events/main.ts";
import { collectSignatures, indexSignatures, type SignerInput, unique } from "../keys/main.ts";
import type { KeyState } from "./key-event.ts";

export interface SignKeyEventOptions extends SignerInput {
  /**
   * Required for `ixn`, whose signing keys live in the last establishment event
   * rather than in its own body.
   */
  state?: KeyState;
}

/**
 * Sign a key event as its own controller, attaching `signatures`.
 *
 * For an endorsement of anything else — a reply, an exchange, a query — see `endorse`. The two are
 * different acts: this signature is what makes the event exist, rather than a statement about a
 * message that already does.
 *
 * Returns a new message, with the signatures added to any already there.
 */
export function signKeyEvent<M extends KeyEventMessage>(event: M, options: SignKeyEventOptions): M {
  const body = bodyOf(event);
  const { state } = options;

  if (state && body.i !== state.identifier) {
    throw new Error(`Event belongs to ${body.i}, not ${state.identifier}`);
  }

  // An establishment event carries the keys it is signed with; everything else
  // is signed with whatever the last establishment left current.
  let keys: string[];
  if (body.t !== "ixn") {
    keys = body.k;
  } else if (state) {
    keys = state.signingKeys;
  } else {
    throw new Error(`Signing a ${body.t} needs the signer's key state`);
  }

  const signatures = indexSignatures(collectSignatures(event, options), keys);
  return { ...event, signatures: unique([...event.signatures, ...signatures]) };
}
