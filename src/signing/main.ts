/**
 * Signing a message as an identifier.
 *
 * Which signature a message takes follows from what it is, so there is one `sign`: a key event is
 * signed by its own controller, and a routed message is endorsed by the identifier speaking for it.
 * Sits above both protocols for that reason.
 */
import type { KeriMessage, KeyEventMessage, RoutedMessage } from "../events/main.ts";
import { type SignKeyEventOptions, signKeyEvent } from "../key-events/internal.ts";
import { endorse } from "../routed-events/internal.ts";

export interface SignOptions extends SignKeyEventOptions {
  /** Routed messages only: name the signer's latest establishment event instead of pinning sn + digest. */
  latest?: boolean;
}

/**
 * Returns a new message with the signatures added to any already there.
 *
 * `state` is the key state of the signer. A key event needs it unless it establishes keys, and a
 * routed message always does, since the endorsement names the establishment event it was made under.
 */
export function sign<M extends KeyEventMessage | RoutedMessage>(message: M, options: SignOptions): M {
  switch (message.kind) {
    case "key-event":
      if (options.latest) {
        throw new Error("latest only applies to a routed message");
      }
      return signKeyEvent(message, options) as M;
    case "routed":
      if (!options.state) {
        throw new Error(`Signing a ${message.body.t} needs the key state of the signer`);
      }
      return endorse(message, { ...options, state: options.state }) as M;
    default: {
      const { kind } = message as KeriMessage;
      throw new Error(
        kind === "receipt"
          ? "A receipt is signed over the event it receipts, so make it with KeyEvent.receipt()"
          : `A ${kind} message is not signed, it is anchored in a key event`,
      );
    }
  }
}
