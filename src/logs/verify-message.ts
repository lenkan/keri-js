import {
  isRouted,
  type KeriMessage,
  type RoutedMessage,
  saidify,
  signedBody,
  verifyEventSaid,
} from "../events/main.ts";
import { digestCode } from "../keys/main.ts";
import { findSpeaker, type KeyEventLog, type PendingEvent } from "./key-event-log.ts";
import { pendingMessage, type SignedMessage } from "./routed-message.ts";

/**
 * Throws if it is not signed by the keys of `sender` at the establishment event that its signatures name, or at
 * the latest one when they name none. `current` says whether those keys are the latest.
 */
export function verifyMessage(message: RoutedMessage, sender: KeyEventLog | PendingEvent): SignedMessage {
  if (!isRouted(message)) {
    throw new Error(`A ${(message as KeriMessage).kind} message is not a query, a reply or an exchange`);
  }

  const named = message.endorsements.find(({ identifier }) => identifier === sender.identifier)?.establishment;
  const speaker = findSpeaker(sender, named);
  const body = signedBody(message);
  verifyEventSaid(body);

  if ("i" in body && body.i !== "" && body.i !== speaker.identifier) {
    throw new Error(`The message is from ${body.i}, not ${speaker.identifier}`);
  }

  const unsigned = { ...withSignedBodies(message), endorsements: [], nonTransferableSignatures: [] };
  const pending = pendingMessage(speaker, unsigned).merge(message);
  if (pending.missing.signatures.length > 0) {
    throw new Error(`The message is not signed by enough keys of ${speaker.identifier}`);
  }

  return pending.commit();
}

/** With every body as it is in the signed bytes, since a caller can have changed the others */
function withSignedBodies(message: RoutedMessage): RoutedMessage {
  if (message.kind !== "exchange") {
    return { ...message, body: signedBody(message) } as RoutedMessage;
  }

  const body = signedBody(message);
  const signed: Record<string, unknown> = "e" in body ? body.e : {};
  if (Object.keys(signed).length > 0 && saidify(signed, ["d"], { d: digestCode(signed.d) }).d !== signed.d) {
    throw new Error("The SAID of the embedded messages is wrong");
  }

  const embeds: Record<string, KeriMessage> = {};
  for (const [label, embed] of Object.entries(message.embeds)) {
    const embedded = signedBody(embed);
    if (JSON.stringify(embedded) !== JSON.stringify(signed[label])) {
      throw new Error(`The embedded ${label} is not the one that is signed`);
    }
    embeds[label] = { ...embed, body: embedded } as KeriMessage;
  }

  return { ...message, body, embeds };
}
