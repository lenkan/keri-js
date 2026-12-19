import type { Endorsement, RoutedMessage } from "../events/main.ts";
import type { KeyState } from "../key-events/main.ts";
import { collectSignatures, indexSignatures, isTransferable, type SignerInput, unique } from "../keys/main.ts";

export interface EndorseOptions extends SignerInput {
  /** The identity being spoken for. Its signing keys decide the index. */
  state: KeyState;

  /** Name the signer's latest establishment event instead of pinning sn + digest. */
  latest?: boolean;
}

/**
 * Endorse a routed message — a reply, an exchange, a query — as `state`.
 *
 * The endorsement follows from the identity, not from a choice: a transferable AID is committed to
 * the establishment event its keys came from, while a non-transferable one has no key history to
 * name and gets a bare couple. Key events are signed by their own controller instead.
 *
 * Returns a new message, with the signatures added to any already there.
 */
export function endorse<M extends RoutedMessage>(message: M, options: EndorseOptions): M {
  const { state, latest } = options;
  const signatures = collectSignatures(message, options);

  if (!isTransferable(state.identifier)) {
    if (latest) {
      throw new Error("latest is meaningless for a non-transferable identifier: it can never rotate");
    }

    if (signatures.length !== 1 || signatures[0].publicKey !== state.identifier) {
      throw new Error(`A non-transferable identifier signs only with ${state.identifier}`);
    }

    return { ...message, couples: unique([...message.couples, signatures[0]]) };
  }

  const establishment = latest ? undefined : { s: state.lastEstablishment.s, d: state.lastEstablishment.d };
  const existing = message.endorsements.find((endorsement) => endorsement.i === state.identifier);

  // A group left by an earlier establishment holds signatures indexed against keys that are no
  // longer current, so endorsing again after a rotation replaces the seal and drops them rather
  // than keeping both.
  const kept = existing && sameEstablishment(existing.establishment, establishment) ? existing.signatures : [];
  const endorsement: Endorsement = {
    i: state.identifier,
    ...(establishment && { establishment }),
    signatures: unique([...kept, ...indexSignatures(signatures, state.signingKeys)]),
  };

  // `verify` reads only the first endorsement of an identifier, so a second one would silently lose
  // signatures.
  const endorsements = existing
    ? message.endorsements.map((other) => (other === existing ? endorsement : other))
    : [...message.endorsements, endorsement];

  return { ...message, endorsements };
}

function sameEstablishment(a: Endorsement["establishment"], b: Endorsement["establishment"]): boolean {
  return a?.s === b?.s && a?.d === b?.d;
}
