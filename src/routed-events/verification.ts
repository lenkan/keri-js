import { bodyOf, type Endorsement, type RoutedMessage, verifyEventSaid } from "../events/main.ts";
import type { KeyState } from "../key-events/main.ts";
import { verifyThreshold } from "../keys/main.ts";

export type ExchangeVerificationFailure =
  | { kind: "said-mismatch"; error: string }
  | { kind: "no-signature"; error: string }
  | { kind: "stale-establishment"; error: string }
  | { kind: "invalid-signature"; error: string };

export type ExchangeVerification = { ok: true } | ({ ok: false } & ExchangeVerificationFailure);

function verifyEndorsement(message: RoutedMessage, state: KeyState, endorsement: Endorsement): ExchangeVerification {
  const result = verifyThreshold(message.raw, {
    keys: state.signingKeys,
    threshold: state.signingThreshold,
    sigs: endorsement.signatures,
  });

  return result.ok ? { ok: true } : { ok: false, kind: "invalid-signature", error: result.error };
}

/**
 * Verify a signed routed message — an `exn`, or an `rpy` such as an `/end/role/add` a controller
 * registers with its mailbox — against a sender's key state.
 *
 * An endorsement that names an establishment event must name the state's last one — historical key
 * states are rejected rather than resolved, so a signature made before a rotation cannot be
 * replayed after it. The caller decides whether a `stale-establishment` result means "refetch the
 * KEL" or "reject".
 */
export function verify(message: RoutedMessage, state: KeyState): ExchangeVerification {
  const body = bodyOf(message);
  const said = verifyEventSaid(body, { subject: body.t });
  if (!said.ok) {
    return { ok: false, kind: "said-mismatch", error: said.error };
  }

  const endorsements = message.endorsements.filter((endorsement) => endorsement.i === state.identifier);

  const pinned = endorsements.find((endorsement) => endorsement.establishment);
  if (pinned?.establishment) {
    const establishment = state.lastEstablishment;
    const sealed = BigInt(`0x${pinned.establishment.s}`);
    const current = BigInt(`0x${establishment.s}`);

    if (sealed !== current || pinned.establishment.d !== establishment.d) {
      return {
        ok: false,
        kind: "stale-establishment",
        error: `Signature seals establishment event ${pinned.establishment.d} at sn ${sealed}, but the key state's last establishment is ${establishment.d} at sn ${current}`,
      };
    }

    return verifyEndorsement(message, state, pinned);
  }

  const last = endorsements[0];
  if (last) {
    return verifyEndorsement(message, state, last);
  }

  return { ok: false, kind: "no-signature", error: `No signature group for ${state.identifier}` };
}
