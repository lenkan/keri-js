import { generateKeyPair, incept, type KeyEventLog, type KeyPair, type PendingEvent } from "keri";
import type { ReceiptFailure, Receiptor } from "keri/witness";

export interface Keys {
  readonly current: KeyPair;
  /** Only its digest is published, until a rotation */
  readonly next: KeyPair;
}

export function createKeys(): Keys {
  return { current: generateKeyPair(), next: generateKeyPair() };
}

export function rotateKeys({ next }: Keys): Keys {
  return { current: next, next: generateKeyPair() };
}

export function createIdentifier(keys: Keys, witnesses: readonly string[]): PendingEvent {
  const inception = incept({
    keys: [keys.current.publicKey],
    next: [keys.next.publicKeyDigest],
    witnesses,
    witnessThreshold: 2,
  });

  return inception.sign(keys.current);
}

export function rotate(log: KeyEventLog, keys: Keys): PendingEvent {
  const rotation = log.rotate({
    keys: [keys.current.publicKey],
    next: [keys.next.publicKeyDigest],
  });

  return rotation.sign(keys.current);
}

export async function collectReceipts(
  event: PendingEvent,
  receiptor: Receiptor,
): Promise<{ event: PendingEvent; failures: readonly ReceiptFailure[] }> {
  const { receipts, failures } = await receiptor.collect(event);

  let receipted = event;
  for (const receipt of receipts) {
    receipted = receipted.receipt(receipt);
  }

  return { event: receipted, failures };
}

export interface Person {
  readonly keys: Keys;
  readonly log: KeyEventLog;
}

/** Without witnesses, so nobody else vouches for the identifier */
export function createPerson(): Person {
  const keys = createKeys();
  const log = incept({ keys: [keys.current.publicKey], next: [keys.next.publicKeyDigest] })
    .sign(keys.current)
    .commit();

  return { keys, log };
}
