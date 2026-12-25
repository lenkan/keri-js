import {
  createCredential,
  createRegistry,
  digest,
  type Issuance,
  issue,
  type KeyEventLog,
  type PendingEvent,
  type PendingTransaction,
  type Registry,
  revoke,
} from "keri";
import type { ReceiptFailure, Receiptor } from "keri/witness";
import { collectReceipts, createIdentifier, createKeys, type Keys, rotate, rotateKeys } from "./identifier.ts";

/** Stands in for the SAID of a JSON schema */
export const SCHEMA = digest("A badge with a name and a role");

/** Acme. It does one thing at a time: while `pending` is there it waits for receipts. */
export interface Issuer {
  readonly keys: Keys;
  readonly log: KeyEventLog | null;
  readonly pending: PendingEvent | null;
  readonly failures: readonly ReceiptFailure[];
  readonly registry: Registry | null;
  readonly issuance: Issuance | null;
  /** What becomes of the registry or the issuance when `pending`, which anchors it, is committed */
  readonly anchoring: { registry: PendingTransaction<Registry> } | { issuance: PendingTransaction<Issuance> } | null;
}

export function createIssuer(witnesses: readonly string[]): Issuer {
  const keys = createKeys();
  const pending = createIdentifier(keys, witnesses);

  return { keys, log: null, pending, failures: [], registry: null, issuance: null, anchoring: null };
}

export function rotateIssuer(issuer: Issuer): Issuer {
  const keys = rotateKeys(issuer.keys);
  return { ...issuer, keys, pending: rotate(readLog(issuer), keys) };
}

export function openRegistry(issuer: Issuer): Issuer {
  const log = readLog(issuer);
  const registry = createRegistry(log);

  const pending = log.interact([registry.seal]).sign(issuer.keys.current);
  return { ...issuer, pending, anchoring: { registry } };
}

export function issueBadge(issuer: Issuer, holder: string, claims: Record<string, unknown>): Issuer {
  if (!issuer.registry) {
    throw new Error("There is no registry");
  }

  const credential = createCredential({ registry: issuer.registry, schema: SCHEMA, issuee: holder, claims });
  const issuance = issue(credential);

  const pending = readLog(issuer).interact([issuance.seal]).sign(issuer.keys.current);
  return { ...issuer, pending, anchoring: { issuance } };
}

export function revokeBadge(issuer: Issuer): Issuer {
  if (!issuer.issuance) {
    throw new Error("There is no badge");
  }

  const issuance = revoke(issuer.issuance);

  const pending = readLog(issuer).interact([issuance.seal]).sign(issuer.keys.current);
  return { ...issuer, pending, anchoring: { issuance } };
}

/** Asks the witnesses for receipts, and commits when there are enough. Otherwise it can be called again. */
export async function settle(issuer: Issuer, receiptor: Receiptor): Promise<Issuer> {
  if (!issuer.pending) {
    return issuer;
  }

  const { event, failures } = await collectReceipts(issuer.pending, receiptor);
  if (!event.complete) {
    return { ...issuer, pending: event, failures };
  }

  const log = event.commit();
  const settled = { ...issuer, log, pending: null, failures, anchoring: null };
  const { anchoring } = issuer;
  if (anchoring && "registry" in anchoring) {
    return { ...settled, registry: anchoring.registry.anchor(log).commit() };
  }
  if (anchoring) {
    return { ...settled, issuance: anchoring.issuance.anchor(log).commit() };
  }
  return settled;
}

function readLog({ log, pending }: Issuer): KeyEventLog {
  if (!log || pending) {
    throw new Error("The last event is not committed");
  }
  return log;
}
