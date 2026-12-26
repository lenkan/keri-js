/** What the events of registries and issuances share: they are not signed, and count when the issuer has anchored them. */
import {
  type KeriMessage,
  type KeyEventMessage,
  type RegistryEventBody,
  type RegistryMessage,
  signedBody,
} from "../events/main.ts";
import { attachSourceSeal, type EventSeal } from "../key-events/main.ts";
import { findAnchoring, type Identifier } from "./identifier.ts";

export interface Transaction<Result> {
  readonly issuer: string;
  readonly event: RegistryMessage;
  /** The messages of the log before this event */
  readonly before: readonly KeriMessage[];
  readonly finish: (anchoring: KeyEventMessage) => Result;
  readonly anchoring: KeyEventMessage | null;
}

export class PendingTransaction<Result> {
  readonly transaction: Transaction<Result>;

  constructor(transaction: Transaction<Result>) {
    this.transaction = transaction;
  }

  get seal(): EventSeal {
    const { i, s, d } = signedBody(this.transaction.event);
    return { kind: "event", id: i, sequence: Number.parseInt(s, 16), digest: d };
  }

  get messages(): readonly KeriMessage[] {
    const { before, event, anchoring } = this.transaction;
    return [...before, anchoring ? seal(event, anchoring) : event];
  }
}

export function anchorTransaction<Result>(transaction: Transaction<Result>, issuer: Identifier): Transaction<Result> {
  if (issuer.id !== transaction.issuer) {
    throw new Error(`The issuer is ${transaction.issuer}, not ${issuer.id}`);
  }
  return { ...transaction, anchoring: requireAnchoring(issuer, signedBody(transaction.event)) };
}

export function finish<Result>({ event, issuer, anchoring, finish }: Transaction<Result>): Result {
  if (!anchoring) {
    throw new Error(`${signedBody(event).d} needs an anchor from ${issuer}`);
  }
  return finish(anchoring);
}

export function requireAnchoring(issuer: Identifier, event: RegistryEventBody): KeyEventMessage {
  const anchoring = findAnchoring(issuer, event);
  if (!anchoring) {
    throw new Error(`${issuer.id} has not anchored ${event.d}`);
  }
  return anchoring;
}

export function seal<M extends RegistryMessage>(event: M, anchoring: KeyEventMessage): M {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchoring);
}
