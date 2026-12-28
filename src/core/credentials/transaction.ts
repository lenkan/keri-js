/** What the events of registries and credentials share: they are not signed, and count when the issuer has anchored them. */
import { attachSourceSeal, type EventSeal, findAnchoring, type Identifier } from "../identifiers/main.ts";
import {
  type KeriMessage,
  type KeyEventMessage,
  type RegistryEventBody,
  type RegistryMessage,
  signedBody,
} from "../messages/main.ts";

export interface Transaction<Result> {
  readonly issuer: string;
  readonly event: RegistryMessage;
  /** The messages of the log before this event */
  readonly before: readonly KeriMessage[];
  readonly finish: (anchoring: KeyEventMessage) => Result;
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
    const { before, event } = this.transaction;
    return [...before, event];
  }
}

/** Throws when the issuer has not anchored it. */
export function finish<Result>(transaction: Transaction<Result>, issuer: Identifier): Result {
  if (issuer.id !== transaction.issuer) {
    throw new Error(`The issuer is ${transaction.issuer}, not ${issuer.id}`);
  }
  return transaction.finish(requireAnchoring(issuer, signedBody(transaction.event)));
}

function requireAnchoring(issuer: Identifier, event: RegistryEventBody): KeyEventMessage {
  const anchoring = findAnchoring(issuer, event);
  if (!anchoring) {
    throw new Error(`${issuer.id} has not anchored ${event.d}`);
  }
  return anchoring;
}

export function seal<M extends RegistryMessage>(event: M, anchoring: KeyEventMessage): M {
  return attachSourceSeal({ ...event, sourceSeals: [] }, anchoring);
}
