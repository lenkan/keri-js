import { type KeyEventMessage, type PendingEvent, parse, type ReceiptMessage } from "../main.ts";
import { createRequest, readRejection } from "./request.ts";

export interface ReceiptorOptions {
  fetch: (request: Request) => Promise<Response>;
  /** The URL of each witness, by its identifier */
  witnesses: Readonly<Record<string, string>>;
  /** For each request, in milliseconds. 5000 when left out. */
  timeout?: number;
}

export interface ReceiptFailure {
  readonly witness: string;
  readonly reason: string;
}

export interface CollectedReceipts {
  /** Those the event did not have. Each is valid, and from one of its witnesses. */
  readonly receipts: readonly ReceiptMessage[];
  readonly failures: readonly ReceiptFailure[];
}

export interface Receiptor {
  /**
   * Asks the witnesses that have not receipted the event, and gives each witness the receipts of the others. Does
   * not throw when a witness fails. Call it again to retry, with the receipts added to the event.
   */
  collect(event: PendingEvent): Promise<CollectedReceipts>;
}

export function createReceiptor(options: ReceiptorOptions): Receiptor {
  // Not called as `options.fetch`, since the one of a browser throws when `this` is not the window
  const { fetch, witnesses, timeout = 5000 } = options;

  async function post(witness: string, path: "/" | "/receipts", message: KeyEventMessage): Promise<Response> {
    const url = witnesses[witness];
    if (url === undefined) {
      throw new Error("There is no URL for this witness");
    }

    const request = createRequest(`${url.replace(/\/+$/, "")}${path}`, message);
    const response = await fetch(new Request(request, { signal: AbortSignal.timeout(timeout) }));
    if (!response.ok) {
      throw await readRejection(response);
    }
    return response;
  }

  async function send(witness: string, path: "/" | "/receipts", message: KeyEventMessage): Promise<void> {
    const response = await post(witness, path, message);
    await response.body?.cancel();
  }

  /** The events since the last one it receipted: all of them for a new witness, and none for one that keeps up. */
  async function catchUp(witness: string, event: PendingEvent): Promise<void> {
    const earlier = event.events.slice(0, -1);
    const start = earlier.findLastIndex(({ receipts }) => receipts.includes(witness)) + 1;

    for (const [index, { state }] of earlier.entries()) {
      if (index >= start) {
        // KERIpy puts an event aside when it is a witness of it and gets it on "/"
        await send(witness, state.witnesses.includes(witness) ? "/receipts" : "/", event.messages[index]);
      }
    }
  }

  async function receiptFrom(witness: string, event: PendingEvent): Promise<ReceiptMessage> {
    await catchUp(witness, event);

    const response = await post(witness, "/receipts", event.message);
    const messages = await Array.fromAsync(parse(response.body ?? new Uint8Array()));
    const receipt = messages.find((message) => message.kind === "receipt");
    if (!receipt) {
      throw new Error("The witness answered without a receipt");
    }
    if (!receiptedBy(event.receipt(receipt)).includes(witness)) {
      throw new Error("The witness answered with the receipt of another");
    }
    return receipt;
  }

  return {
    async collect(event) {
      const receipts: ReceiptMessage[] = [];
      const failures: ReceiptFailure[] = [];

      async function attempt(witness: string, action: () => Promise<void>): Promise<void> {
        try {
          await action();
        } catch (error) {
          failures.push({ witness, reason: error instanceof Error ? error.message : String(error) });
        }
      }

      const asked = event.state.witnesses.filter((witness) => !receiptedBy(event).includes(witness));
      await Promise.all(
        asked.map((witness) =>
          attempt(witness, async () => {
            receipts.push(await receiptFrom(witness, event));
          }),
        ),
      );

      const receipted = receipts.reduce((pending, receipt) => pending.receipt(receipt), event);
      const holders = receiptedBy(receipted);
      if (holders.length > 1) {
        await Promise.all(holders.map((witness) => attempt(witness, () => send(witness, "/", receipted.message))));
      }

      return { receipts, failures };
    },
  };
}

function receiptedBy(event: PendingEvent): readonly string[] {
  return event.events.at(-1)?.receipts ?? [];
}
