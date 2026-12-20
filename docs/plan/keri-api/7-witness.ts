// The witness, using only `keri`, with logs in v2. Left out: HTTP routes, SSE, logging and retention.

import {
  createReceipt,
  ed25519Signer,
  encode,
  incept,
  type KeyEventLog,
  type KeyEventMessage,
  type PendingEvent,
  type PendingMessage,
  parse,
  propose,
  type ReceiptMessage,
  type RoutedMessage,
  type SignedMessage,
  verify,
  verifyMessage,
} from "keri";

declare const seed: Uint8Array;
declare const url: string;
declare const provisioned: Date;
declare const topics: ReadonlySet<string>;

declare const store: {
  /** The log of an identifier, as everything added to it, in order. Empty when there is nothing. */
  read(identifier: string): Promise<Uint8Array>;
  /** Adds to the end, unless it is already there. Nothing is replaced, so nothing can be lost. */
  add(identifier: string, stream: Uint8Array): Promise<void>;
  /** Atomic. The first digest for a sequence number is kept, and is what every call returns. */
  claim(identifier: string, sequence: number, digest: string): Promise<string>;
  getRole(identifier: string): Promise<{ timestamp: Date; stream: Uint8Array } | null>;
  setRole(identifier: string, timestamp: Date, stream: Uint8Array): Promise<void>;
  deposit(identifier: string, topic: string, stream: Uint8Array): Promise<void>;
  mailbox(identifier: string, topic: string, from: number): Promise<Uint8Array[]>;
};

/**
 * A witness sees an event before the other witnesses have receipted it, and before a delegator has
 * anchored it. So what it holds is often still pending, and it never commits anything.
 *
 * Loaded for each request, so any number of workers can share the store.
 */
async function load(identifier: string): Promise<PendingEvent | KeyEventLog | undefined> {
  const { pending, logs } = await verify([await store.read(identifier)]);
  return pending.get(identifier) ?? logs.get(identifier);
}

/** Undefined when it is not one of the identifiers we are a witness for */
async function loadMine(identifier: string | null): Promise<PendingEvent | KeyEventLog | undefined> {
  const log = identifier === null ? undefined : await load(identifier);
  return log?.state.witnesses.includes(me.identifier) ? log : undefined;
}

// ---- Its own identifier

const key = ed25519Signer(seed, { nonTransferable: true });
const inception = incept({ version: 2, keys: [key.publicKey], next: [] });
const me = inception.addSignature(key.sign(inception.raw)).commit();

const location = sign(
  me.reply({
    route: "/loc/scheme",
    data: { eid: me.identifier, scheme: new URL(url).protocol.replace(":", ""), url },
    timestamp: provisioned,
  }),
);

const controllerRole = sign(
  me.reply({
    route: "/end/role/add",
    data: { cid: me.identifier, role: "controller", eid: me.identifier },
    timestamp: provisioned,
  }),
);

function sign(message: PendingMessage): SignedMessage {
  return message.addSignature(key.sign(message.raw)).commit();
}

// ---- POST /receipts

export async function receipt(message: KeyEventMessage): Promise<ReceiptMessage> {
  // Throws on an invalid signature, and on an event that does not follow the one we have seen.
  const event = propose(message, await load(message.identifier));

  if (event.missing.signatures.length > 0) {
    throw new Error("Not signed by enough keys");
  }

  if (!event.state.witnesses.includes(me.identifier)) {
    throw new Error("Not a witness of this identifier");
  }

  // Another worker can have loaded the same log, and be about to receipt a different event.
  const { identifier, sequence, digest } = event.seal;
  if ((await store.claim(identifier, sequence, digest)) !== digest) {
    throw new Error("Another event is already receipted at this sequence number");
  }

  const receipt = createReceipt(event, key.sign(event.raw));
  await store.add(identifier, encode([event.addReceipt(receipt).message]));

  return receipt;
}

// ---- POST /

export async function handle(stream: Uint8Array): Promise<Uint8Array[]> {
  const answers: Uint8Array[] = [];

  for await (const message of parse(stream)) {
    if (message.kind === "receipt") {
      await addReceipt(message);
    } else if (message.kind === "exchange" && message.route === "/fwd") {
      await forward(message);
    } else if (message.kind === "query" && message.route === "mbx") {
      answers.push(...(await readMailbox(message)));
    } else if (message.kind === "reply" && message.route === "/end/role/add") {
      await addRole(message);
    }
  }

  return answers;
}

async function addReceipt(message: ReceiptMessage): Promise<void> {
  const log = await loadMine(message.identifier);
  if (!log) {
    return;
  }

  log.addReceipt(message); // Throws on a signature that is forged, or not from a witness of that event
  await store.add(message.identifier, encode([message]));
}

/** The sender is often unknown to us, so it is the recipient that has to be one of ours. */
async function forward(message: RoutedMessage): Promise<void> {
  const { pre, topic } = message.query;
  const letter = message.embeds.evt;

  if (typeof pre !== "string" || typeof topic !== "string" || !letter || !topics.has(topic)) {
    return;
  }

  if (await loadMine(pre)) {
    await store.deposit(pre, topic, encode([letter]));
  }
}

/** Only ever the mailbox of whoever signed */
async function readMailbox(message: RoutedMessage): Promise<Uint8Array[]> {
  const log = await loadMine(message.sender);
  if (!log) {
    return [];
  }

  const { sender, query } = verifyMessage(message, log);
  const wanted = Object.entries(query.topics as Record<string, number>);
  return (await Promise.all(wanted.map(([topic, from]) => store.mailbox(sender, topic, from)))).flat();
}

async function addRole(message: RoutedMessage): Promise<void> {
  const log = await loadMine(message.sender);
  if (!log) {
    return;
  }

  const reply = verifyMessage(message, log);
  const { cid, eid, role } = reply.data;
  const current = await store.getRole(reply.sender);
  const isNewer = current === null || current.timestamp < reply.timestamp;

  if (cid === reply.sender && eid === me.identifier && role === "mailbox" && isNewer) {
    await store.setRole(reply.sender, reply.timestamp, encode([reply]));
  }
}

// ---- GET /oobi

export async function introduce(identifier: string): Promise<Uint8Array[]> {
  if (identifier === me.identifier) {
    return [encode([me, location, controllerRole])];
  }

  const log = await load(identifier);
  if (!log) {
    return [];
  }

  const role = await store.getRole(identifier);
  return role ? [encode([log, location]), role.stream] : [encode([log])];
}
