// 2-of-3 signers on different machines. One of them has its key in a KMS and is async.

import { digest, encode, incept, type KeyEventLog, type KeyEventMessage, parse, propose, type Signer } from "keri";

declare const contract: Uint8Array;
declare const members: { publicKey: string; nextDigest: string }[]; // Agreed on in advance, in this order

// ---- The laptop proposes

declare const laptop: Signer;
declare function ask(member: "server" | "phone", proposal: Uint8Array): Promise<Uint8Array>;

let inception = incept({
  keys: members.map((member) => member.publicKey),
  threshold: 2,
  next: members.map((member) => member.nextDigest),
  nextThreshold: 2,
});
inception = inception.addSignature(laptop.sign(inception.raw));

const fromServer = ask("server", encode([inception.message]));
const fromPhone = ask("phone", encode([inception.message]));

// Two signatures are enough
let group = inception.merge(await readEvent(await fromServer)).commit();

const interaction = group.interact({ anchors: [{ digest: digest(contract) }] });
const signed = interaction.addSignature(laptop.sign(interaction.raw));
group = signed.merge(await readEvent(await ask("server", encode([signed.message])))).commit();

// The phone answers the next day. Its signature goes on the inception, although the log has moved on.
group = group.merge(await readEvent(await fromPhone));

// ---- The server, with its key in a KMS

declare const kms: { publicKey: string; sign(raw: Uint8Array): Promise<Uint8Array> };

/** `log` is the server's own copy, and null for the inception. */
export async function approve(proposal: Uint8Array, log: KeyEventLog | null): Promise<Uint8Array> {
  const pending = propose(await readEvent(proposal), log);

  // What am I signing?
  if (log === null) {
    const expected = members.map((member) => member.publicKey);
    if (pending.state.keys.join() !== expected.join() || pending.state.threshold !== 2) {
      throw new Error("This is not the group we agreed on");
    }
  } else if (!pending.anchors.every((anchor) => anchor.digest === digest(contract))) {
    throw new Error("This is not the contract we agreed on");
  }

  const signature = await kms.sign(pending.raw);
  return encode([pending.addSignature({ publicKey: kms.publicKey, signature }).message]);
}

async function readEvent(stream: Uint8Array): Promise<KeyEventMessage> {
  for await (const message of parse(stream)) {
    if (message.kind === "key-event") {
      return message;
    }
  }

  throw new Error("No key event in the stream");
}
