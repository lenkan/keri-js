import { encode, type Issuance, type KeyEventLog, type Registry, type Verification, verify } from "keri";
import { grant, readGrant } from "keri/ipex";
import type { Person } from "./identifier.ts";
import { type Issuer, SCHEMA } from "./issuer.ts";

export interface PresentArgs {
  sender: Person;
  issuer: KeyEventLog;
  registry: Registry;
  issuance: Issuance;
  recipient: string;
}

/** One stream with everything that the recipient needs. It cannot say that the badge was revoked later. */
export function present(args: PresentArgs): string {
  const { sender, issuer, registry, issuance, recipient } = args;
  const message = sender.log.exchange(grant({ issuance, recipient })).sign(sender.keys.current).commit();

  return new TextDecoder().decode(encode([issuer, registry, sender.log, message]));
}

export interface Gate {
  readonly identifier: string;
  /** The identifier of the issuer whose badges open it */
  readonly trusted: string;
  /** What it has verified before */
  readonly known: Verification;
}

export interface Answer {
  readonly open: boolean;
  readonly reasons: readonly string[];
  readonly claims: Record<string, unknown> | null;
}

/** What Acme publishes, or nothing when the gate does not ask */
export function lookUp(issuer: Issuer | null): Promise<Verification> {
  const published = [issuer?.log, issuer?.registry, issuer?.issuance].filter((item) => item != null);
  return verify([encode(published)]);
}

export async function askGate(gate: Gate, stream: string): Promise<Answer> {
  const result = await verify([gate.known, stream]);

  const message = result.messages.find(({ route }) => route === "/ipex/grant");
  const presented = message && readGrant(message);
  const issuance = presented && result.issuances.get(presented.credentialSaid);
  if (!issuance) {
    return refuse(...result.problems.map(({ detail }) => detail));
  }

  const { credential, status } = issuance;
  if (credential.issuer !== gate.trusted || credential.schema !== SCHEMA) {
    return refuse("It is not a badge from Acme");
  }
  if (presented.recipient !== gate.identifier || !message.current) {
    return refuse("It is not presented to this gate, with the latest keys");
  }
  if (presented.sender !== credential.issuee) {
    return refuse("The badge belongs to someone else than who presents it");
  }
  if (status === "revoked") {
    return refuse("The badge is revoked");
  }

  return { open: true, reasons: [], claims: credential.claims };
}

function refuse(...reasons: string[]): Answer {
  return { open: false, reasons, claims: null };
}
