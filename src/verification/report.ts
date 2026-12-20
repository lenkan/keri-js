import { type KeriMessage, type ParseInput, parse } from "../events/main.ts";
import type { KeyState } from "../key-events/main.ts";
import { type RegistryInceptEventBody, verifyRegistryEventSaid } from "../registries/internal.ts";
import type { CredentialVerification, VerificationContext } from "./credential-verification.ts";
import { issuerLog, newContext, verifyCredentials } from "./credential-verification.ts";
import { EventIndex } from "./event-index.ts";

export interface IdentifierVerification {
  aid: string;
  /** Null when the KEL did not verify. */
  state: KeyState | null;
  ok: boolean;
  /** Always set when `ok` is false. */
  detail?: string;
}

export interface RegistryVerification {
  registry: string;
  /** The AID named by the registry inception's `ii`, when it verified. */
  issuer: string | null;
  ok: boolean;
  /** Always set when `ok` is false. */
  detail?: string;
}

export interface VerifyReport {
  identifiers: IdentifierVerification[];
  registries: RegistryVerification[];
  credentials: CredentialVerification[];
  /** Every failure across the three, flattened — the "just tell me" path. */
  problems: string[];
}

export type VerifyInput = ParseInput | KeriMessage | readonly VerifyInput[];

function isMessage(input: VerifyInput): input is KeriMessage {
  return typeof input === "object" && !Array.isArray(input) && "kind" in input && "raw" in input;
}

async function* messagesOf(input: VerifyInput): AsyncGenerator<KeriMessage> {
  if (Array.isArray(input)) {
    for (const item of input) {
      yield* messagesOf(item);
    }
  } else if (isMessage(input)) {
    yield input;
  } else {
    yield* parse(input as ParseInput);
  }
}

/**
 * Read what `input` carries and group it.
 *
 * Separate from {@link verify} because parsing is streaming and forward-only
 * while verification needs the settled set: a stream is a bag, so a credential
 * can arrive before its issuance event and key events need sorting once they
 * have all been seen.
 */
export async function collect(input: VerifyInput): Promise<EventIndex> {
  return new EventIndex(await Array.fromAsync(messagesOf(input)));
}

/**
 * Verify everything `input` carries — key event logs, registries and credentials.
 *
 * `input` is a stream, a message, or a list of either, so what is already held can be verified
 * together with what arrives: `verify([stored, stream])`.
 *
 * Never throws on a verification failure; a message that does not check out is
 * a normal result reported through `ok`/`detail`. Context the input does not
 * carry (a delegator's KEL, a credential an edge points at) is reported the
 * same way, so a caller holding storage can pass it in and try again.
 */
export async function verify(input: VerifyInput): Promise<VerifyReport> {
  return verifyIndex(await collect(input));
}

export function verifyIndex(index: EventIndex): VerifyReport {
  // One context across all three passes: without it every issuer's KEL is
  // verified twice, once here and once inside verifyCredentials.
  const context = newContext(index);
  const identifiers = index.identifiers.map((aid) => verifyIdentifier(context, aid));
  const registries = index.registries.map((registry) => verifyRegistry(index, registry));
  const credentials = verifyCredentials(index, context);

  const problems: string[] = index.malformed.map(
    ({ body, problem }) =>
      `Malformed ${typeof body.t === "string" ? body.t : "ACDC"} message ${String(body.d)}: ${problem}`,
  );

  for (const identifier of identifiers) {
    if (!identifier.ok) {
      problems.push(`Identifier ${identifier.aid}: ${identifier.detail}`);
    }
  }

  for (const registry of registries) {
    if (!registry.ok) {
      problems.push(`Registry ${registry.registry}: ${registry.detail}`);
    }
  }

  for (const credential of credentials) {
    for (const check of credential.checks) {
      if (check.status === "failed" || check.status === "skipped") {
        problems.push(`Credential ${credential.said}: ${check.id} ${check.status} — ${check.detail}`);
      }
    }
  }

  return { identifiers, registries, credentials, problems };
}

function verifyIdentifier(context: VerificationContext, aid: string): IdentifierVerification {
  const log = issuerLog(context, aid);

  return typeof log === "string" ? { aid, state: null, ok: false, detail: log } : { aid, state: log.state, ok: true };
}

function verifyRegistry(index: EventIndex, registry: string): RegistryVerification {
  const inception = index.registryEvents(registry).find((event) => event.body.t === "vcp");

  if (!inception) {
    return { registry, issuer: null, ok: false, detail: "No registry inception event" };
  }

  const said = verifyRegistryEventSaid(inception.body);
  if (!said.ok) {
    return { registry, issuer: null, ok: false, detail: said.error };
  }

  return { registry, issuer: (inception.body as RegistryInceptEventBody).ii, ok: true };
}
