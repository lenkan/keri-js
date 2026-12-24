import {
  encodeEvent,
  KERI_VERSION_STRINGS,
  type RegistryEventBody,
  type RegistryInceptEventBody,
  type RegistryMessage,
  randomNonce,
  registryMessage,
  verifyEventSaid,
} from "../events/main.ts";
import type { VerifyResult } from "../keys/main.ts";

export function incept(args: { issuer: string; nonce?: string }): RegistryMessage<RegistryInceptEventBody> {
  const body = encodeEvent<RegistryInceptEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "vcp",
    d: "",
    i: "",
    ii: args.issuer,
    s: "0",
    c: ["NB"],
    bt: "0",
    b: [],
    n: args.nonce ?? randomNonce(),
  });

  return registryMessage(body);
}

export function isTelEventType(t: unknown): boolean {
  return t === "vcp" || t === "iss" || t === "rev";
}

export function verifyRegistryEventSaid(body: RegistryEventBody): VerifyResult {
  return isTelEventType(body.t)
    ? verifyEventSaid(body)
    : { ok: false, error: `Unsupported registry event type: ${body.t}` };
}
