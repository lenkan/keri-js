/** The events of registries and credentials. They are not signed: the issuer anchors them in its log. */
import type { IssuanceEventBody, RegistryInceptionEventBody, RevocationEventBody } from "./body.ts";
import { encodeEvent, KERI_VERSION_STRINGS, randomNonce, timestamp } from "./encode-event.ts";
import { type RegistryMessage, registryMessage } from "./message.ts";

export interface IssuanceArgs {
  /** The SAID of the credential */
  credential: string;
  /** The identifier of the registry */
  registry: string;
  timestamp?: Date;
}

export interface RevocationArgs extends IssuanceArgs {
  /** The SAID of the issuance event */
  issuance: string;
}

export function createRegistryInception(args: {
  issuer: string;
  nonce?: string;
}): RegistryMessage<RegistryInceptionEventBody> {
  const body = encodeEvent<RegistryInceptionEventBody>({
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

export function createIssuance(args: IssuanceArgs): RegistryMessage<IssuanceEventBody> {
  const body = encodeEvent<IssuanceEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "iss",
    d: "",
    i: args.credential,
    s: "0",
    ri: args.registry,
    dt: timestamp(args.timestamp),
  });

  return registryMessage(body);
}

export function createRevocation(args: RevocationArgs): RegistryMessage<RevocationEventBody> {
  const body = encodeEvent<RevocationEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "rev",
    d: "",
    i: args.credential,
    s: "1",
    ri: args.registry,
    p: args.issuance,
    dt: timestamp(args.timestamp),
  });

  return registryMessage(body);
}
