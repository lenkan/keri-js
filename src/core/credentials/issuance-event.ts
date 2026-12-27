import {
  encodeEvent,
  type IssuanceEventBody,
  KERI_VERSION_STRINGS,
  type RegistryMessage,
  type RevocationEventBody,
  registryMessage,
  timestamp,
} from "../messages/main.ts";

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
