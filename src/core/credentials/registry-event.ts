import {
  encodeEvent,
  KERI_VERSION_STRINGS,
  type RegistryInceptEventBody,
  type RegistryMessage,
  randomNonce,
  registryMessage,
} from "../messages/main.ts";

export function createRegistryInception(args: {
  issuer: string;
  nonce?: string;
}): RegistryMessage<RegistryInceptEventBody> {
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
