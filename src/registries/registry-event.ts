import {
  encodeEvent,
  KERI_VERSION_STRINGS,
  type RegistryInceptEventBody,
  type RegistryMessage,
  randomNonce,
  registryMessage,
} from "../events/main.ts";

export type { RegistryInceptEventBody };

export interface RegistryInceptEventArgs {
  ii: string;
  n?: string;
}

export function incept(args: RegistryInceptEventArgs): RegistryMessage<RegistryInceptEventBody> {
  const body = encodeEvent<RegistryInceptEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "vcp",
    d: "",
    i: "",
    ii: args.ii,
    s: "0",
    c: ["NB"],
    bt: "0",
    b: [],
    n: args.n ?? randomNonce(),
  });

  return registryMessage(body);
}
