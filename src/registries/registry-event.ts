import {
  DUMMY_VERSION,
  encodeEvent,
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
  const body = encodeEvent<RegistryInceptEventBody>(
    {
      v: DUMMY_VERSION,
      t: "vcp",
      d: "",
      i: "",
      ii: args.ii,
      s: "0",
      c: ["NB"],
      bt: "0",
      b: [],
      n: args.n ?? randomNonce(),
    },
    { labels: ["d", "i"] },
  );

  return registryMessage(body);
}
