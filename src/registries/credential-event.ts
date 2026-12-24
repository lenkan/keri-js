import {
  encodeEvent,
  type IssueEventBody,
  KERI_VERSION_STRINGS,
  type RegistryMessage,
  type RevokeEventBody,
  registryMessage,
  timestamp,
} from "../events/main.ts";

export interface IssueArgs {
  /** The SAID of the credential */
  credential: string;
  /** The identifier of the registry */
  registry: string;
  timestamp?: Date;
}

export interface RevokeArgs extends IssueArgs {
  /** The SAID of the issuance event */
  issuance: string;
}

export function issue(args: IssueArgs): RegistryMessage<IssueEventBody> {
  const body = encodeEvent<IssueEventBody>({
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

export function revoke(args: RevokeArgs): RegistryMessage<RevokeEventBody> {
  const body = encodeEvent<RevokeEventBody>({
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
