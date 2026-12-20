import {
  encodeEvent,
  type IssueEventBody,
  KERI_VERSION_STRINGS,
  type RegistryMessage,
  type RevokeEventBody,
  registryMessage,
  timestamp,
} from "../events/main.ts";

export type { IssueEventBody, RevokeEventBody };

export interface IssueEventArgs {
  /**
   * Credential SAID
   */
  i: string;

  /**
   * Registry SAID
   */
  ri: string;
  dt?: Date | string;
}

export interface RevokeEventArgs {
  /**
   * Credential SAID
   */
  i: string;

  /**
   * Registry SAID
   */
  ri: string;

  /**
   * Issuance event SAID
   */
  p: string;
  dt?: Date | string;
}

export function issue(args: IssueEventArgs): RegistryMessage<IssueEventBody> {
  const body = encodeEvent<IssueEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "iss",
    d: "",
    i: args.i,
    s: "0",
    ri: args.ri,
    dt: timestamp(args.dt),
  });

  return registryMessage(body);
}

export function revoke(args: RevokeEventArgs): RegistryMessage<RevokeEventBody> {
  const body = encodeEvent<RevokeEventBody>({
    v: KERI_VERSION_STRINGS[1],
    t: "rev",
    d: "",
    i: args.i,
    s: "1",
    ri: args.ri,
    p: args.p,
    dt: timestamp(args.dt),
  });

  return registryMessage(body);
}
