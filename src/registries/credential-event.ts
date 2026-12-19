import {
  DUMMY_VERSION,
  encodeEvent,
  type IssueEventBody,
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
  const body = encodeEvent<IssueEventBody>(
    {
      v: DUMMY_VERSION,
      t: "iss",
      d: "",
      i: args.i,
      s: "0",
      ri: args.ri,
      dt: timestamp(args.dt),
    },
    { labels: ["d"] },
  );

  return registryMessage(body);
}

export function revoke(args: RevokeEventArgs): RegistryMessage<RevokeEventBody> {
  const body = encodeEvent<RevokeEventBody>(
    {
      v: DUMMY_VERSION,
      t: "rev",
      d: "",
      i: args.i,
      s: "1",
      ri: args.ri,
      p: args.p,
      dt: timestamp(args.dt),
    },
    { labels: ["d"] },
  );

  return registryMessage(body);
}
