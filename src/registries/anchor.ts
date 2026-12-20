import { bodyOf, type RegistryMessage } from "../events/main.ts";
import { attachSourceSeal } from "../key-events/internal.ts";

// Until registries and issuances are logs of their own (step 4 of docs/plan/keri-api.md).

export { attachSourceSeal };

/** What a key event anchors to commit to `message` */
export function seal(message: RegistryMessage): {
  identifier: string;
  sequence: number;
  digest: string;
} {
  const { i, s, d } = bodyOf(message);
  return { identifier: i, sequence: Number.parseInt(s, 16), digest: d };
}
