import type { TimelineEvent } from "./timeline.ts";

/** One column of the timeline for each. A delegator comes before its delegates. */
export const IDENTIFIERS = [
  { id: "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2", name: "Root" },
  { id: "EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS", name: "External" },
  { id: "EFcrtYzHx11TElxDmEDx355zm7nJhbmdcIluw7UMbUIL", name: "Internal" },
];

export function describeEvent({ id, type, sequence }: TimelineEvent): string {
  const name = IDENTIFIERS.find((identifier) => identifier.id === id)?.name ?? id;
  return `${name}, ${type} ${sequence}`;
}
