import { digest, type LogEvent, parse, verify } from "keri";

export interface TimelineEvent extends LogEvent {
  /** The identifier whose log it is in */
  readonly id: string;
  /** When a witness says that it got the event. Nobody signs this. */
  readonly firstSeen: string;
  /** The keys of a rotation that the event before it did not commit to */
  readonly newKeys: readonly string[];
  /** The digest of the delegator's event that anchors it */
  readonly approvedBy: string | null;
}

export interface Timeline {
  /** Only what is verified */
  readonly events: readonly TimelineEvent[];
  /** The first thing that is wrong with a log */
  readonly problem: string | null;
}

export interface Row {
  /** `2026-12-27` */
  readonly date: string;
  readonly events: readonly TimelineEvent[];
}

export async function readTimeline(stream: string): Promise<Timeline> {
  const dates = await readDates(stream);
  const { identifiers, problems } = await verify(stream);
  const approvals = new Map<string, string>();

  for (const { id, events } of identifiers.values()) {
    for (const event of events) {
      for (const anchor of event.anchors) {
        if (anchor.kind === "event" && identifiers.get(anchor.id)?.state.delegator === id) {
          approvals.set(anchor.digest, event.digest);
        }
      }
    }
  }

  const events = [...identifiers.values()].flatMap(({ id, events }) =>
    events.map((event, index) => ({
      ...event,
      id,
      firstSeen: dates.get(event.digest) ?? "",
      newKeys: event.type === "rotation" ? findNewKeys(event, events[index - 1]) : [],
      approvedBy: approvals.get(event.digest) ?? null,
    })),
  );

  return {
    events: events.sort((a, b) => a.firstSeen.localeCompare(b.firstSeen)),
    // One of a message is about the address of a witness
    problem: problems.find(({ kind }) => kind !== "message")?.detail ?? null,
  };
}

/** Changes the last character of the event's own digest, in every copy of the event */
export function changeEvent(stream: string, said: string): string {
  const changed = said.slice(0, -1) + (said.endsWith("A") ? "B" : "A");
  return stream.replaceAll(new RegExp(`("t":"[a-z]{3}","d":")${said}"`, "g"), `$1${changed}"`);
}

/** One for each day that has events, in order */
export function groupByDay(events: readonly TimelineEvent[]): Row[] {
  const days = Map.groupBy(events, ({ firstSeen }) => firstSeen.slice(0, 10));
  return [...days].map(([date, events]) => ({ date, events }));
}

/** By digest. Each witness has its own, and the first one counts. */
async function readDates(stream: string): Promise<Map<string, string>> {
  const dates = new Map<string, string>();
  for await (const message of parse(stream)) {
    if (message.kind === "key-event" && message.firstSeen) {
      const { timestamp } = message.firstSeen;
      const known = dates.get(message.body.d);
      dates.set(message.body.d, known && known < timestamp ? known : timestamp);
    }
  }
  return dates;
}

function findNewKeys(event: LogEvent, before: LogEvent): string[] {
  return event.state.keys.filter((key) => !before.state.next.includes(digest(key)));
}
