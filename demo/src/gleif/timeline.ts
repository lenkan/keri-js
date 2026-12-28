import { digest, type KeyEvent, type KeyState, parse, type Seal, verify } from "keri";

/** Plain data, since a worker sends it to the page */
export interface TimelineEvent {
  /** The identifier whose log it is in */
  readonly id: string;
  readonly said: string;
  readonly type: KeyEvent["type"];
  readonly sequence: number;
  readonly state: KeyState;
  readonly anchors: readonly Seal[];
  /** The keys that signed it */
  readonly signatures: readonly string[];
  /** The witnesses that receipted it */
  readonly receipts: readonly string[];
  /** When a witness says that it got the event. Nobody signs this. */
  readonly firstSeen: string;
  /** The keys of a rotation that the event before it did not commit to */
  readonly newKeys: readonly string[];
  /** The SAID of the delegator's event that anchors it */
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
          approvals.set(anchor.digest, event.said);
        }
      }
    }
  }

  const events = [...identifiers.values()].flatMap(({ events }) =>
    events.map((event, index) => {
      const { id, said, type, sequence, state, anchors, signatures, receipts } = event;
      return {
        id,
        said,
        type,
        sequence,
        state,
        anchors,
        signatures,
        receipts,
        firstSeen: dates.get(said) ?? "",
        newKeys: type === "rotation" ? findNewKeys(event, events[index - 1]) : [],
        approvedBy: approvals.get(said) ?? null,
      };
    }),
  );

  return {
    events: events.sort((a, b) => a.firstSeen.localeCompare(b.firstSeen)),
    // One of a message is about the address of a witness
    problem: problems.find(({ kind }) => kind !== "message")?.detail ?? null,
  };
}

/** One for each day that has events, in order */
export function groupByDay(events: readonly TimelineEvent[]): Row[] {
  const days = Map.groupBy(events, ({ firstSeen }) => firstSeen.slice(0, 10));
  return [...days].map(([date, events]) => ({ date, events }));
}

/** By SAID. Each witness has its own, and the first one counts. */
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

function findNewKeys(event: KeyEvent, before: KeyEvent): string[] {
  return event.state.keys.filter((key) => !before.state.next.includes(digest(key)));
}
