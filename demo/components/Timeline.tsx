import { useState } from "react";
import { describeEvent, IDENTIFIERS } from "../gleif/identifiers.ts";
import { groupByDay, type TimelineEvent } from "../gleif/timeline.ts";
import { useTimeline } from "../gleif/use-timeline.ts";
import { EventDetails } from "./EventDetails.tsx";
import classes from "./Timeline.module.css";

const LABELS = { inception: "Inception", rotation: "Rotation", interaction: "Interaction" };

export function Timeline() {
  const { original, changed, verifying, failure, change } = useTimeline();
  const [selected, setSelected] = useState<string | null>(null);

  if (!original) {
    return <p className={failure ? classes.failure : classes.hint}>{failure ?? "Verifying…"}</p>;
  }

  const { events } = original;
  const verified = new Set((changed ?? original).events.map(({ digest }) => digest));
  const current = events.find(({ digest }) => digest === selected) ?? events[0];
  const approval = events.find(({ digest }) => digest === current.approvedBy);

  return (
    <div className={classes.layout}>
      <Columns
        events={events}
        verified={verified}
        selected={current.digest}
        related={approval?.digest ?? null}
        onSelect={setSelected}
      />
      <EventDetails
        event={current}
        events={events}
        verified={verified}
        changed={changed}
        verifying={verifying}
        failure={failure}
        onSelect={setSelected}
        onChange={change}
      />
    </div>
  );
}

interface ColumnsProps {
  events: readonly TimelineEvent[];
  verified: ReadonlySet<string>;
  selected: string;
  related: string | null;
  onSelect: (digest: string) => void;
}

function Columns({ events, verified, selected, related, onSelect }: ColumnsProps) {
  const days = groupByDay(events);
  // The first grid row has the names, and each year begins with a row of its own
  const lines = days.map(({ date }, index) => {
    const years = new Set(days.slice(0, index + 1).map((day) => day.date.slice(0, 4)));
    return { date, startsYear: days[index - 1]?.date.slice(0, 4) !== date.slice(0, 4), row: index + years.size + 2 };
  });
  const lastRow = lines.at(-1)?.row ?? 1;

  function column(id: string): number {
    return IDENTIFIERS.findIndex((identifier) => identifier.id === id) + 2;
  }

  function row({ firstSeen }: TimelineEvent): number {
    return lines.find(({ date }) => firstSeen.startsWith(date))?.row ?? 1;
  }

  return (
    <div
      className={classes.grid}
      style={{ gridTemplateColumns: `var(--date-width) repeat(${IDENTIFIERS.length}, minmax(0, 1fr))` }}
    >
      {/* Covers the dates that scroll past the names */}
      <div className={classes.name} style={{ gridColumn: 1 }} />
      {IDENTIFIERS.map(({ id, name }) => (
        <h3 key={id} className={classes.name} style={{ gridColumn: column(id) }}>
          {name}
        </h3>
      ))}
      {lines.map(({ date, startsYear, row }) => (
        <DateCells key={date} date={date} row={row} startsYear={startsYear} />
      ))}
      {IDENTIFIERS.map(({ id }) => {
        const first = events.find((event) => event.id === id);
        return (
          first && (
            <div
              key={id}
              className={classes.rail}
              style={{ gridColumn: column(id), gridRow: `${row(first)} / ${lastRow + 1}` }}
            />
          )
        );
      })}
      {events.map((event) => {
        const approval = events.find(({ digest }) => digest === event.approvedBy);
        if (!approval) {
          return null;
        }
        const [from, to] = [column(approval.id), column(event.id)];
        const sameDay = row(approval) === row(event);
        return (
          <div
            key={event.digest}
            className={classes.approval}
            data-same-day={sameDay || undefined}
            data-broken={!verified.has(event.digest) || undefined}
            style={
              {
                gridColumn: `${from} / ${to + 1}`,
                gridRow: `${row(approval)} / ${sameDay ? row(event) + 1 : row(event)}`,
                "--span": to - from + 1,
              } as React.CSSProperties
            }
          />
        );
      })}
      {days.map((day, index) =>
        IDENTIFIERS.map(({ id }) => {
          const own = day.events.filter((event) => event.id === id);
          return (
            own.length > 0 && (
              <div key={id} className={classes.cell} style={{ gridColumn: column(id), gridRow: lines[index].row }}>
                {own.map((event) => (
                  <button
                    key={event.digest}
                    type="button"
                    className={event.type === "interaction" ? classes.interaction : classes.establishment}
                    aria-label={`${describeEvent(event)}${verified.has(event.digest) ? "" : ", not verified"}`}
                    aria-pressed={event.digest === selected}
                    data-related={event.digest === related || undefined}
                    data-broken={!verified.has(event.digest) || undefined}
                    onClick={() => onSelect(event.digest)}
                  >
                    {event.type === "interaction" ? event.sequence : LABELS[event.type]}
                  </button>
                ))}
              </div>
            )
          );
        }),
      )}
    </div>
  );
}

function DateCells({ date, row, startsYear }: { date: string; row: number; startsYear: boolean }) {
  const day = new Date(date).toLocaleDateString("en", { month: "short", day: "numeric", timeZone: "UTC" });
  return (
    <>
      {startsYear && (
        <div className={classes.year} style={{ gridRow: row - 1 }}>
          {date.slice(0, 4)}
        </div>
      )}
      <time className={classes.date} dateTime={date} style={{ gridRow: row }}>
        {day}
      </time>
    </>
  );
}
