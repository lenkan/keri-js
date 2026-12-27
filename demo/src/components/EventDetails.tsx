import type { Seal, Threshold } from "keri";
import type { ReactNode } from "react";
import { describeEvent } from "../gleif/identifiers.ts";
import type { TimelineEvent } from "../gleif/timeline.ts";
import classes from "./EventDetails.module.css";

export interface EventDetailsProps {
  event: TimelineEvent;
  events: readonly TimelineEvent[];
  onSelect: (digest: string) => void;
}

export function EventDetails({ event, events, onSelect }: EventDetailsProps) {
  const { state, signatures, receipts, anchors, newKeys } = event;
  const approval = events.find(({ digest }) => digest === event.approvedBy);

  function link(target: TimelineEvent): ReactNode {
    return (
      <button type="button" className={classes.link} onClick={() => onSelect(target.digest)}>
        {describeEvent(target)}
      </button>
    );
  }

  function describeAnchor(anchor: Seal): ReactNode {
    if (anchor.kind !== "event") {
      return anchor.kind === "digest" ? <code>{anchor.digest}</code> : "Other data";
    }
    const target = events.find(({ digest }) => digest === anchor.digest);
    return target ? (
      link(target)
    ) : (
      <>
        Event {anchor.sequence} of <code>{anchor.id}</code>
      </>
    );
  }

  return (
    <section className={classes.panel} aria-label="Selected event">
      <h3 className={classes.title}>{describeEvent(event)}</h3>
      <dl className={classes.facts}>
        <dt>First seen</dt>
        <dd>
          <time dateTime={event.firstSeen}>{event.firstSeen.slice(0, 16).replace("T", " ")} UTC</time>, says a witness
        </dd>
        <dt>Signed by</dt>
        <dd>
          {signatures.length} of {state.keys.length} keys. Threshold: {formatThreshold(state.threshold)}
        </dd>
        <dt>Receipts</dt>
        <dd>
          {receipts.length} of {state.witnesses.length} witnesses. Threshold: {state.witnessThreshold}
        </dd>
        {approval && (
          <>
            <dt>Approved by</dt>
            <dd>{link(approval)}</dd>
          </>
        )}
        {anchors.length > 0 && (
          <>
            <dt>Anchors</dt>
            {anchors.map((anchor) => (
              <dd key={JSON.stringify(anchor)}>{describeAnchor(anchor)}</dd>
            ))}
          </>
        )}
        {event.type !== "interaction" && (
          <>
            <dt>Keys</dt>
            {state.keys.map((key) => (
              <dd key={key}>
                <code>{key}</code>
                {newKeys.includes(key) && <span className={classes.new}>new</span>}
              </dd>
            ))}
          </>
        )}
      </dl>

      {newKeys.length > 0 && (
        <p className={classes.note}>
          The establishment event before this one did not commit to the new keys. Enough of the keys that it did commit
          to have signed.
        </p>
      )}
    </section>
  );
}

function formatThreshold(threshold: Threshold): string {
  return typeof threshold === "number" ? String(threshold) : threshold.join(", ");
}
