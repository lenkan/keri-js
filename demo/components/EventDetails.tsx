import { Button } from "@mantine/core";
import type { Seal, Threshold } from "keri";
import type { ReactNode } from "react";
import { describeEvent } from "../gleif/identifiers.ts";
import type { TimelineEvent } from "../gleif/timeline.ts";
import type { TimelineResponse } from "../gleif/worker.ts";
import classes from "./EventDetails.module.css";

export interface EventDetailsProps {
  event: TimelineEvent;
  events: readonly TimelineEvent[];
  verified: ReadonlySet<string>;
  /** What is verified after a change, while there is one */
  changed: TimelineResponse | null;
  verifying: boolean;
  failure: string | null;
  onSelect: (digest: string) => void;
  onChange: (digest: string | null) => void;
}

export function EventDetails(props: EventDetailsProps) {
  const { event, events, verified, changed, verifying, failure, onSelect, onChange } = props;
  const { state, signatures, receipts, anchors, newKeys } = event;
  const approval = events.find(({ digest }) => digest === event.approvedBy);
  const changedEvent = events.find(({ digest }) => digest === changed?.changed);
  const isVerified = verified.has(event.digest);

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
      <div className={classes.heading}>
        <h3 className={classes.title}>{describeEvent(event)}</h3>
        <span className={isVerified ? classes.verified : classes.broken}>
          {isVerified ? "Verified" : "Not verified"}
        </span>
      </div>

      <div className={classes.actions}>
        {changedEvent ? (
          <Button variant="default" onClick={() => onChange(null)}>
            Restore
          </Button>
        ) : (
          <Button variant="default" loading={verifying} onClick={() => onChange(event.digest)}>
            Change one character
          </Button>
        )}
        <div role="status" className={classes.result}>
          {failure && <p className={classes.broken}>{failure}</p>}
          {!failure && !changedEvent && !verifying && `All ${events.length} events are verified.`}
          {changedEvent && (
            <>
              <p>
                With one character changed in {describeEvent(changedEvent)}, {verified.size} of {events.length} events
                are verified.
              </p>
              {changed?.problem && <p className={classes.problem}>{changed.problem}</p>}
            </>
          )}
        </div>
      </div>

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
