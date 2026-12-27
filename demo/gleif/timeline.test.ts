import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { changeEvent, groupByDay, readTimeline, type TimelineEvent } from "./timeline.ts";

const ROOT = "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2";
const EXTERNAL = "EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS";
const INTERNAL = "EFcrtYzHx11TElxDmEDx355zm7nJhbmdcIluw7UMbUIL";

async function readLogs(): Promise<string> {
  const names = ["root", "external", "internal"];
  const logs = names.map((name) => readFile(new URL(`../../fixtures/gleif/${name}.cesr`, import.meta.url), "utf8"));
  return (await Promise.all(logs)).join("");
}

const stream = await readLogs();
const { events, problem } = await readTimeline(stream);

function find(id: string, sequence: number): TimelineEvent {
  const event = events.find((event) => event.id === id && event.sequence === sequence);
  if (!event) {
    throw new Error(`No event ${sequence} of ${id}`);
  }
  return event;
}

describe(basename(import.meta.url), () => {
  describe("readTimeline", () => {
    test("should have the events of all three, without problems", () => {
      assert.equal(problem, null);
      assert.deepEqual(new Set(events.map(({ id }) => id)), new Set([ROOT, EXTERNAL, INTERNAL]));
    });

    test("should be in the order that the events were first seen", () => {
      const dates = events.map(({ firstSeen }) => firstSeen);

      assert.deepEqual(dates, dates.toSorted());
      assert.match(dates[0], /^2022-11-21T/);
    });

    test("should find the event of Root that approved a delegated one", () => {
      assert.equal(find(EXTERNAL, 0).approvedBy, find(ROOT, 1).digest);
      assert.equal(find(INTERNAL, 0).approvedBy, find(ROOT, 2).digest);
      assert.equal(find(INTERNAL, 31).approvedBy, find(ROOT, 4).digest);
    });

    test("should not have an approval of an event that needs none", () => {
      assert.equal(find(ROOT, 1).approvedBy, null);
      assert.equal(find(INTERNAL, 1).approvedBy, null);
    });

    test("should tell the new keys of a rotation from those that were committed to", () => {
      assert.equal(find(INTERNAL, 31).newKeys.length, 3);
      assert.deepEqual(find(ROOT, 4).newKeys, []);
    });
  });

  describe("changeEvent", () => {
    test("should leave only the events before it, and the logs that do not depend on it", async () => {
      const changed = await readTimeline(changeEvent(stream, find(ROOT, 4).digest));

      const lost = events.filter(({ digest }) => !changed.events.some((event) => event.digest === digest));
      assert.match(changed.problem ?? "", /SAID mismatch/);
      assert.ok(lost.some(({ id, sequence }) => id === ROOT && sequence === 4));
      assert.ok(lost.some(({ id, sequence }) => id === INTERNAL && sequence === 31));
      assert.ok(
        lost.every(({ id, sequence }) => (id === ROOT && sequence >= 4) || (id === INTERNAL && sequence >= 31)),
      );
    });
  });

  describe("groupByDay", () => {
    test("should have the events of one day in one row", () => {
      const [first, second] = groupByDay(events);

      assert.equal(first.date, "2022-11-21");
      assert.deepEqual(first.events, [find(ROOT, 0)]);
      assert.equal(second.date, "2022-11-30");
      assert.deepEqual(second.events, [find(ROOT, 1), find(EXTERNAL, 0)]);
    });
  });
});
