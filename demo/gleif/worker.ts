import { logs } from "./logs.ts";
import { changeEvent, readTimeline, type Timeline } from "./timeline.ts";

export type TimelineRequest = {
  /** The digest of an event to change before the logs are verified */
  readonly changed: string | null;
};

export type TimelineResponse = Timeline & TimelineRequest;

addEventListener("message", async ({ data: { changed } }: MessageEvent<TimelineRequest>) => {
  const timeline = await readTimeline(changed ? changeEvent(logs, changed) : logs);
  postMessage({ ...timeline, changed } satisfies TimelineResponse);
});
