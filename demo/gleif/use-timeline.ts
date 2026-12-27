import { useEffect, useState } from "react";
import type { Timeline } from "./timeline.ts";

export interface TimelineState {
  /** Null until the logs are verified */
  readonly timeline: Timeline | null;
  readonly failure: string | null;
}

/** Verifies in a worker, since it takes long enough for the page to stop */
export function useTimeline(): TimelineState {
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    worker.addEventListener("message", ({ data }: MessageEvent<Timeline>) => setTimeline(data));
    worker.addEventListener("error", ({ message }) => setFailure(message || "The logs could not be verified"));
    return () => worker.terminate();
  }, []);

  return { timeline, failure };
}
