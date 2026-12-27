import { useCallback, useEffect, useRef, useState } from "react";
import type { TimelineRequest, TimelineResponse } from "./worker.ts";

export interface TimelineState {
  /** The logs as they are */
  readonly original: TimelineResponse | null;
  /** The logs with one event changed */
  readonly changed: TimelineResponse | null;
  readonly verifying: boolean;
  readonly failure: string | null;
  /** Takes the digest of an event, or null to restore it */
  readonly change: (digest: string | null) => void;
}

/** Verifies in a worker, since it takes long enough for the page to stop */
export function useTimeline(): TimelineState {
  const worker = useRef<Worker>(null);
  const [original, setOriginal] = useState<TimelineResponse | null>(null);
  const [changed, setChanged] = useState<TimelineResponse | null>(null);
  const [verifying, setVerifying] = useState(true);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    const started = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    started.addEventListener("message", ({ data }: MessageEvent<TimelineResponse>) => {
      (data.changed ? setChanged : setOriginal)(data);
      setVerifying(false);
    });
    started.addEventListener("error", ({ message }) => {
      setFailure(message || "The logs could not be verified");
      setVerifying(false);
    });
    started.postMessage({ changed: null } satisfies TimelineRequest);
    worker.current = started;
    return () => started.terminate();
  }, []);

  const change = useCallback((digest: string | null) => {
    setChanged(null);
    if (digest) {
      setVerifying(true);
      worker.current?.postMessage({ changed: digest } satisfies TimelineRequest);
    }
  }, []);

  return { original, changed, verifying, failure, change };
}
