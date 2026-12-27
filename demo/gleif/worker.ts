import { logs } from "./logs.ts";
import { readTimeline } from "./timeline.ts";

readTimeline(logs).then((timeline) => postMessage(timeline));
