const TIMEOUT_SECONDS = 10;

export interface RunRequest {
  readonly code: string;
  /** What the code can import besides `keri`, by specifier */
  readonly files: Readonly<Record<string, string>>;
}

export type RunnerMessage =
  | { readonly kind: "started" }
  | { readonly kind: "line"; readonly text: string }
  | { readonly kind: "finished" }
  | { readonly kind: "failed"; readonly reason: string };

export type Runner = (request: RunRequest, print: (line: string) => void) => Promise<void>;

/**
 * Runs the code in a worker of its own, which cannot reach the page and can be stopped.
 * It still has the origin of the page, so only run what the visitor wrote and never code from a link.
 */
export function run(request: RunRequest, print: (line: string) => void): Promise<void> {
  const worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
  let timer: ReturnType<typeof setTimeout> | undefined;

  const finished = new Promise<void>((resolve, reject) => {
    worker.addEventListener("message", ({ data }: MessageEvent<RunnerMessage>) => {
      switch (data.kind) {
        case "started":
          timer = setTimeout(
            () => reject(new Error(`Stopped after ${TIMEOUT_SECONDS} seconds`)),
            TIMEOUT_SECONDS * 1000,
          );
          break;
        case "line":
          print(data.text);
          break;
        case "finished":
          resolve();
          break;
        case "failed":
          reject(new Error(data.reason));
          break;
      }
    });
    worker.addEventListener("error", ({ message }) => reject(new Error(message || "The code could not be started")));
  });

  worker.postMessage(request);
  return finished.finally(() => {
    clearTimeout(timer);
    worker.terminate();
  });
}
