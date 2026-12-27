import { Box, Button, CopyButton, Group, Switch } from "@mantine/core";
import { useLocalStorage, useOs } from "@mantine/hooks";
import { type SubmitEvent, useState } from "react";
import type { Runner } from "../runner/run.ts";
import { Editor } from "./Editor.tsx";
import classes from "./Program.module.css";

export interface ProgramProps {
  fileName: string;
  code: string;
  /** What it can import besides `keri`, by specifier */
  files?: Readonly<Record<string, string>>;
  run: Runner;
}

const NO_FILES = {};

export function Program({ fileName, code: initialCode, files = NO_FILES, run }: ProgramProps) {
  const [code, setCode] = useState(initialCode);
  const [resets, setResets] = useState(0);
  const [running, setRunning] = useState(false);
  const [lines, setLines] = useState<readonly string[]>([]);
  const [failure, setFailure] = useState<string | null>(null);
  const [finished, setFinished] = useState(false);
  // Read in an effect, so that hydration starts from what the build rendered
  const [vim, setVim] = useLocalStorage({ key: "vim", defaultValue: false });
  const os = useOs();
  // What CodeMirror takes `Mod` to be
  const apple = os === "macos" || os === "ios";

  function clear(): void {
    setLines([]);
    setFailure(null);
    setFinished(false);
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (running) {
      return;
    }

    clear();
    setRunning(true);
    try {
      await run({ code, files }, (line) => setLines((before) => [...before, line]));
      setFinished(true);
    } catch (error) {
      setFailure(error instanceof Error ? error.message : String(error));
    }
    setRunning(false);
  }

  function reset(): void {
    clear();
    setCode(initialCode);
    setResets(resets + 1);
  }

  return (
    <form className={classes.window} onSubmit={submit}>
      <div className={classes.bar}>
        <span className={classes.fileName}>{fileName}</span>
        <Group gap="xs">
          <Switch
            label="Vim"
            visibleFrom="xs"
            checked={vim}
            onChange={(event) => setVim(event.currentTarget.checked)}
          />
          <CopyButton value={code}>
            {({ copied, copy }) => (
              <Button
                size="compact-md"
                variant="default"
                className={`${classes.button} ${classes.copy}`}
                onClick={copy}
              >
                <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
              </Button>
            )}
          </CopyButton>
          <Button
            size="compact-md"
            variant="default"
            className={classes.button}
            disabled={running || code === initialCode}
            onClick={reset}
          >
            Reset
          </Button>
          <Button
            size="compact-md"
            variant="default"
            className={classes.button}
            type="submit"
            loading={running}
            aria-keyshortcuts={apple ? "Meta+Enter" : "Control+Enter"}
            rightSection={
              <Box component="kbd" className={classes.keys} visibleFrom="xs" aria-hidden>
                {apple ? "⌘" : "Ctrl"} ↵
              </Box>
            }
          >
            Run
          </Button>
        </Group>
      </div>
      <div className={classes.panes}>
        <div className={classes.code}>
          <Editor key={resets} label={`${fileName}, editable`} initialCode={initialCode} vim={vim} onChange={setCode} />
        </div>
        <div className={classes.output} role="log" aria-label={`Output of ${fileName}`}>
          {lines.length > 0 && <pre className={classes.lines}>{lines.join("\n")}</pre>}
          {failure && <p className={classes.failure}>{failure}</p>}
          {finished && lines.length === 0 && <p className={classes.hint}>No output.</p>}
          {!finished && !failure && lines.length === 0 && (
            <p className={classes.hint}>{running ? "Running…" : "Press Run to see the output."}</p>
          )}
        </div>
      </div>
    </form>
  );
}
