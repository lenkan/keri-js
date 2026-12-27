import { CopyButton } from "@mantine/core";
import classes from "./InstallCommand.module.css";

// `latest` is still a version with another API
const INSTALL = "npm install keri@dev";

export function InstallCommand() {
  return (
    <CopyButton value={INSTALL}>
      {({ copied, copy }) => (
        <button type="button" className={classes.install} onClick={copy}>
          <code>{INSTALL}</code>
          <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
        </button>
      )}
    </CopyButton>
  );
}
