import { Button, CopyButton, Group } from "@mantine/core";
import classes from "./Hero.module.css";

// `latest` is still a version with another API
const INSTALL = "npm install keri@dev";

export function Hero() {
  return (
    <div id="top" className={classes.hero}>
      <div className="content">
        <h1 className={classes.title}>keri-js</h1>
        <p className={classes.description}>
          KERI for JavaScript. Create identifiers, rotate keys, and issue and verify credentials. Works in Node.js, Deno
          and the browser. You can edit and run the examples below.
        </p>
        <Group gap="md">
          <Button component="a" href="#identifier" size="lg">
            Examples
          </Button>
          <CopyButton value={INSTALL}>
            {({ copied, copy }) => (
              <button type="button" className={classes.install} onClick={copy}>
                <code>{INSTALL}</code>
                <span aria-live="polite">{copied ? "Copied" : "Copy"}</span>
              </button>
            )}
          </CopyButton>
        </Group>
      </div>
    </div>
  );
}
