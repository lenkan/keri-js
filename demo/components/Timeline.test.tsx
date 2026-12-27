import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen, within } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { describe, test } from "vitest";
import { logs } from "../gleif/logs.ts";
import { readTimeline } from "../gleif/timeline.ts";
import { Timeline } from "./Timeline.tsx";

const timeline = await readTimeline(logs);

describe(basename(import.meta.url), () => {
  test("should show the event that is selected", async () => {
    const user = userEvent.setup();
    render(<Timeline timeline={timeline} failure={null} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "External, inception 0" }));

    assert.ok(screen.getByRole("heading", { name: "External, inception 0" }));
  });

  test("should go to the event that approved the selected one", async () => {
    const user = userEvent.setup();
    render(<Timeline timeline={timeline} failure={null} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "External, inception 0" }));
    await user.click(within(screen.getByRole("region")).getByRole("button", { name: "Root, rotation 1" }));

    assert.ok(screen.getByRole("heading", { name: "Root, rotation 1" }));
  });

  test("should tell that every event is verified", () => {
    render(<Timeline timeline={timeline} failure={null} />, { wrapper: MantineProvider });

    assert.ok(screen.getByText(`All ${timeline.events.length} events are verified.`));
  });

  test("should tell what is wrong with a log", () => {
    render(<Timeline timeline={{ ...timeline, problem: "SAID mismatch" }} failure={null} />, {
      wrapper: MantineProvider,
    });

    assert.ok(screen.getByText("SAID mismatch"));
    assert.equal(screen.queryByText(/events are verified/), null);
  });

  test("should show why the logs could not be verified", () => {
    render(<Timeline timeline={null} failure="Out of memory" />, { wrapper: MantineProvider });

    assert.ok(screen.getByText("Out of memory"));
  });
});
