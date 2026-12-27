import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen, within } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { describe, test, vi } from "vitest";
import { logs } from "../gleif/logs.ts";
import { readTimeline } from "../gleif/timeline.ts";
import { useTimeline } from "../gleif/use-timeline.ts";
import { Timeline } from "./Timeline.tsx";

vi.mock("../gleif/use-timeline.ts");

const original = { ...(await readTimeline(logs)), changed: null };
const idle = { original, changed: null, verifying: false, failure: null, change: vi.fn() };

describe(basename(import.meta.url), () => {
  test("should show the event that is selected", async () => {
    const user = userEvent.setup();
    vi.mocked(useTimeline).mockReturnValue(idle);
    render(<Timeline />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "External, inception 0" }));

    assert.ok(screen.getByRole("heading", { name: "External, inception 0" }));
  });

  test("should go to the event that approved the selected one", async () => {
    const user = userEvent.setup();
    vi.mocked(useTimeline).mockReturnValue(idle);
    render(<Timeline />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "External, inception 0" }));
    await user.click(within(screen.getByRole("region")).getByRole("button", { name: "Root, rotation 1" }));

    assert.ok(screen.getByRole("heading", { name: "Root, rotation 1" }));
  });

  test("should change the selected event", async () => {
    const user = userEvent.setup();
    const change = vi.fn();
    vi.mocked(useTimeline).mockReturnValue({ ...idle, change });
    render(<Timeline />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Change one character" }));

    assert.deepEqual(change.mock.calls, [[original.events[0].digest]]);
  });

  test("should restore the event that was changed", async () => {
    const user = userEvent.setup();
    const change = vi.fn();
    const changed = { events: [], problem: "SAID mismatch", changed: original.events[0].digest };
    vi.mocked(useTimeline).mockReturnValue({ ...idle, changed, change });
    render(<Timeline />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Restore" }));

    assert.deepEqual(change.mock.calls, [[null]]);
  });

  test("should tell which events are no longer verified", () => {
    const [first, second] = original.events;
    const changed = { events: [first], problem: "SAID mismatch", changed: second.digest };
    vi.mocked(useTimeline).mockReturnValue({ ...idle, changed });
    render(<Timeline />, { wrapper: MantineProvider });

    assert.ok(screen.getByRole("button", { name: "Root, inception 0" }));
    assert.ok(screen.getByRole("button", { name: "Root, rotation 1, not verified" }));
  });

  test("should show why the logs could not be verified", () => {
    vi.mocked(useTimeline).mockReturnValue({ ...idle, original: null, failure: "Out of memory" });
    render(<Timeline />, { wrapper: MantineProvider });

    assert.ok(screen.getByText("Out of memory"));
  });
});
