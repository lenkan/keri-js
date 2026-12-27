import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { afterEach, describe, test, vi } from "vitest";
import type { Runner } from "../runner/run.ts";
import { Program } from "./Program.tsx";

describe(basename(import.meta.url), () => {
  afterEach(() => {
    localStorage.clear();
    vi.restoreAllMocks();
  });

  test("should show what the program prints", async () => {
    const user = userEvent.setup();
    const run = vi.fn<Runner>(async (_request, print) => {
      print("Hello");
      print("World");
    });
    render(<Program fileName="hello.js" code="" run={run} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "Hello\nWorld");
  });

  test("should show why the program failed", async () => {
    const user = userEvent.setup();
    const run = vi.fn<Runner>().mockRejectedValue(new Error("Bad key"));
    render(<Program fileName="hello.js" code="" run={run} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "Bad key");
  });

  test("should say when the program printed nothing", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" run={vi.fn()} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "No output.");
  });

  test("should run the code as it was edited", async () => {
    const user = userEvent.setup();
    const run = vi.fn<Runner>();
    render(<Program fileName="hello.js" code="" run={run} />, { wrapper: MantineProvider });

    await user.type(screen.getByRole("textbox"), "stop()");
    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(run.mock.lastCall?.[0].code, "stop()");
  });

  test("should run on Ctrl+Enter in the editor", async () => {
    const user = userEvent.setup();
    const run = vi.fn<Runner>();
    render(<Program fileName="hello.js" code="start()" run={run} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("textbox"));
    await user.keyboard("{Control>}{Enter}{/Control}");

    assert.equal(run.mock.lastCall?.[0].code, "start()");
  });

  test("should restore the code on reset", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="start()" run={vi.fn()} />, { wrapper: MantineProvider });

    await user.type(screen.getByRole("textbox"), "stop()");
    await user.click(screen.getByRole("button", { name: "Reset" }));

    assert.equal(screen.getByRole("textbox").textContent, "start()");
  });

  test("should copy the code as it was edited", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" run={vi.fn()} />, { wrapper: MantineProvider });

    await user.type(screen.getByRole("textbox"), "stop()");
    await user.click(screen.getByRole("button", { name: "Copy" }));

    assert.equal(await navigator.clipboard.readText(), "stop()");
    assert.ok(screen.getByText("Copied"));
  });

  test("should show Ctrl as the key that runs", () => {
    render(<Program fileName="hello.js" code="" run={vi.fn()} />, { wrapper: MantineProvider });

    assert.equal(screen.getByRole("button", { name: "Run" }).getAttribute("aria-keyshortcuts"), "Control+Enter");
    assert.ok(screen.getByText("Ctrl ↵"));
  });

  test("should show Command as the key that runs on a Mac", () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Macintosh");
    render(<Program fileName="hello.js" code="" run={vi.fn()} />, { wrapper: MantineProvider });

    assert.ok(screen.getByText("⌘ ↵"));
  });

  test("should turn on vim mode", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" run={vi.fn()} />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("switch", { name: "Vim" }));

    assert.ok(screen.getByText("--NORMAL--"));
  });
});
