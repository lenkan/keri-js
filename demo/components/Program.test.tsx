import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { afterEach, describe, test, vi } from "vitest";
import { run } from "../runner/run.ts";
import { Program } from "./Program.tsx";

vi.mock("../runner/run.ts");

describe(basename(import.meta.url), () => {
  afterEach(() => localStorage.clear());

  test("should show what the program prints", async () => {
    const user = userEvent.setup();
    vi.mocked(run).mockImplementation(async (_request, print) => {
      print("Hello");
      print("World");
    });
    render(<Program fileName="hello.js" code="" />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "Hello\nWorld");
  });

  test("should show why the program failed", async () => {
    const user = userEvent.setup();
    vi.mocked(run).mockRejectedValue(new Error("Bad key"));
    render(<Program fileName="hello.js" code="" />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "Bad key");
  });

  test("should say when the program printed nothing", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(screen.getByRole("log").textContent, "No output.");
  });

  test("should run the code as it was edited", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" />, { wrapper: MantineProvider });

    await user.type(screen.getByRole("textbox"), "stop()");
    await user.click(screen.getByRole("button", { name: "Run" }));

    assert.equal(vi.mocked(run).mock.lastCall?.[0].code, "stop()");
  });

  test("should run on Ctrl+Enter in the editor", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="start()" />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("textbox"));
    await user.keyboard("{Control>}{Enter}{/Control}");

    assert.equal(vi.mocked(run).mock.lastCall?.[0].code, "start()");
  });

  test("should restore the code on reset", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="start()" />, { wrapper: MantineProvider });

    await user.type(screen.getByRole("textbox"), "stop()");
    await user.click(screen.getByRole("button", { name: "Reset" }));

    assert.equal(screen.getByRole("textbox").textContent, "start()");
  });

  test("should turn on vim mode", async () => {
    const user = userEvent.setup();
    render(<Program fileName="hello.js" code="" />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("switch", { name: "Vim" }));

    assert.ok(screen.getByText("--NORMAL--"));
  });
});
