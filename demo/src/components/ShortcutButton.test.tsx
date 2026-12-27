import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { afterEach, describe, test, vi } from "vitest";
import { ShortcutButton } from "./ShortcutButton.tsx";

describe(basename(import.meta.url), () => {
  afterEach(() => vi.restoreAllMocks());

  test("should show Ctrl as the key that is held", () => {
    render(<ShortcutButton shortcut="Enter">Run</ShortcutButton>, { wrapper: MantineProvider });

    assert.equal(screen.getByRole("button", { name: "Run" }).getAttribute("aria-keyshortcuts"), "Control+Enter");
    assert.ok(screen.getByText("Ctrl ↵"));
  });

  test("should show Command as the key that is held on a Mac", () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Macintosh");
    render(<ShortcutButton shortcut="Enter">Run</ShortcutButton>, { wrapper: MantineProvider });

    assert.equal(screen.getByRole("button", { name: "Run" }).getAttribute("aria-keyshortcuts"), "Meta+Enter");
    assert.ok(screen.getByText("⌘ ↵"));
  });
});
