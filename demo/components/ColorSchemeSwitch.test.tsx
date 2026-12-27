import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { afterEach, describe, test } from "vitest";
import { ColorSchemeSwitch } from "./ColorSchemeSwitch.tsx";

describe(basename(import.meta.url), () => {
  afterEach(() => localStorage.clear());

  test("should switch to dark mode", async () => {
    const user = userEvent.setup();
    render(<ColorSchemeSwitch />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Switch to dark mode" }));

    assert.equal(document.documentElement.dataset.mantineColorScheme, "dark");
  });

  test("should switch back to light mode", async () => {
    const user = userEvent.setup();
    render(<ColorSchemeSwitch />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: "Switch to dark mode" }));
    await user.click(screen.getByRole("button", { name: "Switch to light mode" }));

    assert.equal(document.documentElement.dataset.mantineColorScheme, "light");
  });
});
