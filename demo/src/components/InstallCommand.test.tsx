import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import { userEvent } from "@testing-library/user-event";
import { describe, test } from "vitest";
import { InstallCommand } from "./InstallCommand.tsx";

describe(basename(import.meta.url), () => {
  test("should copy the install command", async () => {
    const user = userEvent.setup();
    render(<InstallCommand />, { wrapper: MantineProvider });

    await user.click(screen.getByRole("button", { name: /Copy/ }));

    assert.equal(await navigator.clipboard.readText(), "npm install keri@dev");
    assert.ok(screen.getByText("Copied"));
  });
});
