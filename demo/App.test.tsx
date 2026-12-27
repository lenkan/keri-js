import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen, within } from "@testing-library/react";
import { describe, test, vi } from "vitest";
import { App } from "./App.tsx";

describe(basename(import.meta.url), () => {
  test("should have a section for every link in the header", () => {
    const timeline = { original: null, changed: null, verifying: true, failure: null, change: vi.fn() };
    render(<App timeline={timeline} />, { wrapper: MantineProvider });

    const links = within(screen.getByRole("navigation")).getAllByRole("link");
    const targets = links.map((link) => link.getAttribute("href"));
    const sections = screen.getAllByRole("region").map(({ id }) => `#${id}`);

    assert.deepEqual(
      targets.filter((target) => target && sections.includes(target)),
      targets,
    );
  });
});
