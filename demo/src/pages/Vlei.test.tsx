import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen, within } from "@testing-library/react";
import { describe, test } from "vitest";
import { Vlei } from "./Vlei.tsx";

const timeline = { timeline: null, failure: null };

describe(basename(import.meta.url), () => {
  test("should link back to the home page in the header", () => {
    render(<Vlei timeline={timeline} />, { wrapper: MantineProvider });

    const header = within(screen.getByRole("banner"));

    assert.equal(header.getByRole("link", { name: "keri-js" }).getAttribute("href"), "../#top");
    assert.equal(header.getByRole("link", { name: "Examples" }).getAttribute("href"), "../#identifier");
  });

  test("should be the current page in the header", () => {
    render(<Vlei timeline={timeline} />, { wrapper: MantineProvider });

    const current = within(screen.getByRole("navigation")).getByRole("link", { current: "page" });

    assert.equal(current.textContent, "vLEI");
  });

  test("should link to the timeline", () => {
    render(<Vlei timeline={timeline} />, { wrapper: MantineProvider });

    const link = screen.getByRole("link", { name: "See the logs" });

    assert.equal(link.getAttribute("href"), "#gleif");
    assert.ok(screen.getByRole("region", { name: "Follow the vLEI to its root" }).matches("#gleif"));
  });
});
