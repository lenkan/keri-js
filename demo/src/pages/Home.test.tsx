import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { render, screen, within } from "@testing-library/react";
import { describe, test } from "vitest";
import { Home } from "./Home.tsx";

describe(basename(import.meta.url), () => {
  test("should link to the examples and the vLEI page in the header", () => {
    render(<Home />, { wrapper: MantineProvider });

    const links = within(screen.getByRole("navigation")).getAllByRole("link");

    assert.deepEqual(
      links.map((link) => link.getAttribute("href")),
      ["./#identifier", "./vlei/"],
    );
    assert.ok(screen.getByRole("region", { name: "Create an identifier" }).matches("#identifier"));
  });

  test("should credit noble in the footer", () => {
    render(<Home />, { wrapper: MantineProvider });

    const link = within(screen.getByRole("contentinfo")).getByRole("link", { name: "noble" });

    assert.equal(link.getAttribute("href"), "https://paulmillr.com/noble/");
  });

  test("should link to the vLEI page in its section", () => {
    render(<Home />, { wrapper: MantineProvider });

    const section = screen.getByRole("region", { name: "See it work on the vLEI" });

    assert.equal(within(section).getByRole("link").getAttribute("href"), "./vlei/");
  });
});
