import assert from "node:assert/strict";
import { basename } from "node:path";
import { MantineProvider } from "@mantine/core";
import { act } from "react";
import { hydrateRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";
import { afterEach, describe, test } from "vitest";
import { Home } from "./pages/Home.tsx";

describe(basename(import.meta.url), () => {
  afterEach(() => {
    localStorage.clear();
    document.body.innerHTML = "";
  });

  test("should hydrate the built home page when settings are stored", async () => {
    const page = (
      <MantineProvider>
        <Home />
      </MantineProvider>
    );
    const container = document.createElement("div");
    container.innerHTML = renderToString(page);
    document.body.append(container);
    localStorage.setItem("vim", "true");
    localStorage.setItem("mantine-color-scheme-value", "dark");
    const errors: unknown[] = [];

    const root = await act(async () =>
      hydrateRoot(container, page, { onRecoverableError: (error) => errors.push(error) }),
    );

    assert.deepEqual(errors, []);
    act(() => root.unmount());
  });
});
