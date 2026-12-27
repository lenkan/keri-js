import assert from "node:assert/strict";
import { basename } from "node:path";
import { act } from "react";
import { hydrateRoot } from "react-dom/client";
import { afterEach, describe, test } from "vitest";
import { Home } from "./pages/Home.tsx";
import { prerender } from "./prerender.tsx";
import { Root } from "./root.tsx";

describe(basename(import.meta.url), () => {
  afterEach(() => {
    localStorage.clear();
    document.body.innerHTML = "";
  });

  test("should hydrate the built home page when settings are stored", async () => {
    const container = document.createElement("div");
    container.innerHTML = prerender()["index.html"];
    document.body.append(container);
    localStorage.setItem("vim", "true");
    localStorage.setItem("mantine-color-scheme-value", "dark");
    const errors: unknown[] = [];

    const root = await act(async () =>
      hydrateRoot(
        container,
        <Root>
          <Home />
        </Root>,
        { onRecoverableError: (error) => errors.push(error) },
      ),
    );

    assert.deepEqual(errors, []);
    act(() => root.unmount());
  });
});
