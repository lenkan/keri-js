import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "@fontsource-variable/inter";
import "@mantine/core/styles.css";
import "./theme.css";
import type { ReactNode } from "react";
import { flushSync } from "react-dom";
import { createRoot, hydrateRoot } from "react-dom/client";
import { Root } from "./root.tsx";

export function renderPage(page: ReactNode): void {
  const root = document.getElementById("root");
  if (!root) {
    throw new Error("Missing #root element");
  }

  // Only the build puts the page in the HTML, so the dev server has nothing to hydrate
  if (root.hasChildNodes()) {
    hydrateRoot(root, <Root>{page}</Root>);
    return;
  }

  // Before the page has loaded, since the browser then scrolls to the section that the address names
  flushSync(() => createRoot(root).render(<Root>{page}</Root>));
}
