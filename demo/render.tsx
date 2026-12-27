import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "@fontsource-variable/inter";
import "@mantine/core/styles.css";
import "./theme.css";
import { MantineProvider } from "@mantine/core";
import { type ReactNode, StrictMode } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { resolveVariables, theme } from "./theme.ts";

export function renderPage(page: ReactNode): void {
  const root = document.getElementById("root");
  if (!root) {
    throw new Error("Missing #root element");
  }

  // Before the page has loaded, since the browser then scrolls to the section that the address names
  flushSync(() =>
    createRoot(root).render(
      <StrictMode>
        <MantineProvider defaultColorScheme="auto" theme={theme} cssVariablesResolver={resolveVariables}>
          {page}
        </MantineProvider>
      </StrictMode>,
    ),
  );
}
