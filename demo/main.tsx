import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "@fontsource-variable/inter";
import "@mantine/core/styles.css";
import "./theme.css";
import { MantineProvider } from "@mantine/core";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { useTimeline } from "./gleif/use-timeline.ts";
import { resolveVariables, theme } from "./theme.ts";

function Page() {
  return <App timeline={useTimeline()} />;
}

const root = document.getElementById("root");
if (!root) {
  throw new Error("Missing #root element");
}

createRoot(root).render(
  <StrictMode>
    <MantineProvider defaultColorScheme="auto" theme={theme} cssVariablesResolver={resolveVariables}>
      <Page />
    </MantineProvider>
  </StrictMode>,
);
