import { MantineProvider } from "@mantine/core";
import { type ReactNode, StrictMode } from "react";
import { resolveVariables, theme } from "./theme.ts";

/** What is around each page, both when it is built and in the browser */
export function Root({ children }: { children: ReactNode }) {
  return (
    <StrictMode>
      <MantineProvider defaultColorScheme="auto" theme={theme} cssVariablesResolver={resolveVariables}>
        {children}
      </MantineProvider>
    </StrictMode>
  );
}
