import "@fontsource-variable/bricolage-grotesque/opsz.css";
import "@fontsource-variable/inter";
import "@mantine/core/styles.css";
import "./theme.css";
import { ColorSchemeScript, MantineProvider, mantineHtmlProps } from "@mantine/core";
import type { ReactNode } from "react";
import { Links, Outlet, Scripts } from "react-router";
import { resolveVariables, theme } from "./theme.ts";

/** The document around each page. Its title and description are in the route. */
export function Layout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" {...mantineHtmlProps}>
      <head>
        <meta charSet="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <link rel="icon" type="image/svg+xml" href={`${import.meta.env.BASE_URL}favicon.svg`} />
        <ColorSchemeScript defaultColorScheme="auto" />
        <Links />
      </head>
      <body>
        <MantineProvider defaultColorScheme="auto" theme={theme} cssVariablesResolver={resolveVariables}>
          {children}
        </MantineProvider>
        <Scripts />
      </body>
    </html>
  );
}

export default function App() {
  return <Outlet />;
}
