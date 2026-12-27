import { Button, type CSSVariablesResolver, createTheme } from "@mantine/core";
import buttonClasses from "./Button.module.css";

export const theme = createTheme({
  fontFamily: "'Inter Variable', system-ui, sans-serif",
  headings: { fontFamily: "'Bricolage Grotesque Variable', system-ui, sans-serif" },
  defaultRadius: "md",
  components: {
    Button: Button.extend({
      classNames: { root: buttonClasses.root },
      vars: (_theme, { variant }) => ({
        root:
          variant === "default"
            ? {}
            : {
                "--button-bg": "var(--accent)",
                "--button-hover": "var(--accent-hover)",
                "--button-color": "var(--on-accent)",
              },
      }),
    }),
  },
});

const colors = {
  "--mantine-color-body": "var(--bg)",
  "--mantine-color-text": "var(--text)",
  "--mantine-color-default": "transparent",
  "--mantine-color-default-hover": "var(--surface)",
  "--mantine-color-default-color": "var(--text)",
  "--mantine-color-default-border": "var(--control)",
  "--mantine-primary-color-filled": "var(--link)",
};

/** Mantine sets these for each color scheme, so they have to be replaced in both */
export const resolveVariables: CSSVariablesResolver = () => ({ variables: {}, light: colors, dark: colors });
