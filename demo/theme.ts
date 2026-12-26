import { createTheme } from "@mantine/core";

const SIGNAL = "#ffd23f";
const SIGNAL_HOVER = "#f2c22b";

export const theme = createTheme({
  colors: {
    // Mantine fills a button with shade 6, or 8 in dark mode, and takes the next one on hover
    signal: ["#fff9e0", "#fff1bf", "#ffe996", "#ffe06b", SIGNAL, SIGNAL, SIGNAL, SIGNAL_HOVER, SIGNAL, SIGNAL_HOVER],
  },
  // Dark text on the yellow buttons
  autoContrast: true,
  black: "#0b2530",
  defaultRadius: "md",
  headings: { fontFamily: "'Bricolage Grotesque Variable', system-ui, sans-serif" },
});
