// Mantine does this too, but only after the page has been shown in the wrong colors
let scheme = null;
try {
  scheme = localStorage.getItem("mantine-color-scheme-value");
} catch {
  // The browser blocks storage
}
if (scheme !== "light" && scheme !== "dark") {
  scheme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
document.documentElement.dataset.mantineColorScheme = scheme;
