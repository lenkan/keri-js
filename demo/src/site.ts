/** GitHub Pages serves the site from this path */
export const BASE = "/keri-js/";

export const SITE = `https://lenkan.dev${BASE}`;

/** `path` is relative to `SITE`, and ends in a slash unless it is the home page */
export const PAGES = [
  { path: "", file: "routes/home.tsx" },
  { path: "vlei/", file: "routes/vlei.tsx" },
];
