import { renderToString } from "react-dom/server";
import { Home } from "./pages/Home.tsx";
import { Vlei } from "./pages/Vlei.tsx";
import { Root } from "./root.tsx";

/** By the path of each HTML file */
const PAGES = {
  "index.html": <Home />,
  "vlei/index.html": <Vlei timeline={{ timeline: null, failure: null }} />,
};

export function prerender(): Record<string, string> {
  return Object.fromEntries(Object.entries(PAGES).map(([path, page]) => [path, renderToString(<Root>{page}</Root>)]));
}
