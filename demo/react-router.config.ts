import { cp, rm } from "node:fs/promises";
import type { Config } from "@react-router/dev/config";
import { BASE } from "./src/site.ts";

export default {
  appDirectory: "src",
  basename: BASE,
  ssr: false,
  prerender: true,
  // The pages are written under the path of the site, and the assets are not. GitHub Pages wants them together.
  async buildEnd() {
    const client = `${import.meta.dirname}/build/client`;
    await cp(`${client}${BASE}`, `${client}/`, { recursive: true });
    await rm(`${client}${BASE}`, { recursive: true });
  },
} satisfies Config;
