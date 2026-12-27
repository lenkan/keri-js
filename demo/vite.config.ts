import { defaultClientConditions, defaultServerConditions } from "vite";
import { defineConfig } from "vitest/config";

export default defineConfig({
  // The `deno` condition of `keri` points at its source, so that nothing has to be built first
  resolve: { conditions: ["deno", ...defaultClientConditions] },
  ssr: { resolve: { conditions: ["deno", ...defaultServerConditions] } },
  // Relative, since GitHub Pages serves the pages from a path
  base: "./",
  // Without this, the dev server shows the home page for an address that does not exist
  appType: "mpa",
  // `node_modules`, `dist` and `fixtures` are outside of the root
  server: { fs: { allow: [".."] } },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test-setup.ts",
    // Testing Library cleans up after each test only when `afterEach` is a global
    globals: true,
  },
  build: {
    rolldownOptions: {
      input: [`${import.meta.dirname}/index.html`, `${import.meta.dirname}/vlei/index.html`],
      onLog(level, log, handler) {
        // Every file of Mantine has "use client", which means nothing here
        if (log.code !== "MODULE_LEVEL_DIRECTIVE") {
          handler(level, log);
        }
      },
    },
  },
});
