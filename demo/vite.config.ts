import { defineConfig } from "vitest/config";

export default defineConfig({
  // Relative, since GitHub Pages serves the page from a path
  base: "./",
  // `node_modules`, `dist` and `fixtures` are outside of the root
  server: { fs: { allow: [".."] } },
  test: {
    environment: "jsdom",
    setupFiles: "./test-setup.ts",
    // Testing Library cleans up after each test only when `afterEach` is a global
    globals: true,
    mockReset: true,
  },
  build: {
    rolldownOptions: {
      onLog(level, log, handler) {
        // Every file of Mantine has "use client", which means nothing here
        if (log.code !== "MODULE_LEVEL_DIRECTIVE") {
          handler(level, log);
        }
      },
    },
  },
});
