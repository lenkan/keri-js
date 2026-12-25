import { defineConfig } from "vite";

// biome-ignore lint/style/noDefaultExport: Vite requires it
export default defineConfig({
  // Relative, since GitHub Pages serves the page from a path
  base: "./",
  // `node_modules`, `dist` and `fixtures` are outside of the root
  server: { fs: { allow: [".."] } },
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
