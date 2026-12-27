import { reactRouter } from "@react-router/dev/vite";
import { defaultClientConditions, defaultServerConditions } from "vite";
import { defineConfig } from "vitest/config";
import { BASE } from "./src/site.ts";

export default defineConfig({
  // The tests render components themselves, and the plugin does not work under Vitest
  plugins: process.env.VITEST ? [] : [reactRouter()],
  // The `deno` condition of `keri` points at its source, so that nothing has to be built first
  resolve: { conditions: ["deno", ...defaultClientConditions] },
  ssr: { resolve: { conditions: ["deno", ...defaultServerConditions] } },
  base: BASE,
  // `node_modules` and `fixtures` are outside of the root
  server: { fs: { allow: [".."] } },
  test: {
    environment: "jsdom",
    setupFiles: "./src/test-setup.ts",
    // Testing Library cleans up after each test only when `afterEach` is a global
    globals: true,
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
