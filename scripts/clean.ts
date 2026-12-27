import { glob, rm } from "node:fs/promises";

// Not everything in `.gitignore`, which also has `.env`.
const patterns = ["**/dist", "demo/build", "**/.react-router", "**/node_modules", "**/*.tsbuildinfo", ".venv"];

for (const pattern of patterns) {
  for await (const entry of glob(pattern)) {
    console.log(`Removing ${entry}`);
    await rm(entry, { recursive: true, force: true });
  }
}
