import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";
import { latestRelease } from "./changelog.ts";

const field = process.argv[2];

if (field !== "version" && field !== "notes") {
  console.error("Usage: node scripts/print-release.ts version|notes");
  process.exit(1);
}

const changelog = await readFile(resolve(import.meta.dirname, "..", "CHANGELOG.md"), "utf8");
console.log(latestRelease(changelog)[field]);
