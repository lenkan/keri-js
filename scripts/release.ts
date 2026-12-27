import { execFileSync } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import process from "node:process";
import { latestRelease, nextVersion, release } from "./changelog.ts";

const root = resolve(import.meta.dirname, "..");

function run(command: string, ...args: string[]): string {
  return execFileSync(command, args, { cwd: root, encoding: "utf8", stdio: ["inherit", "pipe", "inherit"] });
}

if (run("git", "status", "--porcelain") !== "") {
  throw new Error("The working tree has changes");
}

run("git", "fetch", "origin");
const changelog = run("git", "show", "origin/main:CHANGELOG.md");
const version = process.argv[2] ?? nextVersion(changelog);
const released = release({ changelog, version, date: new Date().toISOString().slice(0, 10) });

const current = run("git", "branch", "--show-current").trim() || run("git", "rev-parse", "HEAD").trim();
const branch = `release/${version}`;
run("git", "switch", "--create", branch, "--no-track", "origin/main");

await writeFile(resolve(root, "CHANGELOG.md"), released);
run("git", "commit", "--message", `chore: release ${version}`, "CHANGELOG.md");
run("git", "push", "--set-upstream", "origin", branch);

const url = run(
  "gh",
  "pr",
  "create",
  "--base",
  "main",
  "--head",
  branch,
  "--title",
  `chore: release ${version}`,
  "--body",
  latestRelease(released).notes,
);

// A commit that was checked out without a branch needs --detach to go back to
run("git", "switch", ...(/^[0-9a-f]{40}$/.test(current) ? ["--detach", current] : [current]));
console.log(url.trim());
