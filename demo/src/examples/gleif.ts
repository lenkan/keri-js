import { readFile } from "node:fs/promises";

const names = ["root", "external", "internal"];
const files = names.map((name) =>
  readFile(
    new URL(`../../../fixtures/gleif/${name}.cesr`, import.meta.url),
    "utf8",
  ),
);

/** What `delegation.ts` imports on Node. On the page it gets the same logs. */
export const logs = (await Promise.all(files)).join("");
