import { readFile } from "node:fs/promises";

/** What `verify.ts` imports on Node. On the page it gets what is in the text box. */
export const stream = await readFile(
  new URL("../../../fixtures/credential.cesr", import.meta.url),
  "utf8",
);
