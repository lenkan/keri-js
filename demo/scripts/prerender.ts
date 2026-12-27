import { readFile, writeFile } from "node:fs/promises";

const EMPTY = '<div id="root"></div>';

const { prerender } = await import(new URL("../node_modules/.prerender/prerender.js", import.meta.url).href);

for (const [path, html] of Object.entries(prerender())) {
  const file = new URL(`../dist/${path}`, import.meta.url);
  const template = await readFile(file, "utf8");
  if (!template.includes(EMPTY)) {
    throw new Error(`${path} has no ${EMPTY}`);
  }

  // A function, since `$` in a replacement string is special
  await writeFile(
    file,
    template.replace(EMPTY, () => `<div id="root">${html}</div>`),
  );
}
