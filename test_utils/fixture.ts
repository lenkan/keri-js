import { readFile } from "node:fs/promises";

/** The stream in `fixtures/<name>.cesr` */
export async function readFixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../fixtures/${name}.cesr`, import.meta.url)));
}
