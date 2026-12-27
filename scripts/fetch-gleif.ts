import { mkdir, writeFile } from "node:fs/promises";

const CATALOG = "https://gleif-it.github.io/.well-known/oobi";

const IDENTIFIERS = {
  root: "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2",
  external: "EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS",
  internal: "EFcrtYzHx11TElxDmEDx355zm7nJhbmdcIluw7UMbUIL",
};

const directory = new URL("../fixtures/gleif/", import.meta.url);
await mkdir(directory, { recursive: true });

for (const [name, id] of Object.entries(IDENTIFIERS)) {
  const oobi = await get(`${CATALOG}/${id}/index.json`);
  // Not any of the witnesses: some leave out receipts, and their log does not verify to its end
  const [url] = (await oobi.json()).a.urls;
  const log = await get(url);
  await writeFile(new URL(`${name}.cesr`, directory), new Uint8Array(await log.arrayBuffer()));
}

async function get(url: string): Promise<Response> {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${url} answered ${response.status}`);
  }
  return response;
}

const date = new Date().toISOString().slice(0, 10);
await writeFile(new URL("fetched.json", directory), `{ "date": "${date}" }\n`);
