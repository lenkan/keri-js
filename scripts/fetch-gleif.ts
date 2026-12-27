import { mkdir, writeFile } from "node:fs/promises";

/** One of the witnesses of each, from https://gleif-it.github.io/.well-known/oobi/index.json */
const LOGS = {
  root: "http://5.161.69.25:5623/oobi/EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2/witness",
  external: "http://65.21.253.212:5623/oobi/EINmHd5g7iV-UldkkkKyBIH052bIyxZNBn9pq-zNrYoS/witness",
  internal: "http://13.244.119.106:5623/oobi/EFcrtYzHx11TElxDmEDx355zm7nJhbmdcIluw7UMbUIL/witness",
};

const directory = new URL("../fixtures/gleif/", import.meta.url);
await mkdir(directory, { recursive: true });

for (const [name, url] of Object.entries(LOGS)) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${url} answered ${response.status}`);
  }
  await writeFile(new URL(`${name}.cesr`, directory), new Uint8Array(await response.arrayBuffer()));
}
