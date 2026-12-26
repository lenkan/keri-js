import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import debug from "debug";
import { generateKeyPair } from "../src/core/main.ts";
import { MemoryStore } from "../src/store/main.ts";
import { type Logger, Witness } from "../src/witness/main.ts";
import { createListener } from "../test_utils/serve.ts";

const KLI = join(dirname(fileURLToPath(import.meta.url)), "..", ".venv/bin/kli");

export interface WitnessEndpoint {
  aid: string;
  url: string;
  /** The OOBI KERIpy resolves to learn this witness. */
  oobi: string;
}

const log = debug("witness");
const logger: Logger | undefined = log.enabled
  ? {
      debug: (msg, meta) => log(msg, meta ?? ""),
      info: (msg, meta) => log(msg, meta ?? ""),
      warn: (msg, meta) => log(msg, meta ?? ""),
      error: (msg, meta) => log(msg, meta ?? ""),
    }
  : undefined;

/**
 * A witness on its own ephemeral port. The socket binds before the `Witness` is
 * built because the `/loc/scheme` reply is signed over the URL, and KERIpy dials
 * whatever that reply carries — a placeholder port would be baked in and never
 * reached.
 */
export async function startWitness(opts: { signal?: AbortSignal } = {}): Promise<WitnessEndpoint> {
  const server = createServer();

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, () => resolve());
  });

  const { port } = server.address() as AddressInfo;
  const url = `http://localhost:${port}`;

  const witness = new Witness({
    privateKey: generateKeyPair().privateKey,
    url,
    store: new MemoryStore(),
    logger,
  });

  server.on("request", createListener(witness.fetch));
  opts.signal?.addEventListener("abort", () => server.close(), { once: true });

  return { aid: witness.id, url, oobi: `${url}/oobi/${witness.id}` };
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** A witness of KERIpy. It only says where it is, in a signed reply at its OOBI, when a config file tells it. */
export async function startKeripyWitness(opts: { signal: AbortSignal }): Promise<WitnessEndpoint> {
  const name = `test_${randomBytes(4).toString("hex")}`;
  const [http, tcp] = [await freePort(), await freePort()];
  const url = `http://127.0.0.1:${http}`;

  const configDir = await mkdtemp(join(tmpdir(), "keri-witness-"));
  const dt = "2026-01-01T00:00:00.000000+00:00";
  await mkdir(join(configDir, "keri/cf/main"), { recursive: true });
  await writeFile(
    join(configDir, "keri/cf/main", `${name}.json`),
    JSON.stringify({ dt, [name]: { dt, curls: [`${url}/`] } }),
  );

  const child = spawn(
    KLI,
    [
      ...["witness", "start", "--name", name, "--alias", name, "--http", `${http}`, "--tcp", `${tcp}`],
      ...["--config-dir", configDir, "--config-file", name],
    ],
    { stdio: "ignore" },
  );
  opts.signal.addEventListener("abort", () => child.kill(), { once: true });

  for (let attempt = 0; attempt < 100; attempt++) {
    const response = await fetch(`${url}/oobi`).catch(() => null);
    const aid = response?.headers.get("Keri-Aid");
    await response?.body?.cancel();
    if (aid) {
      return { aid, url, oobi: `${url}/oobi/${aid}` };
    }
    await sleep(200);
  }
  throw new Error("The KERIpy witness did not start");
}
