import * as keri from "keri";
import * as cesr from "keri/cesr";
import * as controller from "keri/controller";
import * as ipex from "keri/ipex";
import * as store from "keri/store";
import * as witness from "keri/witness";
import { formatLine } from "./format.ts";
import { describeError, resolveImports } from "./modules.ts";
import type { RunnerMessage, RunRequest } from "./run.ts";

const MAX_LINES = 500;

const modules = {
  keri,
  "keri/cesr": cesr,
  "keri/ipex": ipex,
  "keri/store": store,
  "keri/controller": controller,
  "keri/witness": witness,
};
// The modules below are text, and can only reach the bundled library through a global
Object.assign(globalThis, { __modules: modules });

function send(message: RunnerMessage): void {
  postMessage(message);
}

function createModuleUrl(text: string): string {
  return URL.createObjectURL(new Blob([text], { type: "text/javascript" }));
}

function exportNames(specifier: string, names: readonly string[]): string {
  const source = `globalThis.__modules[${JSON.stringify(specifier)}]`;
  return names.map((name) => `export const ${name} = ${source}.${name};`).join("\n");
}

let lines = 0;

function print(...values: unknown[]): void {
  lines += 1;
  if (lines > MAX_LINES) {
    throw new Error(`Printed more than ${MAX_LINES} lines`);
  }
  send({ kind: "line", text: formatLine(values) });
}

// Not `debug`, which the dev server of Vite uses for its own messages
Object.assign(console, { log: print, info: print, warn: print, error: print });

addEventListener("message", async ({ data }: MessageEvent<RunRequest>) => {
  send({ kind: "started" });

  const urls = new Map<string, string>();
  for (const [specifier, module] of Object.entries(modules)) {
    urls.set(specifier, createModuleUrl(exportNames(specifier, Object.keys(module))));
  }
  for (const [specifier, text] of Object.entries(data.files)) {
    urls.set(specifier, createModuleUrl(text));
  }

  const codeUrl = createModuleUrl(resolveImports(data.code, urls));
  try {
    await import(/* @vite-ignore */ codeUrl);
    send({ kind: "finished" });
  } catch (error) {
    send({ kind: "failed", reason: describeError(error, urls, codeUrl) });
  }
});
