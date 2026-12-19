import { blake3 } from "@noble/hashes/blake3.js";
import { encodePrimitive } from "../cesr/internal.ts";
import { digests, encodeUtf8 } from "../cesr/main.ts";

function calculateSaid(event: Record<string, unknown>): string {
  return encodePrimitive(digests, { code: "E", value: blake3(encodeUtf8(JSON.stringify(event)), { dkLen: 32 }) });
}

export interface SaidArgs {
  labels?: string[];
}

export function saidify<T extends Record<string, unknown>>(event: T, labels?: string[]): T {
  if (!labels?.length) {
    return event;
  }

  const digest = calculateSaid(event);
  const result: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(event)) {
    if (labels.includes(key)) {
      result[key] = digest;
    } else {
      result[key] = value;
    }
  }

  return result as T;
}
