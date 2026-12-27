import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "vitest";
import { loader } from "./sitemap.ts";

describe(basename(import.meta.url), () => {
  test("should list every page", async () => {
    const xml = await loader().text();

    assert.match(xml, /<loc>https:\/\/lenkan\.dev\/keri-js\/<\/loc>/);
    assert.match(xml, /<loc>https:\/\/lenkan\.dev\/keri-js\/vlei\/<\/loc>/);
  });
});
