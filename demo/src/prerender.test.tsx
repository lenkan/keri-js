import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "vitest";
import { prerender } from "./prerender.tsx";

function parse(html: string): Document {
  return new DOMParser().parseFromString(html, "text/html");
}

describe(basename(import.meta.url), () => {
  test("should put the heading and the examples in the HTML of the home page", () => {
    const page = parse(prerender()["index.html"]);

    assert.equal(page.querySelector("h1")?.textContent, "keri-js");
    assert.match(page.body.textContent ?? "", /incept\(/);
  });

  test("should put the heading and the example in the HTML of the vLEI page", () => {
    const page = parse(prerender()["vlei/index.html"]);

    assert.equal(page.querySelector("h1")?.textContent, "Verify the vLEI");
    assert.match(page.body.textContent ?? "", /verify\(logs\)/);
  });
});
