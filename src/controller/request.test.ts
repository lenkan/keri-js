import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { generateKeyPair, Identifier } from "../core/main.ts";
import { createRequest } from "./request.ts";

describe(basename(import.meta.url), () => {
  test("should name the destination", () => {
    const { message } = Identifier.incept({ keys: [generateKeyPair().publicKey], next: [] });

    const { headers } = createRequest("http://localhost", message, { destination: "B_witness" });

    assert.equal(headers.get("CESR-DESTINATION"), "B_witness");
  });

  test("should have no destination when none is given", () => {
    const { message } = Identifier.incept({ keys: [generateKeyPair().publicKey], next: [] });

    const { headers } = createRequest("http://localhost", message);

    assert.equal(headers.has("CESR-DESTINATION"), false);
  });
});
