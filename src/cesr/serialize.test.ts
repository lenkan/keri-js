import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { Decoder } from "./decoder.ts";
import { serialize } from "./serialize.ts";
import { decodeUtf8 } from "./utf8.ts";

describe(basename(import.meta.url), () => {
  test("should write the size in a legacy version string", () => {
    assert.equal(decodeUtf8(serialize({ v: "KERI10JSON000000_", a: 1 })), '{"v":"KERI10JSON00001f_","a":1}');
  });

  test("should write the size in a version 2 string", () => {
    assert.equal(decodeUtf8(serialize({ v: "KERICAACAAJSONAAAA.", a: 1 })), '{"v":"KERICAACAAJSONAAAh.","a":1}');
  });

  test("should replace a size that is wrong", () => {
    assert.equal(decodeUtf8(serialize({ v: "KERI10JSONffffff_", a: 1 })), '{"v":"KERI10JSON00001f_","a":1}');
  });

  test("should count bytes, and not characters", () => {
    const raw = serialize({ v: "KERI10JSON000000_", name: "Åsa" });

    const [frame] = new Decoder().decode(raw);

    assert.ok(frame.type === "body");
    assert.equal(frame.version.size, raw.length);
    assert.deepEqual(frame.raw, raw);
  });
});
