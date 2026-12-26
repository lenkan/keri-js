import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { acdcV1 } from "./acdc-v1.ts";
import type { Fields, ProtocolVersion } from "./field.ts";
import { keriV1 } from "./keri-v1.ts";
import { keriV2 } from "./keri-v2.ts";

interface DumpedMessage {
  fields: string[];
  optional: string[];
  saids: string[];
  strict: boolean;
}

interface Dump {
  keripy: string;
  protocols: Record<string, Record<string, Record<string, DumpedMessage>>>;
}

async function dump(version: string): Promise<Dump> {
  const url = new URL(`../../../../fixtures/fields/keri-${version}.json`, import.meta.url);
  return JSON.parse(await readFile(url, "utf8"));
}

/** `d* i kt u?`, where `*` is a SAID and `?` is optional */
function describeFields(labels: string[], saids: string[], optional: string[]): string {
  return labels
    .map((label) => `${label}${saids.includes(label) ? "*" : ""}${optional.includes(label) ? "?" : ""}`)
    .join(" ");
}

function describeOurs(fields: Fields): string {
  const labels = Object.keys(fields);
  return describeFields(
    labels,
    labels.filter((label) => fields[label].said),
    labels.filter((label) => "optional" in fields[label]),
  );
}

/** KERIpy has a message without a type under the empty string. */
function messageTypes(version: ProtocolVersion): string[] {
  return Object.values(version.messages).map(({ fields }) => String(fields.t?.value ?? ""));
}

/** Differences are listed as `type: ours -> theirs` */
function diff(version: ProtocolVersion, dump: Dump): string[] {
  const types = messageTypes(version);
  const ours = new Map(
    Object.values(version.messages).map(({ fields }, index) => [types[index], describeOurs(fields)]),
  );
  const theirs = new Map(
    Object.entries(dump.protocols[version.protocol][version.major]).map(([type, message]) => [
      type,
      describeFields(message.fields, message.saids, message.optional),
    ]),
  );

  return [...new Set([...ours.keys(), ...theirs.keys()])]
    .filter((type) => ours.get(type) !== theirs.get(type))
    .sort()
    .map((type) => `${type}: ${ours.get(type) ?? "-"} -> ${theirs.get(type) ?? "-"}`);
}

describe(basename(import.meta.url), () => {
  // Its v2 is incompatible with the spec, so only v1 is compared.
  describe("KERIpy 1.3.6", () => {
    test("should have the known differences in KERI v1", async () => {
      assert.deepEqual(diff(keriV1, await dump("1.3.6")), [
        "bar: - -> v t d* dt r a",
        "bis: - -> v t d* i ii s ra dt",
        "brv: - -> v t d* i s p ra dt",
        "pro: - -> v t d* dt r rr q",
        "vrt: - -> v t d* i p s bt br ba",
      ]);
    });

    test("should have the known differences in ACDC v1", async () => {
      assert.deepEqual(diff(acdcV1, await dump("1.3.6")), [
        ": v d* u? i ri? s a e? r? -> v d* u? i ri? s a? A? e? r?",
        "ace: - -> v t d* u? i ri? s a? A? e? r?",
      ]);
    });
  });

  describe("KERIpy 2.1.0.dev3", () => {
    test("should have the known differences in KERI v1", async () => {
      assert.deepEqual(diff(keriV1, await dump("2.1.0.dev3")), [
        "bar: - -> v t d* dt r a",
        "bis: - -> v t d* i ii s ra dt",
        "brv: - -> v t d* i s p ra dt",
        "pro: - -> v t d* dt r rr q",
        "vrt: - -> v t d* i p s bt br ba",
      ]);
    });

    test("should have the known differences in KERI v2", async () => {
      assert.deepEqual(diff(keriV2, await dump("2.1.0.dev3")), [
        "bar: - -> v t d* i dt r a",
        "pro: - -> v t d* i dt r rr q",
      ]);
    });

    test("should have the known differences in ACDC v1", async () => {
      assert.deepEqual(diff(acdcV1, await dump("2.1.0.dev3")), [
        ": v d* u? i ri? s a e? r? -> v d* u? i ri? s a? A? e? r?",
        "ace: - -> v t d* u? i ri? s a? A? e? r?",
      ]);
    });
  });

  test("should have strict fields in every message that we declare", async () => {
    const { protocols } = await dump("2.1.0.dev3");
    const declared = [keriV1, keriV2, acdcV1].flatMap((version: ProtocolVersion) =>
      messageTypes(version).map((type) => protocols[version.protocol][version.major][type]),
    );
    assert.ok(declared.every((message) => message.strict));
  });

  test("should declare each type once in a version", () => {
    assert.equal(new Set(messageTypes(keriV1)).size, Object.keys(keriV1.messages).length);
    assert.equal(new Set(messageTypes(keriV2)).size, Object.keys(keriV2.messages).length);
    assert.equal(new Set(messageTypes(acdcV1)).size, Object.keys(acdcV1.messages).length);
  });
});
