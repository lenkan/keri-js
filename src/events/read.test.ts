import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { bodies, indexedSig, KEY, messageOf, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { decodeUtf8, Encoder, encodeBase64Int, encodeUtf8, VersionString } from "../cesr/main.ts";
import { type KeriMessage, MessageReader, parse, parseAll, serialize } from "./main.ts";

const sig0 = indexedSig(0);
const sig1 = indexedSig(1);

function text(body: { v: string }): string {
  return decodeUtf8(serialize(body));
}

function kinds(messages: readonly KeriMessage[]): string[] {
  return messages.map((message) => message.kind);
}

function readChunks(chunks: Uint8Array[]): KeriMessage[] {
  const reader = new MessageReader();
  const messages = chunks.flatMap((bytes) => reader.push(bytes));
  return [...messages, ...reader.end()];
}

/** A body of exactly this text after the version string, so that it can be malformed */
function bodyWith(rest: string): string {
  const size = `{"v":"KERI10JSON000000_"${rest}`.length;
  return `{"v":"${new VersionString({ protocol: "KERI", size }).text}"${rest}`;
}

function nestedExchange(depth: number): { v: string; [key: string]: unknown } {
  return { ...bodies().exn, e: depth === 0 ? {} : { x: nestedExchange(depth - 1) } };
}

describe(basename(import.meta.url), () => {
  describe("fixtures", () => {
    test("should read alice in chunks", async () => {
      const bytes = await readFixture("alice");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = parseAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(readChunks(chunk(bytes, 1)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 7)), expected);
      assert.deepEqual(readChunks(chunk(bytes, 100)), expected);
    });

    test("should read the groups of a key event", async () => {
      const [icp, ixn] = parseAll(await readFixture("alice"));

      assert.equal(icp.kind, "key-event");
      assert.equal(icp.body.t, "icp");
      assert.deepEqual(icp.signatures, [
        "AABNdZWH0GbClYvhaOCeFDVU5ZzfK8fyYV9bRkPy-be92qcPT51PpbAKqleKJ0He9OiwYVQ5sYHUzC7RfUsUQyEE",
      ]);
      assert.equal(icp.witnessSignatures.length, 2);
      assert.deepEqual(icp.firstSeen, { fn: "0", dt: "2025-02-01T12:03:46.247069+00:00" });
      assert.equal(ixn.kind, "key-event");
      assert.equal(ixn.body.t, "ixn");
    });

    test("should keep the received bytes", async () => {
      const bytes = await readFixture("alice");
      const [icp] = parseAll(bytes);
      assert.deepEqual(icp.raw, bytes.slice(0, icp.raw.length));
      assert.equal(decodeUtf8(icp.raw.slice(0, 10)), '{"v":"KERI');
    });

    test("should read the seals of a delegated event, a registry event and a credential", async () => {
      const dip = parseAll(await readFixture("geda")).find(
        (message) => "t" in message.body && message.body.t === "dip",
      );
      assert.ok(dip?.kind === "key-event");
      assert.equal(dip.sourceSeals.length, 1);
      assert.equal(dip.sourceSeals[0].i, undefined);

      const messages = parseAll(await readFixture("credential"));
      assert.deepEqual(kinds(messages), ["key-event", "key-event", "key-event", "registry", "registry", "credential"]);
      const [, , , vcp, , acdc] = messages;
      assert.ok(vcp.kind === "registry" && vcp.sourceSeals[0].i === undefined);
      assert.ok(acdc.kind === "credential");
      assert.deepEqual(acdc.sourceSeals, [
        {
          i: "EKBG6wNsN9iT_gujAjOytqAyQdwtA24qc5C96xgu6Qy9",
          s: "0",
          d: "EEUs6vfVMrXAwWmJAKX1yWtQTJ6AhCIEQF1K_HEXdNLC",
        },
      ]);
    });

    test("should read the endorsements and embeds of an exchange", async () => {
      const [grant] = parseAll(await readFixture("grant"));
      assert.ok(grant.kind === "routed");
      assert.equal(grant.endorsements.length, 1);
      assert.deepEqual(grant.endorsements[0].establishment, {
        s: "0",
        d: "EDGJXBwhWweT2nQpMiMPt7F9k1nybWCoiPvFp04acnuu",
      });
      assert.deepEqual(Object.keys(grant.embeds), ["evt"]);

      const { evt } = grant.embeds;
      assert.ok(evt.kind === "routed");
      assert.deepEqual(
        Object.entries(evt.embeds).map(([label, embed]) => [label, embed.kind]),
        [
          ["acdc", "credential"],
          ["iss", "registry"],
          ["anc", "key-event"],
        ],
      );
      assert.equal(evt.endorsements.length, 1);

      const { anc, acdc } = evt.embeds;
      assert.ok(anc.kind === "key-event" && anc.signatures.length === 1 && anc.witnessSignatures.length === 1);
      assert.ok(acdc.kind === "credential" && acdc.sourceSeals.length === 1);
    });

    test("should read the groups of the version 2 stream", async () => {
      const [icp] = parseAll(await readFixture("cesr_20"));
      assert.ok(icp.kind === "key-event");
      assert.equal(icp.signatures.length, 1);
      assert.equal(icp.body.v, "KERICAAJSONAAEq.");
    });
  });

  describe("kinds", () => {
    test("should read an icp as a key-event", () => {
      assert.equal(messageOf(bodies().icp).kind, "key-event");
    });

    test("should read a dip as a key-event", () => {
      assert.equal(messageOf(bodies().dip).kind, "key-event");
    });

    test("should read an ixn as a key-event", () => {
      assert.equal(messageOf(bodies().ixn).kind, "key-event");
    });

    test("should read an rot as a key-event", () => {
      assert.equal(messageOf(bodies().rot).kind, "key-event");
    });

    test("should read a drt as a key-event", () => {
      assert.equal(messageOf(bodies().drt).kind, "key-event");
    });

    test("should read an rct as a receipt", () => {
      assert.equal(messageOf(bodies().rct).kind, "receipt");
    });

    test("should read a qry as a routed", () => {
      assert.equal(messageOf(bodies().qry).kind, "routed");
    });

    test("should read an rpy as a routed", () => {
      assert.equal(messageOf(bodies().rpy).kind, "routed");
    });

    test("should read an exn as a routed", () => {
      assert.equal(messageOf(bodies().exn).kind, "routed");
    });

    test("should read a vcp as a registry", () => {
      assert.equal(messageOf(bodies().vcp).kind, "registry");
    });

    test("should read an iss as a registry", () => {
      assert.equal(messageOf(bodies().iss).kind, "registry");
    });

    test("should read an rev as a registry", () => {
      assert.equal(messageOf(bodies().rev).kind, "registry");
    });

    test("should read an acdc as a credential", () => {
      assert.equal(messageOf(bodies().acdc).kind, "credential");
    });

    test("should read an icp with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a"]) {
        assert.equal(messageOf({ ...bodies().icp, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().icp, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a dip with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di"]) {
        assert.equal(messageOf({ ...bodies().dip, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().dip, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an ixn with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "p", "a"]) {
        assert.equal(messageOf({ ...bodies().ixn, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().ixn, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rot with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal(messageOf({ ...bodies().rot, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().rot, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a drt with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal(messageOf({ ...bodies().drt, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().drt, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rct with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s"]) {
        assert.equal(messageOf({ ...bodies().rct, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().rct, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a qry with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "dt", "r", "rr", "q"]) {
        assert.equal(messageOf({ ...bodies().qry, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().qry, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rpy with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "dt", "r", "a"]) {
        assert.equal(messageOf({ ...bodies().rpy, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().rpy, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an exn with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "rp", "p", "dt", "r", "q", "a", "e"]) {
        assert.equal(messageOf({ ...bodies().exn, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().exn, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a vcp with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "ii", "s", "c", "bt", "b", "n"]) {
        assert.equal(messageOf({ ...bodies().vcp, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().vcp, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an iss with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "ri", "dt"]) {
        assert.equal(messageOf({ ...bodies().iss, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().iss, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rev with a missing or wrong field as unknown", () => {
      for (const field of ["t", "d", "i", "s", "ri", "p", "dt"]) {
        assert.equal(messageOf({ ...bodies().rev, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().rev, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an acdc with a missing or wrong field as unknown", () => {
      for (const field of ["d", "i", "ri", "s", "a", "r"]) {
        assert.equal(messageOf({ ...bodies().acdc, [field]: undefined }).kind, "unknown", `without ${field}`);
        assert.equal(messageOf({ ...bodies().acdc, [field]: 42 }).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a list of the wrong kind as unknown", () => {
      const { icp, ixn, exn } = bodies();

      assert.equal(messageOf({ ...icp, k: [1] }).kind, "unknown");
      assert.equal(messageOf({ ...icp, a: ["x"] }).kind, "unknown");
      assert.equal(messageOf({ ...icp, nt: [["1"]] }).kind, "unknown");
      assert.equal(messageOf({ ...ixn, a: {} }).kind, "unknown");
      assert.equal(messageOf({ ...exn, e: [] }).kind, "unknown");
    });

    test("should read a credential without its optional fields, and a compact one", () => {
      const { u: _u, e: _e, ...bare } = bodies().acdc;

      assert.equal(messageOf(bare).kind, "credential");
      assert.equal(messageOf({ ...bare, a: SAID, r: SAID }).kind, "credential");
      assert.equal(messageOf({ ...bare, u: 42 }).kind, "unknown");
      assert.equal(messageOf({ ...bare, e: 42 }).kind, "unknown");
    });

    test("should read other messages as unknown", () => {
      const { icp, acdc } = bodies();

      assert.equal(messageOf({ ...icp, t: "xyz" }).kind, "unknown");
      assert.equal(messageOf({ ...icp, t: "constructor" }).kind, "unknown");
      assert.equal(messageOf({ ...icp, v: "ACDC10JSON000000_" }).kind, "unknown");
      assert.equal(messageOf({ ...acdc, v: "KERI10JSON000000_" }).kind, "unknown");
    });

    test("should not trust the type of an unknown message", () => {
      const [message] = parseAll(serialize({ ...bodies().icp, d: 1 }));
      assert.equal(message.kind, "unknown");
      assert.equal(message.body.d, 1);
    });
  });

  describe("streams", () => {
    const icp = text(bodies().icp);
    const ixn = text(bodies().ixn);
    const seal = `0A${"A".repeat(21)}B${SAID}`;

    test("should keep the groups after a message that are not in a group", () => {
      const stream = encodeUtf8(`${icp}-AAC${sig0}${sig1}-GAB${seal}${ixn}-AAB${sig1}`);
      const [first, second] = parseAll(stream);

      assert.ok(first.kind === "key-event" && second.kind === "key-event");
      assert.deepEqual(first.signatures, [sig0, sig1]);
      assert.deepEqual(first.sourceSeals, [{ s: "1", d: SAID }]);
      assert.deepEqual(second.signatures, [sig1]);

      for (let cut = 0; cut <= stream.length; cut++) {
        assert.deepEqual(readChunks([stream.slice(0, cut), stream.slice(cut)]), [first, second], `cut at ${cut}`);
      }
    });

    test("should add up groups of the same kind", () => {
      const [message] = parseAll(`${icp}-AAB${sig0}-AAB${sig1}`);
      assert.ok(message.kind === "key-event");
      assert.deepEqual(message.signatures, [sig0, sig1]);
    });

    test("should end a message at the next body even when its groups are in a group", () => {
      const group = `-AAB${sig0}`;
      const [first, second] = parseAll(`${icp}-V${encodeBase64Int(group.length / 4, 2)}${group}${ixn}`);
      assert.ok(first.kind === "key-event" && first.signatures.length === 1);
      assert.ok(second.kind === "key-event" && second.signatures.length === 0);
    });

    test("should read the groups of a message on every version of the tables", () => {
      const v2 = text({ ...bodies().icp, v: "KERICAAJSONAAAA." });
      const messages = parseAll(`${v2}-KAW${sig0}${icp}-AAB${sig1}`);

      assert.deepEqual(
        messages.map((message) => message.kind === "key-event" && message.signatures),
        [[sig0], [sig1]],
      );
    });

    test("should ignore genus codes, and groups that a kind has no use for", () => {
      const encoder = new Encoder();
      const quadruples = decodeUtf8(
        encoder.encode([
          {
            type: "group",
            name: "TransReceiptQuadruples",
            items: [
              {
                prefix: { code: "D", value: new Uint8Array(32) },
                snu: { code: "0A", value: 1n },
                digest: { code: "E", value: new Uint8Array(32) },
                sig: { code: "A", value: new Uint8Array(64), index: 0, ondex: 0 },
              },
            ],
          },
        ]),
      );
      const messages = parseAll(`-_AAABAA${icp}${quadruples}-_AAABAA${ixn}-AAB${sig0}`);
      assert.deepEqual(kinds(messages), ["key-event", "key-event"]);
      assert.deepEqual(
        messages.map((message) => message.kind === "key-event" && message.signatures.length),
        [0, 1],
      );
    });

    test("should read a receipt and a reply with their couples", () => {
      const couple = `-CAB${KEY}${SIGNATURE}`;
      const [receipt] = parseAll(`${text(bodies().rct)}${couple}`);
      assert.ok(receipt.kind === "receipt");
      assert.deepEqual(
        receipt.couples.map((c) => c.signature),
        [SIGNATURE],
      );

      const [reply] = parseAll(`${text(bodies().rpy)}${couple}`);
      assert.ok(reply.kind === "routed" && reply.couples.length === 1);
    });

    test("should keep the bytes of a body with spaces in it", () => {
      const rest = `, "t":"rpy", "d":"${SAID}", "dt":"", "r":"", "a":{"b":1, "10":2, "2":3}}`;
      const spaced = bodyWith(rest);
      const [message] = parseAll(spaced);

      assert.equal(message.kind, "routed");
      assert.equal(decodeUtf8(message.raw), spaced);
    });

    test("should throw on attachments without a message", () => {
      assert.throws(() => parseAll(`-AAB${sig0}`), /before a message/);
      assert.throws(() => parseAll(`-_AAABAA-AAB${sig0}${icp}`), /before a message/);
    });

    test("should throw on a body that is not JSON, or not an object", () => {
      assert.throws(() => parseAll(bodyWith(",xx}")), SyntaxError);
      assert.throws(() => parseAll(bodyWith("] ")), SyntaxError);
    });

    test("should throw on an unfinished message or group", () => {
      assert.throws(() => parseAll(icp.slice(0, -1)), /Unexpected end of input/);
      assert.throws(() => parseAll(`${icp}-AAB${sig0.slice(0, -1)}`), /Unexpected end of input/);
      assert.throws(() => parseAll(`${icp}-AAB${sig0}!!!!`), /Expected a count code/);
    });

    test("should read nothing from an empty stream", () => {
      assert.deepEqual(parseAll(""), []);
      assert.deepEqual(parseAll(new Uint8Array(0)), []);
    });

    test("should read from every kind of input", async () => {
      const stream = `${icp}-AAB${sig0}${ixn}`;
      const bytes = encodeUtf8(stream);
      const expected = parseAll(stream);

      async function* chunks() {
        yield* chunk(bytes, 50);
      }

      assert.deepEqual(await Array.fromAsync(parse(stream)), expected);
      assert.deepEqual(await Array.fromAsync(parse(bytes)), expected);
      assert.deepEqual(await Array.fromAsync(parse(chunks())), expected);
      assert.deepEqual(await Array.fromAsync(parse(new Response(stream).body ?? "")), expected);
    });

    test("should read the messages before a malformed one when streaming", async () => {
      async function* chunks() {
        yield encodeUtf8(`${icp}-AAB${sig0}${ixn}`);
        yield encodeUtf8("!!!!");
      }

      const messages: KeriMessage[] = [];
      await assert.rejects(async () => {
        for await (const message of parse(chunks())) {
          messages.push(message);
        }
      }, /Expected a count code/);
      assert.equal(messages.length, 1);
    });
  });

  describe("embeds", () => {
    test("should leave out what is not a message", () => {
      const body = {
        ...bodies().exn,
        e: {
          d: SAID,
          text: "x",
          list: [1],
          noversion: { d: SAID },
          broken: { v: "nonsense" },
          bad: { v: "KERI10JSON000000_" },
        },
      };
      const [message] = parseAll(serialize(body));
      assert.ok(message.kind === "routed");
      assert.deepEqual(Object.keys(message.embeds), ["bad"]);
      assert.equal(message.embeds.bad.kind, "unknown");
    });

    test("should read embedded messages of any protocol", () => {
      const body = { ...bodies().exn, e: { acdc: bodies().acdc, ixn: bodies().ixn } };
      const [message] = parseAll(serialize(body));
      assert.ok(message.kind === "routed");
      assert.equal(message.embeds.acdc.kind, "credential");
      assert.equal(message.embeds.ixn.kind, "key-event");
      assert.deepEqual(message.embeds.ixn.body, JSON.parse(decodeUtf8(serialize(bodies().ixn))));
    });

    test("should only read embeds of an exchange", () => {
      const [reply] = parseAll(serialize({ ...bodies().rpy, e: { x: bodies().ixn } }));
      assert.ok(reply.kind === "routed");
      assert.deepEqual(reply.embeds, {});
    });

    test("should not follow embeds deeper than 8 levels", () => {
      let depth = 0;
      for (
        let message: KeriMessage | undefined = parseAll(serialize(nestedExchange(12)))[0];
        message?.kind === "routed";
      ) {
        depth++;
        message = message.embeds.x;
      }
      assert.equal(depth, 9);
    });
  });
});
