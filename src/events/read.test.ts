import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { chunk } from "../../test_utils/chunk.ts";
import { readFixture } from "../../test_utils/fixture.ts";
import { bodies, indexedSig, KEY, messageOf, readAll, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { streamOf } from "../../test_utils/stream.ts";
import { decodeUtf8, Encoder, encodeBase64Int, encodeUtf8, VersionString } from "../cesr/main.ts";
import { type KeriMessage, parse, serialize } from "./main.ts";

const sig0 = indexedSig(0);
const sig1 = indexedSig(1);

function text(body: { v: string }): string {
  return decodeUtf8(serialize(body));
}

function kinds(messages: readonly KeriMessage[]): string[] {
  return messages.map((message) => message.kind);
}

async function kindOf(body: { v: string; [key: string]: unknown }): Promise<string> {
  const message = await messageOf(body);
  return message.kind;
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
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = await readAll(bytes);

      assert.ok(!kinds(expected).includes("unknown"));
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(streamOf(chunk(bytes, 100))), expected);
    });

    test("should read the groups of a key event", async () => {
      const [icp, ixn] = await readAll(await readFixture("alice"));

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
      const [icp] = await readAll(bytes);
      assert.deepEqual(icp.raw, bytes.slice(0, icp.raw.length));
      assert.equal(decodeUtf8(icp.raw.slice(0, 10)), '{"v":"KERI');
    });

    test("should read the seals of a delegated event, a registry event and a credential", async () => {
      const dip = (await readAll(await readFixture("geda"))).find(
        (message) => "t" in message.body && message.body.t === "dip",
      );
      assert.ok(dip?.kind === "key-event");
      assert.equal(dip.sourceSeals.length, 1);
      assert.equal(dip.sourceSeals[0].i, undefined);

      const messages = await readAll(await readFixture("credential"));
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
      const [grant] = await readAll(await readFixture("grant"));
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
      const [icp] = await readAll(await readFixture("cesr_20"));
      assert.ok(icp.kind === "key-event");
      assert.equal(icp.signatures.length, 1);
      assert.equal(icp.body.v, "KERICAAJSONAAEq.");
    });
  });

  describe("kinds", () => {
    test("should read an icp as a key-event", async () => {
      assert.equal(await kindOf(bodies().icp), "key-event");
    });

    test("should read a dip as a key-event", async () => {
      assert.equal(await kindOf(bodies().dip), "key-event");
    });

    test("should read an ixn as a key-event", async () => {
      assert.equal(await kindOf(bodies().ixn), "key-event");
    });

    test("should read an rot as a key-event", async () => {
      assert.equal(await kindOf(bodies().rot), "key-event");
    });

    test("should read a drt as a key-event", async () => {
      assert.equal(await kindOf(bodies().drt), "key-event");
    });

    test("should read an rct as a receipt", async () => {
      assert.equal(await kindOf(bodies().rct), "receipt");
    });

    test("should read a qry as a routed", async () => {
      assert.equal(await kindOf(bodies().qry), "routed");
    });

    test("should read an rpy as a routed", async () => {
      assert.equal(await kindOf(bodies().rpy), "routed");
    });

    test("should read an exn as a routed", async () => {
      assert.equal(await kindOf(bodies().exn), "routed");
    });

    test("should read a vcp as a registry", async () => {
      assert.equal(await kindOf(bodies().vcp), "registry");
    });

    test("should read an iss as a registry", async () => {
      assert.equal(await kindOf(bodies().iss), "registry");
    });

    test("should read an rev as a registry", async () => {
      assert.equal(await kindOf(bodies().rev), "registry");
    });

    test("should read an acdc as a credential", async () => {
      assert.equal(await kindOf(bodies().acdc), "credential");
    });

    test("should read an icp with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a"]) {
        assert.equal(await kindOf({ ...bodies().icp, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().icp, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a dip with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di"]) {
        assert.equal(await kindOf({ ...bodies().dip, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().dip, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an ixn with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "a"]) {
        assert.equal(await kindOf({ ...bodies().ixn, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().ixn, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rot with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal(await kindOf({ ...bodies().rot, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().rot, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a drt with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal(await kindOf({ ...bodies().drt, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().drt, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rct with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s"]) {
        assert.equal(await kindOf({ ...bodies().rct, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().rct, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a qry with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "dt", "r", "rr", "q"]) {
        assert.equal(await kindOf({ ...bodies().qry, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().qry, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rpy with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "dt", "r", "a"]) {
        assert.equal(await kindOf({ ...bodies().rpy, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().rpy, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an exn with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "rp", "p", "dt", "r", "q", "a", "e"]) {
        assert.equal(await kindOf({ ...bodies().exn, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().exn, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a vcp with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "ii", "s", "c", "bt", "b", "n"]) {
        assert.equal(await kindOf({ ...bodies().vcp, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().vcp, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an iss with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "ri", "dt"]) {
        assert.equal(await kindOf({ ...bodies().iss, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().iss, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rev with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "ri", "p", "dt"]) {
        assert.equal(await kindOf({ ...bodies().rev, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().rev, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an acdc with a missing or wrong field as unknown", async () => {
      for (const field of ["d", "i", "ri", "s", "a", "r"]) {
        assert.equal(await kindOf({ ...bodies().acdc, [field]: undefined }), "unknown", `without ${field}`);
        assert.equal(await kindOf({ ...bodies().acdc, [field]: 42 }), "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a list of the wrong kind as unknown", async () => {
      const { icp, ixn, exn } = bodies();

      assert.equal(await kindOf({ ...icp, k: [1] }), "unknown");
      assert.equal(await kindOf({ ...icp, a: ["x"] }), "unknown");
      assert.equal(await kindOf({ ...icp, nt: [["1"]] }), "unknown");
      assert.equal(await kindOf({ ...ixn, a: {} }), "unknown");
      assert.equal(await kindOf({ ...exn, e: [] }), "unknown");
    });

    test("should read a credential without its optional fields, and a compact one", async () => {
      const { u: _u, e: _e, ...bare } = bodies().acdc;

      assert.equal(await kindOf(bare), "credential");
      assert.equal(await kindOf({ ...bare, a: SAID, r: SAID }), "credential");
      assert.equal(await kindOf({ ...bare, u: 42 }), "unknown");
      assert.equal(await kindOf({ ...bare, e: 42 }), "unknown");
    });

    test("should read other messages as unknown", async () => {
      const { icp, acdc } = bodies();

      assert.equal(await kindOf({ ...icp, t: "xyz" }), "unknown");
      assert.equal(await kindOf({ ...icp, t: "constructor" }), "unknown");
      assert.equal(await kindOf({ ...icp, v: "ACDC10JSON000000_" }), "unknown");
      assert.equal(await kindOf({ ...acdc, v: "KERI10JSON000000_" }), "unknown");
    });

    test("should not trust the type of an unknown message", async () => {
      const [message] = await readAll(serialize({ ...bodies().icp, d: 1 }));
      assert.equal(message.kind, "unknown");
      assert.equal(message.body.d, 1);
    });
  });

  describe("streams", () => {
    const icp = text(bodies().icp);
    const ixn = text(bodies().ixn);
    const seal = `0A${"A".repeat(21)}B${SAID}`;

    test("should keep the groups after a message that are not in a group", async () => {
      const stream = encodeUtf8(`${icp}-AAC${sig0}${sig1}-GAB${seal}${ixn}-AAB${sig1}`);
      const [first, second] = await readAll(stream);

      assert.ok(first.kind === "key-event" && second.kind === "key-event");
      assert.deepEqual(first.signatures, [sig0, sig1]);
      assert.deepEqual(first.sourceSeals, [{ s: "1", d: SAID }]);
      assert.deepEqual(second.signatures, [sig1]);

      for (let cut = 0; cut <= stream.length; cut++) {
        assert.deepEqual(
          await readAll(streamOf([stream.slice(0, cut), stream.slice(cut)])),
          [first, second],
          `cut at ${cut}`,
        );
      }
    });

    test("should add up groups of the same kind", async () => {
      const [message] = await readAll(`${icp}-AAB${sig0}-AAB${sig1}`);
      assert.ok(message.kind === "key-event");
      assert.deepEqual(message.signatures, [sig0, sig1]);
    });

    test("should end a message at the next body even when its groups are in a group", async () => {
      const group = `-AAB${sig0}`;
      const [first, second] = await readAll(`${icp}-V${encodeBase64Int(group.length / 4, 2)}${group}${ixn}`);
      assert.ok(first.kind === "key-event" && first.signatures.length === 1);
      assert.ok(second.kind === "key-event" && second.signatures.length === 0);
    });

    test("should read the groups of a message on every version of the tables", async () => {
      const v2 = text({ ...bodies().icp, v: "KERICAAJSONAAAA." });
      const messages = await readAll(`${v2}-KAW${sig0}${icp}-AAB${sig1}`);

      assert.deepEqual(
        messages.map((message) => message.kind === "key-event" && message.signatures),
        [[sig0], [sig1]],
      );
    });

    test("should ignore genus codes, and groups that a kind has no use for", async () => {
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
      const messages = await readAll(`-_AAABAA${icp}${quadruples}-_AAABAA${ixn}-AAB${sig0}`);
      assert.deepEqual(kinds(messages), ["key-event", "key-event"]);
      assert.deepEqual(
        messages.map((message) => message.kind === "key-event" && message.signatures.length),
        [0, 1],
      );
    });

    test("should read a receipt and a reply with their couples", async () => {
      const couple = `-CAB${KEY}${SIGNATURE}`;
      const [receipt] = await readAll(`${text(bodies().rct)}${couple}`);
      assert.ok(receipt.kind === "receipt");
      assert.deepEqual(
        receipt.couples.map((c) => c.signature),
        [SIGNATURE],
      );

      const [reply] = await readAll(`${text(bodies().rpy)}${couple}`);
      assert.ok(reply.kind === "routed" && reply.couples.length === 1);
    });

    test("should keep the bytes of a body with spaces in it", async () => {
      const rest = `, "t":"rpy", "d":"${SAID}", "dt":"", "r":"", "a":{"b":1, "10":2, "2":3}}`;
      const spaced = bodyWith(rest);
      const [message] = await readAll(spaced);

      assert.equal(message.kind, "routed");
      assert.equal(decodeUtf8(message.raw), spaced);
    });

    test("should throw on attachments without a message", async () => {
      await assert.rejects(readAll(`-AAB${sig0}`), /before a message/);
      await assert.rejects(readAll(`-_AAABAA-AAB${sig0}${icp}`), /before a message/);
    });

    test("should throw on a body that is not JSON, or not an object", async () => {
      await assert.rejects(readAll(bodyWith(",xx}")), SyntaxError);
      await assert.rejects(readAll(bodyWith("] ")), SyntaxError);
    });

    test("should throw on an unfinished message or group", async () => {
      await assert.rejects(readAll(icp.slice(0, -1)), /Unexpected end of input/);
      await assert.rejects(readAll(`${icp}-AAB${sig0.slice(0, -1)}`), /Unexpected end of input/);
      await assert.rejects(readAll(`${icp}-AAB${sig0}!!!!`), /Expected a count code/);
    });

    test("should read nothing from an empty stream", async () => {
      assert.deepEqual(await readAll(""), []);
      assert.deepEqual(await readAll(new Uint8Array(0)), []);
    });

    test("should read from every kind of input", async () => {
      const stream = `${icp}-AAB${sig0}${ixn}`;
      const bytes = encodeUtf8(stream);
      const expected = await readAll(stream);

      assert.deepEqual(await Array.fromAsync(parse(stream)), expected);
      assert.deepEqual(await Array.fromAsync(parse(bytes)), expected);
      assert.deepEqual(await Array.fromAsync(parse(streamOf(chunk(bytes, 50)))), expected);
      assert.deepEqual(await Array.fromAsync(parse(new Response(stream).body ?? "")), expected);
    });

    test("should read the messages before a malformed one when streaming", async () => {
      const stream = streamOf([encodeUtf8(`${icp}-AAB${sig0}${ixn}`), encodeUtf8("!!!!")]);
      const messages: KeriMessage[] = [];
      await assert.rejects(async () => {
        for await (const message of parse(stream)) {
          messages.push(message);
        }
      }, /Expected a count code/);
      assert.equal(messages.length, 1);
    });
  });

  describe("embeds", () => {
    test("should leave out what is not a message", async () => {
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
      const [message] = await readAll(serialize(body));
      assert.ok(message.kind === "routed");
      assert.deepEqual(Object.keys(message.embeds), ["bad"]);
      assert.equal(message.embeds.bad.kind, "unknown");
    });

    test("should read embedded messages of any protocol", async () => {
      const body = { ...bodies().exn, e: { acdc: bodies().acdc, ixn: bodies().ixn } };
      const [message] = await readAll(serialize(body));
      assert.ok(message.kind === "routed");
      assert.equal(message.embeds.acdc.kind, "credential");
      assert.equal(message.embeds.ixn.kind, "key-event");
      assert.deepEqual(message.embeds.ixn.body, JSON.parse(decodeUtf8(serialize(bodies().ixn))));
    });

    test("should only read embeds of an exchange", async () => {
      const [reply] = await readAll(serialize({ ...bodies().rpy, e: { x: bodies().ixn } }));
      assert.ok(reply.kind === "routed");
      assert.deepEqual(reply.embeds, {});
    });

    test("should not follow embeds deeper than 8 levels", async () => {
      let depth = 0;
      for (
        let message: KeriMessage | undefined = (await readAll(serialize(nestedExchange(12))))[0];
        message?.kind === "routed";
      ) {
        depth++;
        message = message.embeds.x;
      }
      assert.equal(depth, 9);
    });
  });
});
