import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { bodies, indexedSig, KEY, SAID, SIGNATURE } from "../../test_utils/samples.ts";
import { decodeUtf8, Encoder, encodeBase64Int, encodeUtf8 } from "../cesr/main.ts";
import { type KeriMessage, MessageReader, parse, parseAll, serialize } from "./main.ts";

const FIXTURES = [
  "alice",
  "cesr_20",
  "credential",
  "delegated",
  "geda",
  "grant",
  "mailbox",
  "witness",
  "credentials/keri-1.3.6/chained",
];

async function fixture(name: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(new URL(`../../fixtures/${name}.cesr`, import.meta.url)));
}

const text = (body: { v: string }) => decodeUtf8(serialize(body));
const sig0 = indexedSig(0);
const sig1 = indexedSig(1);
const kinds = (messages: readonly KeriMessage[]) => messages.map((message) => message.kind);

function readChunked(bytes: Uint8Array, cuts: number[]): KeriMessage[] {
  const reader = new MessageReader();
  const ends = [...cuts, bytes.length];
  const messages = ends.flatMap((end, i) => reader.push(bytes.slice(cuts[i - 1] ?? 0, end)));
  return [...messages, ...reader.end()];
}

describe(basename(import.meta.url), () => {
  describe("fixtures", () => {
    for (const name of FIXTURES) {
      test(`should read ${name} however it is chunked`, async () => {
        const bytes = await fixture(name);
        const expected = parseAll(bytes);

        assert.ok(expected.length > 0);
        assert.ok(expected.every((message) => message.kind !== "unknown"));

        for (const size of [1, 7, 100]) {
          const cuts = Array.from({ length: Math.ceil(bytes.length / size) - 1 }, (_, i) => (i + 1) * size);
          assert.deepEqual(readChunked(bytes, cuts), expected);
        }
      });
    }

    test("should read the groups of a key event", async () => {
      const [icp, ixn] = parseAll(await fixture("alice"));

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
      const bytes = await fixture("alice");
      const [icp] = parseAll(bytes);
      assert.deepEqual(icp.raw, bytes.slice(0, icp.raw.length));
      assert.equal(decodeUtf8(icp.raw.slice(0, 10)), '{"v":"KERI');
    });

    test("should read the seals of a delegated event, a registry event and a credential", async () => {
      const dip = parseAll(await fixture("geda")).find((message) => "t" in message.body && message.body.t === "dip");
      assert.ok(dip?.kind === "key-event");
      assert.equal(dip.sourceSeals.length, 1);
      assert.equal(dip.sourceSeals[0].i, undefined);

      const messages = parseAll(await fixture("credential"));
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
      const [grant] = parseAll(await fixture("grant"));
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
      const [icp] = parseAll(await fixture("cesr_20"));
      assert.ok(icp.kind === "key-event");
      assert.equal(icp.signatures.length, 1);
      assert.equal(icp.body.v, "KERICAAJSONAAEq.");
    });
  });

  describe("kinds", () => {
    const expected = {
      icp: "key-event",
      dip: "key-event",
      ixn: "key-event",
      rot: "key-event",
      drt: "key-event",
      rct: "receipt",
      qry: "routed",
      rpy: "routed",
      exn: "routed",
      vcp: "registry",
      iss: "registry",
      rev: "registry",
      acdc: "credential",
    };
    const optional = new Set(["acdc.u", "acdc.e"]);

    for (const [name, kind] of Object.entries(expected)) {
      test(`should read a ${name} as a ${kind}`, () => {
        const [message] = parseAll(serialize(bodies()[name as keyof typeof expected]));
        assert.equal(message.kind, kind);
      });

      test(`should read a ${name} without a required field, or with a wrong one, as unknown`, () => {
        const body = bodies()[name as keyof typeof expected] as Record<string, unknown>;

        for (const field of Object.keys(body).filter((field) => field !== "v")) {
          for (const change of ["remove", "number"]) {
            if (optional.has(`${name}.${field}`) && change === "remove") {
              continue;
            }

            const changed = { ...body };
            if (change === "remove") {
              delete changed[field];
            } else {
              changed[field] = 42;
            }

            const [message] = parseAll(serialize(changed as { v: string }));
            assert.equal(message.kind, "unknown", `${name} with ${change} ${field}`);
            assert.deepEqual(message.body, JSON.parse(decodeUtf8(message.raw)));
          }
        }
      });
    }

    test("should read a list of the wrong kind as unknown", () => {
      const body = bodies();
      for (const changed of [
        { ...body.icp, k: [1] },
        { ...body.icp, a: ["x"] },
        { ...body.icp, nt: [["1"]] },
        { ...body.ixn, a: {} },
        { ...body.exn, e: [] },
        { ...body.acdc, a: 1 },
      ]) {
        assert.equal(parseAll(serialize(changed))[0].kind, "unknown");
      }
    });

    test("should read optional fields of a credential, and the sections of a compact one", () => {
      const { u: _u, e: _e, ...bare } = bodies().acdc;
      assert.equal(parseAll(serialize(bare))[0].kind, "credential");
      assert.equal(parseAll(serialize({ ...bare, a: SAID, r: SAID }))[0].kind, "credential");
    });

    test("should read other messages as unknown", () => {
      const { t: _t, ...untyped } = bodies().icp;
      for (const body of [untyped, { ...bodies().icp, t: "xyz" }, { ...bodies().icp, t: "constructor" }]) {
        assert.equal(parseAll(serialize(body))[0].kind, "unknown");
      }

      assert.equal(parseAll(serialize({ ...bodies().icp, v: "ACDC10JSON000000_" }))[0].kind, "unknown");
      assert.equal(parseAll(serialize({ ...bodies().acdc, v: "KERI10JSON000000_" }))[0].kind, "unknown");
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
        assert.deepEqual(readChunked(stream, [cut]), [first, second], `cut at ${cut}`);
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
      const spaced = `{"v":"KERI10JSON######_", "t":"rpy", "d":"${SAID}", "dt":"", "r":"", "a":{"b":1, "10":2, "2":3}}`;
      const sized = spaced.replace("######", spaced.length.toString(16).padStart(6, "0"));
      const [message] = parseAll(sized);

      assert.equal(message.kind, "routed");
      assert.equal(decodeUtf8(message.raw), sized);
    });

    test("should throw on attachments without a message", () => {
      assert.throws(() => parseAll(`-AAB${sig0}`), /before a message/);
      assert.throws(() => parseAll(`-_AAABAA-AAB${sig0}${icp}`), /before a message/);
    });

    test("should throw on a body that is not JSON, or not an object", () => {
      for (const body of ['{"v":"KERI10JSON######_",xx}', '{"v":"KERI10JSON######_"] ']) {
        const sized = body.replace("######", body.length.toString(16).padStart(6, "0"));
        assert.throws(() => parseAll(sized), SyntaxError);
      }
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
        yield bytes.slice(0, 50);
        yield bytes.slice(50);
      }

      for (const input of [stream, bytes, chunks(), new Response(stream).body as ReadableStream<Uint8Array>]) {
        assert.deepEqual(await Array.fromAsync(parse(input)), expected);
      }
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
    const nested = (depth: number): { v: string; [key: string]: unknown } => ({
      ...bodies().exn,
      e: depth === 0 ? {} : { x: nested(depth - 1) },
    });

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
      for (let message: KeriMessage | undefined = parseAll(serialize(nested(12)))[0]; message?.kind === "routed"; ) {
        depth++;
        message = message.embeds.x;
      }
      assert.equal(depth, 9);
    });
  });
});
