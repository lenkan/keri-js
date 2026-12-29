import assert from "node:assert/strict";
import { basename } from "node:path";
import { ReadableStream } from "node:stream/web";
import { describe, test } from "node:test";
import { chunk } from "../../../test_utils/chunk.ts";
import { readFixture } from "../../../test_utils/fixture.ts";
import {
  AID,
  bodies,
  bodiesV2,
  indexedSig,
  KEY,
  readAll,
  readOne,
  SAID,
  SIGNATURE,
} from "../../../test_utils/samples.ts";
import { decodeUtf8, Encoder, encodeBase64Int, encodeUtf8, Message, VersionString } from "../../cesr/main.ts";
import { type KeriMessage, parse } from "./main.ts";

const sig0 = indexedSig(0);
const sig1 = indexedSig(1);

function text(body: { v: string }): string {
  return new Message(body).text;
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

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read cesr_20 in chunks", async () => {
      const bytes = await readFixture("cesr_20");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read credential in chunks", async () => {
      const bytes = await readFixture("credential");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read delegated in chunks", async () => {
      const bytes = await readFixture("delegated");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read geda in chunks", async () => {
      const bytes = await readFixture("geda");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read grant in chunks", async () => {
      const bytes = await readFixture("grant");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read mailbox in chunks", async () => {
      const bytes = await readFixture("mailbox");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read witness in chunks", async () => {
      const bytes = await readFixture("witness");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read chained in chunks", async () => {
      const bytes = await readFixture("credentials/keri-1.3.6/chained");
      const expected = await readAll(bytes);

      assert.ok(expected.every((message) => message.kind !== "unknown"));
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 1))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 7))), expected);
      assert.deepEqual(await readAll(ReadableStream.from(chunk(bytes, 100))), expected);
    });

    test("should read the groups of a key event", async () => {
      const [icp, ixn] = await readAll(await readFixture("alice"));

      assert.equal(icp.kind, "key-event");
      assert.equal(icp.body.t, "icp");
      assert.deepEqual(icp.signatures, [
        "AABNdZWH0GbClYvhaOCeFDVU5ZzfK8fyYV9bRkPy-be92qcPT51PpbAKqleKJ0He9OiwYVQ5sYHUzC7RfUsUQyEE",
      ]);
      assert.equal(icp.witnessSignatures.length, 2);
      assert.deepEqual(icp.firstSeen, { ordinal: 0, timestamp: "2025-02-01T12:03:46.247069+00:00" });
      assert.equal(ixn.kind, "key-event");
      assert.equal(ixn.body.t, "ixn");
    });

    test("should keep the received bytes", async () => {
      const bytes = await readFixture("alice");
      const [icp] = await readAll(bytes);
      assert.deepEqual(icp.raw, bytes.slice(0, icp.raw.length));
      assert.equal(decodeUtf8(icp.raw.slice(0, 10)), '{"v":"KERI');
    });

    test("should read the seal of a delegated event", async () => {
      const dip = (await readAll(await readFixture("geda"))).find(
        (message) => "t" in message.body && message.body.t === "dip",
      );
      assert.ok(dip?.kind === "key-event");
      assert.equal(dip.sourceSeals.length, 1);
      assert.equal(dip.sourceSeals[0].id, undefined);
    });

    test("should read the messages of a credential stream in order", async () => {
      const messages = await readAll(await readFixture("credential"));

      assert.equal(messages.length, 6);
      assert.partialDeepStrictEqual(messages[0], { kind: "key-event", body: { t: "icp" } });
      assert.partialDeepStrictEqual(messages[1], { kind: "key-event", body: { t: "ixn" } });
      assert.partialDeepStrictEqual(messages[2], { kind: "key-event", body: { t: "ixn" } });
      assert.partialDeepStrictEqual(messages[3], { kind: "registry", body: { t: "vcp" } });
      assert.partialDeepStrictEqual(messages[4], { kind: "registry", body: { t: "iss" } });
      assert.partialDeepStrictEqual(messages[5], { kind: "credential" });
    });

    test("should read the seal of a registry event", async () => {
      const [, , , vcp] = await readAll(await readFixture("credential"));
      assert.ok(vcp.kind === "registry");
      assert.equal(vcp.sourceSeals.length, 1);
      assert.equal(vcp.sourceSeals[0].id, undefined);
    });

    test("should read the seal of a credential", async () => {
      const [, , , , , acdc] = await readAll(await readFixture("credential"));
      assert.ok(acdc.kind === "credential");
      assert.deepEqual(acdc.sourceSeals, [
        {
          id: "EKBG6wNsN9iT_gujAjOytqAyQdwtA24qc5C96xgu6Qy9",
          sequence: 0,
          digest: "EEUs6vfVMrXAwWmJAKX1yWtQTJ6AhCIEQF1K_HEXdNLC",
        },
      ]);
    });

    test("should read the endorsements and embeds of an exchange", async () => {
      const [grant] = await readAll(await readFixture("grant"));
      assert.ok(grant.kind === "exchange");
      assert.equal(grant.endorsements.length, 1);
      assert.deepEqual(grant.endorsements[0].establishment, {
        sequence: 0,
        digest: "EDGJXBwhWweT2nQpMiMPt7F9k1nybWCoiPvFp04acnuu",
      });
      assert.deepEqual(Object.keys(grant.embeds), ["evt"]);

      const { evt } = grant.embeds;
      assert.ok(evt.kind === "exchange");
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
      assert.equal(icp.body.v, "KERICAACAAJSONAAEt.");
    });
  });

  describe("kinds", () => {
    test("should read an icp as a key-event", async () => {
      assert.equal((await readOne(bodies().icp)).kind, "key-event");
    });

    test("should read a dip as a key-event", async () => {
      assert.equal((await readOne(bodies().dip)).kind, "key-event");
    });

    test("should read an ixn as a key-event", async () => {
      assert.equal((await readOne(bodies().ixn)).kind, "key-event");
    });

    test("should read an rot as a key-event", async () => {
      assert.equal((await readOne(bodies().rot)).kind, "key-event");
    });

    test("should read a drt as a key-event", async () => {
      assert.equal((await readOne(bodies().drt)).kind, "key-event");
    });

    test("should read an rct as a receipt", async () => {
      assert.equal((await readOne(bodies().rct)).kind, "receipt");
    });

    test("should read a qry as a query", async () => {
      assert.equal((await readOne(bodies().qry)).kind, "query");
    });

    test("should read an rpy as a reply", async () => {
      assert.equal((await readOne(bodies().rpy)).kind, "reply");
    });

    test("should read an exn as an exchange", async () => {
      assert.equal((await readOne(bodies().exn)).kind, "exchange");
    });

    test("should read a vcp as a registry", async () => {
      assert.equal((await readOne(bodies().vcp)).kind, "registry");
    });

    test("should read an iss as a registry", async () => {
      assert.equal((await readOne(bodies().iss)).kind, "registry");
    });

    test("should read an rev as a registry", async () => {
      assert.equal((await readOne(bodies().rev)).kind, "registry");
    });

    test("should read an acdc as a credential", async () => {
      assert.equal((await readOne(bodies().acdc)).kind, "credential");
    });

    test("should read an icp with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a"]) {
        assert.equal((await readOne({ ...bodies().icp, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().icp, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a dip with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di"]) {
        assert.equal((await readOne({ ...bodies().dip, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().dip, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an ixn with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "a"]) {
        assert.equal((await readOne({ ...bodies().ixn, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().ixn, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rot with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal((await readOne({ ...bodies().rot, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().rot, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a drt with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a"]) {
        assert.equal((await readOne({ ...bodies().drt, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().drt, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rct with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s"]) {
        assert.equal((await readOne({ ...bodies().rct, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().rct, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a qry with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "dt", "r", "rr", "q"]) {
        assert.equal((await readOne({ ...bodies().qry, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().qry, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rpy with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "dt", "r", "a"]) {
        assert.equal((await readOne({ ...bodies().rpy, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().rpy, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an exn with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "rp", "p", "dt", "r", "q", "a", "e"]) {
        assert.equal((await readOne({ ...bodies().exn, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().exn, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a vcp with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "ii", "s", "c", "bt", "b", "n"]) {
        assert.equal((await readOne({ ...bodies().vcp, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().vcp, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an iss with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "ri", "dt"]) {
        assert.equal((await readOne({ ...bodies().iss, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().iss, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an rev with a missing or wrong field as unknown", async () => {
      for (const field of ["t", "d", "i", "s", "ri", "p", "dt"]) {
        assert.equal((await readOne({ ...bodies().rev, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().rev, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an acdc with a missing or wrong field as unknown", async () => {
      for (const field of ["d", "i", "s", "a"]) {
        assert.equal((await readOne({ ...bodies().acdc, [field]: undefined })).kind, "unknown", `without ${field}`);
        assert.equal((await readOne({ ...bodies().acdc, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read an acdc without a registry or rules, and one with them wrong as unknown", async () => {
      for (const field of ["ri", "r"]) {
        assert.equal((await readOne({ ...bodies().acdc, [field]: undefined })).kind, "credential", `without ${field}`);
        assert.equal((await readOne({ ...bodies().acdc, [field]: 42 })).kind, "unknown", `with a wrong ${field}`);
      }
    });

    test("should read a list of the wrong kind as unknown", async () => {
      const { icp, ixn, exn } = bodies();

      assert.equal((await readOne({ ...icp, k: [1] })).kind, "unknown");
      assert.equal((await readOne({ ...icp, a: ["x"] })).kind, "unknown");
      assert.equal((await readOne({ ...icp, nt: [["1"]] })).kind, "unknown");
      assert.equal((await readOne({ ...ixn, a: {} })).kind, "unknown");
      assert.equal((await readOne({ ...exn, e: [] })).kind, "unknown");
    });

    test("should read a credential without its optional fields, and a compact one", async () => {
      const { u: _u, e: _e, ...bare } = bodies().acdc;

      assert.equal((await readOne(bare)).kind, "credential");
      assert.equal((await readOne({ ...bare, a: SAID, r: SAID })).kind, "credential");
      assert.equal((await readOne({ ...bare, u: 42 })).kind, "unknown");
      assert.equal((await readOne({ ...bare, e: 42 })).kind, "unknown");
    });

    test("should read other messages as unknown", async () => {
      const { icp, acdc } = bodies();

      assert.equal((await readOne({ ...icp, t: "xyz" })).kind, "unknown");
      assert.equal((await readOne({ ...icp, t: "constructor" })).kind, "unknown");
      assert.equal((await readOne({ ...icp, v: "ACDC10JSON000000_" })).kind, "unknown");
      assert.equal((await readOne({ ...acdc, v: "KERI10JSON000000_" })).kind, "unknown");
    });

    test("should not trust the type of an unknown message", async () => {
      const [message] = await readAll(new Message({ ...bodies().icp, d: 1 }).raw);
      assert.equal(message.kind, "unknown");
      assert.equal(message.body.d, 1);
    });
  });

  describe("versions", () => {
    async function readProblem(body: { v: string; [key: string]: unknown }): Promise<string | undefined> {
      const message = await readOne(body);
      return message.kind === "unknown" ? message.problem : undefined;
    }

    test("should read the key events and receipts of version 2", async () => {
      const { icp, dip, ixn, rot, drt, rct } = bodiesV2();

      assert.equal((await readOne(icp)).kind, "key-event");
      assert.equal((await readOne(dip)).kind, "key-event");
      assert.equal((await readOne(ixn)).kind, "key-event");
      assert.equal((await readOne(rot)).kind, "key-event");
      assert.equal((await readOne(drt)).kind, "key-event");
      assert.equal((await readOne(rct)).kind, "receipt");
    });

    test("should read the routed messages of version 2", async () => {
      const { qry, rpy, xip, exn } = bodiesV2();

      assert.equal((await readOne(qry)).kind, "query");
      assert.equal((await readOne(rpy)).kind, "reply");
      assert.equal((await readOne(xip)).kind, "exchange");
      assert.equal((await readOne(exn)).kind, "exchange");
    });

    test("should not read fields of version 2 in version 1", async () => {
      const v = "KERI10JSON000000_";
      const { rot, rpy, exn, xip } = bodiesV2();

      assert.equal(await readProblem({ ...rot, v }), "Unexpected field c");
      assert.equal(await readProblem({ ...rpy, v }), "Unexpected field i");
      assert.equal(await readProblem({ ...exn, v }), "Unexpected field ri");
      assert.equal(await readProblem({ ...xip, v }), 'KERI version 1 has no message of type "xip"');
    });

    test("should not read fields of version 1 in version 2", async () => {
      const v = "KERICAACAAJSONAAAA.";
      const { rot, rpy, exn, vcp } = bodies();

      assert.equal(await readProblem({ ...rot, v }), "Missing field c, the configuration traits");
      assert.equal(await readProblem({ ...rpy, v }), "Missing field i, the sender");
      assert.equal(await readProblem({ ...exn, v }), "Unexpected field rp");
      assert.equal(await readProblem({ ...vcp, v }), 'KERI version 2 has no message of type "vcp"');
    });

    test("should not read a version that is not declared", async () => {
      const { rot, acdc } = bodies();

      assert.equal(await readProblem({ ...rot, v: "KERI90JSON000000_" }), "KERI version 9 is not supported");
      assert.equal(await readProblem({ ...acdc, v: "ACDCCAACAAJSONAAAA." }), "ACDC version 2 is not supported");
    });

    test("should say what is wrong with the fields", async () => {
      const { icp, ixn } = bodies();
      const { t, d, ...rest } = ixn;

      assert.equal(await readProblem({ ...icp, x: 1 }), "Unexpected field x");
      assert.equal(await readProblem({ ...icp, kt: undefined }), "Missing field kt, the signing threshold");
      assert.equal(await readProblem({ ...icp, n: [AID] }), "Invalid value of field n, the next key digests");
      assert.equal(await readProblem({ ...rest, d, t }), "Field i is out of order, expected v t d i s p a");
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
      assert.deepEqual(first.sourceSeals, [{ sequence: 1, digest: SAID }]);
      assert.deepEqual(second.signatures, [sig1]);

      for (let cut = 0; cut <= stream.length; cut++) {
        assert.deepEqual(
          await readAll(ReadableStream.from([stream.slice(0, cut), stream.slice(cut)])),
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
      const v2 = text({ ...bodies().icp, v: "KERICAACAAJSONAAAA." });
      const [first, second] = await readAll(`${v2}-KAW${sig0}${icp}-AAB${sig1}`);

      assert.ok(first.kind === "key-event" && second.kind === "key-event");
      assert.deepEqual(first.signatures, [sig0]);
      assert.deepEqual(second.signatures, [sig1]);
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
                id: { code: "D", value: new Uint8Array(32) },
                snu: { code: "0A", value: 1n },
                digest: { code: "E", value: new Uint8Array(32) },
                sig: { code: "A", value: new Uint8Array(64), index: 0, ondex: 0 },
              },
            ],
          },
        ]),
      );
      const messages = await readAll(`-_AAABAA${icp}${quadruples}-_AAABAA${ixn}-AAB${sig0}`);

      assert.equal(messages.length, 2);
      const [first, second] = messages;
      assert.ok(first.kind === "key-event" && second.kind === "key-event");
      assert.deepEqual(first.signatures, []);
      assert.deepEqual(second.signatures, [sig0]);
    });

    test("should read a number that is too large as an unknown message, and go on", async () => {
      const large = `0AAAAAAAAAAAACAAAAAAAAAA${SAID}`;
      const [first, second] = await readAll(`${icp}-GAB${large}${ixn}`);

      assert.ok(first.kind === "unknown");
      assert.match(first.problem, /in the attachments is too large/);
      assert.equal(second.kind, "key-event");
    });

    test("should read a receipt with the signature of a witness", async () => {
      const [receipt] = await readAll(`${text(bodies().rct)}-CAB${KEY}${SIGNATURE}`);
      assert.ok(receipt.kind === "receipt");
      assert.deepEqual(receipt.nonTransferableSignatures, [{ publicKey: KEY, signature: SIGNATURE }]);
    });

    test("should read a reply with the signature of a witness", async () => {
      const [reply] = await readAll(`${text(bodies().rpy)}-CAB${KEY}${SIGNATURE}`);
      assert.ok(reply.kind === "reply");
      assert.deepEqual(reply.nonTransferableSignatures, [{ publicKey: KEY, signature: SIGNATURE }]);
    });

    test("should keep the bytes of a body with spaces in it", async () => {
      const rest = `, "t":"rpy", "d":"${SAID}", "dt":"", "r":"", "a":{"b":1, "10":2, "2":3}}`;
      const spaced = bodyWith(rest);
      const [message] = await readAll(spaced);

      assert.equal(message.kind, "reply");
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
      assert.deepEqual(await Array.fromAsync(parse(ReadableStream.from(chunk(bytes, 50)))), expected);
      assert.deepEqual(await Array.fromAsync(parse(new Response(stream).body ?? "")), expected);
    });

    test("should read the messages before a malformed one when streaming", async () => {
      const stream = ReadableStream.from([encodeUtf8(`${icp}-AAB${sig0}${ixn}`), encodeUtf8("!!!!")]);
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
      const [message] = await readAll(new Message(body).raw);
      assert.ok(message.kind === "exchange");
      assert.deepEqual(Object.keys(message.embeds), ["bad"]);
      assert.equal(message.embeds.bad.kind, "unknown");
    });

    test("should read embedded messages of any protocol", async () => {
      const body = { ...bodies().exn, e: { acdc: bodies().acdc, ixn: bodies().ixn } };
      const [message] = await readAll(new Message(body).raw);
      assert.ok(message.kind === "exchange");
      assert.equal(message.embeds.acdc.kind, "credential");
      assert.equal(message.embeds.ixn.kind, "key-event");
      assert.deepEqual(message.embeds.ixn.body, new Message(bodies().ixn).body);
    });

    test("should only read embeds of an exchange", async () => {
      const [reply] = await readAll(new Message({ ...bodies().rpy, a: { x: bodies().ixn } }).raw);
      assert.ok(reply.kind === "reply");
      assert.ok(!("embeds" in reply));
    });

    test("should not follow embeds deeper than 8 levels", async () => {
      let depth = 0;
      for (
        let message: KeriMessage | undefined = (await readAll(new Message(nestedExchange(12)).raw))[0];
        message?.kind === "exchange";
      ) {
        depth++;
        message = message.embeds.x;
      }
      assert.equal(depth, 9);
    });
  });
});
