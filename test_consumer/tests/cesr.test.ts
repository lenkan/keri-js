import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  Decoder,
  decodeBase64Url,
  decodePrimitive,
  digests,
  Encoder,
  encodeBase64Url,
  encodePrimitive,
  parse,
  v2,
} from "keri/cesr";

// An inception and an interaction, each with its attachments. In the file, since a browser has no file system.
const stream = [
  `{"v":"KERI10JSON000188_","t":"icp","d":"EPoVUviPdemgkjAhPnp7Q0bvMutVyd9BdIOLlZR8UE1y","i":"EPoVUviPdemgkjAhPnp7Q0bvMutVyd9BdIOLlZR8UE1y","s":"0","kt":"1","k":["DIyH3rzq2PIQCbvBkL5Mlk1oC3XtLw5sZvjeRIdlZETf"],"nt":"1","n":["ENjMMFdspI2HGfN_9fGX717d9VeygNr7UNAfK2fDGfyf"],"bt":"1","b":["BNRSNuPrmgAeoossFZSejufyCaPLRRyEPRKn1wUxVeX9","BDOx8sbSqohKdpMFauzL4wTmzf2WwntKfsPov63-magB"],"c":[],"a":[]}`,
  "-VBU-AABAABNdZWH0GbClYvhaOCeFDVU5ZzfK8fyYV9bRkPy-be92qcPT51PpbAKqleKJ0He9OiwYVQ5sYHUzC7RfUsUQyEE-BACAAD3BFVo11CTQy2S-5x8gGij_PXBpKDApRtNmoqyITNolRVGNBQKOp0bpgaRqtLGMQBkIejLH4jAf_juj8qGlmIPABACLmNhfNNNYNidckbPK_bN0p7v1uXFWee-rMbMrlAIEsD2B5OacGRN77gqje9t-uJHHCLm8DgErQq9UN88ZtcO-EAB0AAAAAAAAAAAAAAAAAAAAAAA1AAG2025-02-01T12c03c46d247069p00c00",
  `{"v":"KERI10JSON0000db_","t":"ixn","d":"EIybyHwRGcth--_AiIO6SNN2-VSYZqezeEphEChn3XIM","i":"EPoVUviPdemgkjAhPnp7Q0bvMutVyd9BdIOLlZR8UE1y","s":"1","p":"EPoVUviPdemgkjAhPnp7Q0bvMutVyd9BdIOLlZR8UE1y","a":[{"msg":"foobar"}]}`,
  "-VBU-AABAAAf10ab3SbPCY5g9pkFEITFu64Q-Pu9ErEUot6RM25o68s7x4Y8NxeI2Sq85KCIre_r1RkE4C-QvslgT7LUDF4J-BACAAB1eHRUTMxehm1_N3mCIuUtVPqFwGoW6LVsGXKthVph8p3szmD4gKdjqJc2S_sG-T9xEQQim_1qGmY439ZcQp0CABDA8ndBBf9iAZNyq2k33TILE7WX-_k1CuhQ_bXoQIiUGvYKRweODHWBgbvhH8oTuKl6li4h818aNkQzAsaGj6UO-EAB0AAAAAAAAAAAAAAAAAAAAAAB1AAG2025-02-01T12c03c48d444070p00c00",
].join("");

describe("cesr", () => {
  test("reads the body and the groups of a stream", async () => {
    const bytes = new TextEncoder().encode(stream);
    const frames = await Array.fromAsync(parse(bytes));

    assert.equal(frames[0]?.type, "body");
    assert.equal(frames.filter((frame) => frame.type === "body").length, 2);
    assert.ok(frames.some((frame) => frame.type === "group" && frame.name === "AttachmentGroup"));
  });

  test("round-trips a group through Encoder and Decoder", () => {
    const digest = { code: "E", value: new Uint8Array(32) } as const;
    const group = {
      type: "group",
      name: "SealSourceCouples",
      items: [{ snu: { code: "M", value: 5n }, digest }],
    } as const;

    const bytes = new Encoder({ table: v2, domain: "binary", genus: false }).encode([group]);
    assert.deepEqual(new Decoder({ table: v2 }).decode(bytes), [group]);
  });

  test("round-trips a digest as text", () => {
    const digest = { code: "E", value: new Uint8Array(32) } as const;
    const text = encodePrimitive(digests, digest);

    assert.equal(text.length, 44);
    assert.deepEqual(decodePrimitive(digests, text), digest);
  });
});

describe("cesr encoding helpers", () => {
  test("round-trips bytes through base64url", () => {
    const raw = Uint8Array.from([0, 1, 2, 250, 251, 252]);

    assert.deepEqual(decodeBase64Url(encodeBase64Url(raw)), raw);
  });
});
