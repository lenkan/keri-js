import assert from "node:assert/strict";
import { basename } from "node:path";
import { describe, test } from "node:test";
import { SAID } from "../../test_utils/samples.ts";
import * as Credential from "../credentials/main.ts";
import * as KeyEvent from "../key-events/main.ts";
import { KeyEventLog } from "../key-events/main.ts";
import { generateKeyPair } from "../keys/main.ts";
import * as Registry from "../registries/main.ts";
import * as RoutedEvent from "../routed-events/main.ts";
import { sign } from "./main.ts";

describe(basename(import.meta.url), () => {
  function controller() {
    const key = generateKeyPair();
    const next = generateKeyPair();
    const icp = sign(KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [next.publicKeyDigest] }), {
      signers: [key],
    });
    return { key, icp, log: KeyEventLog.from([icp]) };
  }

  test("should sign a key event as its controller", () => {
    const { icp, log, key } = controller();
    assert.equal(icp.signatures.length, 1);

    const ixn = sign(KeyEvent.interact(log.state), { signers: [key], state: log.state });
    assert.equal(log.append(ixn).state.lastEvent.s, "1");
  });

  test("should endorse a routed message as the identifier speaking for it", () => {
    const { key, log } = controller();
    const rpy = RoutedEvent.reply({ r: "/end/role/add", a: { cid: log.state.identifier } });

    const endorsed = sign(rpy, { signers: [key], state: log.state });

    assert.equal(endorsed.kind, "routed");
    assert.equal(endorsed.endorsements.length, 1);
    assert.deepEqual(RoutedEvent.verify(endorsed, log.state), { ok: true });
    assert.deepEqual(rpy.endorsements, []);
  });

  test("should pin the endorsement unless latest is set", () => {
    const { key, log } = controller();
    const rpy = RoutedEvent.reply({ r: "/end/role/add", a: {} });

    assert.ok(sign(rpy, { signers: [key], state: log.state }).endorsements[0].establishment);
    assert.equal(
      sign(rpy, { signers: [key], state: log.state, latest: true }).endorsements[0].establishment,
      undefined,
    );
  });

  test("should need the key state to endorse", () => {
    const { key } = controller();
    const rpy = RoutedEvent.reply({ r: "/end/role/add", a: {} });

    assert.throws(() => sign(rpy, { signers: [key] }), /needs the key state of the signer/);
  });

  test("should not take latest for a key event", () => {
    const { key } = controller();
    const icp = KeyEvent.incept({ signingKeys: [key.publicKey], nextKeyDigests: [] });

    assert.throws(() => sign(icp, { signers: [key], latest: true }), /latest only applies to a routed message/);
  });

  test("should point to the receipt for a receipt", () => {
    const { key, icp } = controller();

    // @ts-expect-error a receipt is not signed
    assert.throws(() => sign(KeyEvent.receipt(icp), { signers: [key] }), /KeyEvent\.receipt\(\)/);
  });

  test("should say that registry events and credentials are anchored", () => {
    const { key, log } = controller();
    const vcp = Registry.incept({ ii: log.state.identifier });
    const acdc = Credential.create({ i: log.state.identifier, ri: vcp.body.i, s: SAID, a: {}, r: {} });

    // @ts-expect-error a registry event is not signed
    assert.throws(() => sign(vcp, { signers: [key] }), /registry message is not signed, it is anchored/);
    // @ts-expect-error a credential is not signed
    assert.throws(() => sign(acdc, { signers: [key] }), /credential message is not signed, it is anchored/);
  });
});
