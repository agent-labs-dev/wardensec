import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { ALICE, BOB, consoleHarness } from "../__fixtures__/signing.js";
import { checkSignedControl, checkSignedPlan, type SignerTrust } from "./check.js";
import { CONTROL_CTX, controlHash, type PlanControlBody } from "./sign.js";

// The executor's own check: what Defend's executor runs over a signed plan or control before it acts, whatever the
// console that handed it over already checked. A credential id alone never passes.

const PLAN = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SHA = "ab".repeat(32);

async function setup() {
  const h = await consoleHarness();
  const trust: SignerTrust = {
    operators: await h.deps.store.operators(),
    rpId: h.deps.config.config.console.signing_hostname ?? "",
    instanceId: h.deps.config.config.instance_id,
  };
  return { h, trust };
}

const record = (assertion: unknown, over: Record<string, unknown> = {}) => ({
  plan_id: PLAN,
  plan_sha256: SHA,
  signed_at: "2026-10-19T14:00:00Z",
  keeper: ALICE,
  assertion,
  ...over,
});

describe("checkSignedPlan", () => {
  it("passes the approver's own assertion over the held plan's hash, and nothing else", async () => {
    const { h, trust } = await setup();
    expect(checkSignedPlan(record(h.alice.sign(SHA)), SHA, trust)).toEqual({ ok: true });
    // The plan the executor holds is another one.
    expect(checkSignedPlan(record(h.alice.sign(SHA)), "cd".repeat(32), trust)).toEqual({ ok: false, why: "hash" });
    // Signed over another challenge.
    expect(checkSignedPlan(record(h.alice.sign("0".repeat(64))), SHA, trust)).toEqual({
      ok: false,
      why: "signature",
    });
    // Bob's passkey under Alice's name: not one of the keeper's credentials.
    expect(checkSignedPlan(record(h.bob.sign(SHA)), SHA, trust)).toEqual({ ok: false, why: "unknown_credential" });
    // For another relying party.
    expect(checkSignedPlan(record(h.alice.sign(SHA, { rp: "evil.example.com" })), SHA, trust).ok).toBe(false);
    // A credential id with no assertion is not a signature.
    expect(checkSignedPlan({ ...record(null), credential_id: h.alice.credential.id }, SHA, trust)).toEqual({
      ok: false,
      why: "shape",
    });
  });
});

describe("checkSignedControl", () => {
  it("re-derives the hash from the signed body and holds it to this install, plan, kind, step and approver", async () => {
    const { h, trust } = await setup();
    const body: PlanControlBody = {
      v: 1,
      ctx: CONTROL_CTX,
      kind: "undo_step",
      instance_id: trust.instanceId,
      plan_id: PLAN,
      plan_sha256: SHA,
      step: 1,
      created: "2026-10-19T14:00:00Z",
      actor: ALICE,
      nonce: "0".repeat(32),
    };
    const make = (b: PlanControlBody, signedOver: PlanControlBody = b, over: Record<string, unknown> = {}) => ({
      kind: b.kind,
      plan_id: b.plan_id,
      plan_sha256: b.plan_sha256,
      step: b.step,
      control_body: canon(b),
      control_sha256: controlHash(b),
      signed_at: "2026-10-19T14:00:01Z",
      keeper: b.actor,
      assertion: h.alice.sign(controlHash(signedOver)),
      ...over,
    });
    expect(checkSignedControl(make(body), SHA, trust)).toEqual({ ok: true });
    // The passkey signed step 1; the record undoes step 2.
    expect(checkSignedControl(make({ ...body, step: 2 }, body), SHA, trust)).toEqual({ ok: false, why: "signature" });
    // The record's fields disagree with the body it carries.
    expect(checkSignedControl(make(body, body, { step: 2 }), SHA, trust)).toEqual({ ok: false, why: "body" });
    // The hash is not the body's.
    expect(checkSignedControl(make(body, body, { control_sha256: "ef".repeat(32) }), SHA, trust)).toEqual({
      ok: false,
      why: "hash",
    });
    // Another install's control.
    expect(checkSignedControl(make({ ...body, instance_id: "other" }), SHA, trust)).toEqual({ ok: false, why: "body" });
    // Drafted for Bob, signed by Alice's key.
    expect(checkSignedControl(make({ ...body, actor: BOB }), SHA, trust).ok).toBe(false);
    // Not canonical text.
    expect(checkSignedControl(make(body, body, { control_body: JSON.stringify(body, null, 1) }), SHA, trust)).toEqual({
      ok: false,
      why: "body",
    });
  });
});
