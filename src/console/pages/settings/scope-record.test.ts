import { describe, expect, it } from "vitest";
import { policyRow } from "../../../authority/kernel/policykeys.js";
import { K1, Ledger, MIN, newKey, restraint, run } from "../__fixtures__/authority.js";
import { renderSettingRow } from "./row.js";
import { rowState } from "./state.js";

// A settled scope row names the record that set it: a value the first signature carried is that signature's record.

describe("a scope row the first signature set", () => {
  it("binds its signer, signing time and record to the first signature that carried it", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)], undefined, {
      policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: ["111122223333"] } }],
    });
    const state = run(L);
    const install = state.install;
    const row = policyRow("scope.accounts");
    if (install === null || install.genesis_body_sha256 === undefined || row === null) throw new Error("fixture");
    const s = rowState(row, { state, pendingKeys: new Map(), journal: null, now_ms: Date.now() });
    expect(s.provenance).toMatchObject({
      kind: "signed",
      by: expect.stringMatching(/\S/),
      on_ms: install.genesis_lm,
      body_sha256: install.genesis_body_sha256,
    });
    const html = renderSettingRow(row, s, { kind: "viewer" } as never);
    expect(html).not.toContain("provenance_unavailable");
    expect(html).toContain(`href="/ledger/value/scope.accounts">${install.genesis_body_sha256.slice(0, 16)}</a>`);
  });

  it("never attributes a later policy.change with a missing decision to genesis", () => {
    const L = new Ledger();
    const founder = newKey(K1);
    L.genesis([founder], undefined, {
      policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: ["111122223333"] } }],
    });
    restraint(L, founder, "llm.enabled", true, false);
    L.wait(MIN);
    const state = run(L);
    const install = state.install;
    const row = policyRow("llm.enabled");
    const changeSha = state.policy_by["llm.enabled"]?.at(-1) ?? null;
    if (install === null || row === null || changeSha === null) throw new Error("fixture");
    const missing = {
      ...state,
      decisions: state.decisions.filter((d) => d.body_sha256 !== changeSha),
    };
    const s = rowState(row, { state: missing, pendingKeys: new Map(), journal: null, now_ms: Date.now() });
    expect(s.provenance).toEqual({ kind: "signed", by: "", on_ms: null, body_sha256: changeSha });
    if (s.provenance.kind !== "signed") throw new Error("expected signed");
    expect(s.provenance.body_sha256).not.toBe(install.genesis_body_sha256);
    expect(s.provenance.on_ms).not.toBe(install.genesis_lm);
  });
});
