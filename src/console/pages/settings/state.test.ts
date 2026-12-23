import { describe, expect, it } from "vitest";
import { POLICY_KEY_TABLE, type PolicyRow, policyRow, valueSha256 } from "../../../authority/kernel/policykeys.js";
import { LEDGER_WORDS } from "../../words/ledger.js";
import { DAY, K1, Ledger, MIN, newKey, restraint, run } from "../__fixtures__/authority.js";
import { pendingBody } from "../pending.js";
import { renderSettingRow, statusWords } from "./row.js";
import { readerOf, readInRelease, rowState, SECTIONS, sectionOf } from "./state.js";

// Two provenances, and "In effect" or "Applied" only when a reader or the gate journal proves it.

const row = (key: string): PolicyRow => {
  const r = policyRow(key);
  if (r === null) throw new Error(key);
  return r;
};

function signedOff() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const p = restraint(L, a, "llm.enabled", true, false);
  L.wait(MIN);
  return { L, a, p, state: run(L) };
}

const input = (state: ReturnType<typeof run>, o: Partial<Parameters<typeof rowState>[1]> = {}) => ({
  state,
  pendingKeys: new Map<string, string>(),
  journal: null,
  now_ms: Date.now(),
  ...o,
});

describe("what a Settings row may say", () => {
  it("keeps absent signed provenance unavailable instead of inventing an epoch date", () => {
    const { state } = signedOff();
    const key = "scope.accounts";
    const { genesis_lm: _lm, ...install } = state.install ?? ({} as NonNullable<typeof state.install>);
    const lost = {
      ...state,
      install: { ...install },
      decisions: [],
      policy_changes: {
        ...state.policy_changes,
        [key]: [{ change: { key, op: "set" as const, value: ["111122223333"] }, class: "loud" as const }],
      },
      policy_by: { ...state.policy_by, [key]: [null] },
    };
    expect(rowState(row(key), input(lost)).provenance).toMatchObject({ kind: "signed", by: "", on_ms: null });
  });

  it("puts every row of the table in one of the seven sections", () => {
    for (const r of Object.values(POLICY_KEY_TABLE)) expect(SECTIONS).toContain(sectionOf(r));
    expect(sectionOf(row("allowlists.cdn_provider"))).toBe("exceptions");
    expect(sectionOf(row("assurance.enrol_min"))).toBe("people");
    expect(sectionOf(row("llm.enabled"))).toBe("agents");
    expect(sectionOf(row("rules.packs"))).toBe("watching");
    expect(sectionOf(row("export.targets"))).toBe("alerts");
  });

  it("says Default for a key no record set, with no claim that anything reads it", () => {
    const { state } = signedOff();
    const s = rowState(row("rules.shadow_days"), input(state, { now_ms: Date.now() }));
    expect(s).toMatchObject({ value: 7, provenance: { kind: "default" }, status: { kind: "none" }, pending: [] });
  });

  it("says Signed by the approver, and In effect only because the release's reader reads the key", () => {
    const { state, p } = signedOff();
    const r = row("llm.enabled");
    const s = rowState(r, input(state));
    expect(s.value).toBe(false);
    expect(s.provenance).toMatchObject({ kind: "signed", by: "AB", body_sha256: p.body_sha256 });
    expect(readerOf(r)).toBe("scan");
    expect(s.status).toEqual({ kind: "in_effect" });
    // A release whose readers.json does not list the reader with the key never says In effect, and reads no such row.
    const unshipped = rowState(r, input(state, { readers: { kernel: [] } }));
    expect(unshipped.status).toEqual({ kind: "none" });
    expect(readInRelease(r, { kernel: [] })).toBe(false);
    const named = rowState({ ...r, reader: "unshipped" }, input(state));
    expect(named.status).toEqual({ kind: "none" });
    expect(readInRelease({ ...r, reader: "unshipped" })).toBe(false);
    expect(readInRelease(r)).toBe(true);
  });

  it("says an install service row waits for the install service until a journal entry names its record", () => {
    const { state, p } = signedOff();
    const gate: PolicyRow = { ...row("llm.enabled"), applies: "gate" };
    expect(rowState(gate, input(state)).status).toEqual({ kind: "waits_gate" });
    expect(rowState(gate, input(state, { journal: [] })).status).toEqual({ kind: "applying" });
    const applied = [{ record_sha256: p.body_sha256, outcome: "applied" as const }];
    expect(rowState(gate, input(state, { journal: applied })).status).toEqual({ kind: "applied" });
    const refused = [{ record_sha256: p.body_sha256, outcome: "refused" as const, refusal: "stack_drift" }];
    for (const key of ["intel.advisories.sbom_export", "intel.advisories.sbom_admin_account"]) {
      const signed = {
        ...state,
        policy_changes: { [key]: state.policy_changes["llm.enabled"] ?? [] },
        policy_by: { [key]: state.policy_by["llm.enabled"] ?? [] },
      };
      expect(rowState(row(key), input(signed, { journal: refused })).status).toEqual({
        kind: "could_not_apply",
        refusal: "stack_drift",
      });
    }
    expect(rowState(gate, input(state, { journal: refused })).status).toEqual({
      kind: "could_not_apply",
      refusal: "stack_drift",
    });
  });

  it("shows a change still waiting its period, and when a quieting change ends", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const created = Math.floor((L.t + MIN - 10_000) / 1000) * 1000;
    const quiet = L.put(
      "policy.change",
      K1,
      {
        change: { key: "observe.slo", op: "set", subject: "freshness", value: 900 },
        effect: {
          class: "quiet",
          before_sha256: valueSha256({}),
          after_sha256: valueSha256({ freshness: 900 }),
          basis: { run_id: "run-2026-10-03", report_hash: "e".repeat(64) },
        },
        reason: "Noisy.",
        expires: new Date(created + 30 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z"),
      },
      { key: a, created },
    );
    const waiting = run(L);
    const keys = new Map([[quiet.body_sha256, "observe.slo"]]);
    const s = rowState(row("observe.slo"), input(waiting, { pendingKeys: keys, now_ms: L.t }));
    expect(s.provenance.kind).toBe("default");
    expect(s.pending).toEqual([{ kind: "waiting", until_ms: expect.any(Number), body_sha256: quiet.body_sha256 }]);
    L.wait(13 * 3600_000);
    const later = run(L);
    const t = rowState(row("observe.slo"), input(later, { pendingKeys: keys, now_ms: L.t }));
    expect(t.pending).toEqual([]);
    expect(t.provenance.kind).toBe("signed");
    expect(t.expires_ms).toBe(created + 30 * DAY);
  });

  it("marks every row of a degraded fold, keeping the last folded value", () => {
    const { state } = signedOff();
    const s = rowState(row("llm.enabled"), input({ ...state, degraded: "genesis_mismatch" }));
    expect(s).toMatchObject({ value: false, degraded: true });
  });

  // The rows have no reader in this release. A signed one must say when it takes effect, or that it
  // waits for the install gate, against the release's own readers.json (no `readers` override here).
  it("never says In effect for a signed row whose reader this release does not ship", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    restraint(L, a, "agents.budget.day_usd", 1500, 0);
    L.wait(MIN);
    const state = run(L);
    const day = rowState(row("agents.budget.day_usd"), input(state));
    expect(day.provenance.kind).toBe("signed");
    // shipped the agents' reader (src/agent/policy.ts), so their rows say In effect; this test's subject, a row whose
    // reader is not shipped, is now the ember watcher's.
    expect(statusWords(day.status)).toBe(statusWords({ kind: "in_effect" }));

    // The same signed decision, standing for each other unread row in turn.
    const as = (key: string) => {
      const moved = {
        ...state,
        policy_changes: { ...state.policy_changes, [key]: state.policy_changes["agents.budget.day_usd"] ?? [] },
        policy_by: { ...state.policy_by, [key]: state.policy_by["agents.budget.day_usd"] ?? [] },
      };
      const s = rowState(row(key), input(moved));
      expect(s.provenance.kind).toBe("signed");
      return statusWords(s.status);
    };
    expect(as("assets.embers")).toBe(statusWords({ kind: "in_effect" }));
    expect(readInRelease(row("assets.embers"))).toBe(true);
    for (const key of ["assurance.second_path_classes", "kubernetes.crd_groups", "notify.vuln_ids"]) {
      expect(as(key)).toBeNull();
      expect(readInRelease(row(key))).toBe(false);
    }
    expect(as("rules.custom")).toBe(statusWords({ kind: "in_effect" }));
    // ships the tick's reader: the schedule and the pause are read at use, so their rows say In effect.
    expect(as("scan.paused")).toBe(statusWords({ kind: "in_effect" }));
    expect(as("scan.interval_seconds")).toBe(statusWords({ kind: "in_effect" }));
    // the scheduled run reads the scan's limits from its fold.
    expect(as("budget.insights_gb_per_run")).toBe(statusWords({ kind: "in_effect" }));
    // ships the digest's reader.
    expect(as("digest.timezone")).toBe(statusWords({ kind: "in_effect" }));
    for (const k of [
      "scope.accounts",
      "scope.regions",
      "scope.clusters",
      "sensors.flowlogs",
      "intel.advisories.sbom_admin_account",
      "intel.advisories.sbom_export",
      "intel.advisories.fetch",
    ]) {
      expect(as(k)).toBe("Signed; waiting for the install service");
    }
  });
});

describe("an install service row first signature carried", () => {
  it("gives each signed scope a term, signing time and the cause of an unapplied change", () => {
    const { state } = signedOff();
    for (const key of ["scope.accounts", "scope.regions", "scope.clusters"]) {
      const value = { mode: "only", [key.split(".")[1] ?? "accounts"]: [state.install?.hub_account_id ?? ""] };
      const signed = {
        ...state,
        policy: { ...state.policy, [key]: value },
        policy_changes: { [key]: [{ change: { key, op: "set" as const, value }, class: "loud" as const }] },
        policy_by: { [key]: [null] },
      };
      const settings = renderSettingRow(row(key), rowState(row(key), input(signed)), { kind: "read" });
      expect(settings).toContain("Does not end");
      const pending = pendingBody(signed, 0, null, []);
      expect(pending).toContain(`/ledger/value/${key}`);
      expect(pending).toContain("Signed by");
      expect(pending).toContain("has not yet reported applying");
      const refused = pendingBody(signed, 0, null, [
        {
          record_sha256: state.install?.genesis_body_sha256 ?? "",
          outcome: "refused",
          refusal: "GATE_PLAN_STALE",
        },
      ]);
      expect(refused).toContain(statusWords({ kind: "could_not_apply", refusal: "GATE_PLAN_STALE" }));
      expect(refused).toContain(`href="/settings/change/${key}"`);
      expect(refused).toContain("<summary>Support details</summary><code>GATE_PLAN_STALE</code>");
      expect(refused.replace(/<details>.*?<\/details>/g, "")).not.toContain("GATE_PLAN_STALE");
      const code = "GATE_DRIFT";
      expect(statusWords({ kind: "could_not_apply", refusal: code })).toContain(code);
      expect(LEDGER_WORDS.writer_reason(code)).toContain(code);
      expect(LEDGER_WORDS.writer_reason(undefined)).toBe("the install service declined it");
      const unmapped = pendingBody(signed, 0, null, [
        { record_sha256: state.install?.genesis_body_sha256 ?? "", outcome: "refused", refusal: code },
      ]);
      expect(unmapped).toContain(`<summary>Support details</summary><code>${code}</code>`);
      expect(unmapped.split(code)).toHaveLength(2);
      expect(
        pendingBody(signed, 0, null, [{ record_sha256: state.install?.genesis_body_sha256 ?? "", outcome: "applied" }]),
      ).not.toContain(`/ledger/value/${key}`);
    }
  });
  it("is applied under first signature's record, the one the install service's reconcile journal names", () => {
    const { state } = signedOff();
    const genesis = state.install?.genesis_body_sha256 as string;
    const carried = {
      ...state,
      policy: { ...state.policy, "sensors.flowlogs": { on: true, regions: ["eu-west-1"], max_gb_per_run: 20 } },
      policy_changes: { ...state.policy_changes, "sensors.flowlogs": [{ change: {}, class: "loud" }] },
      policy_by: { ...state.policy_by, "sensors.flowlogs": [null] },
    } as unknown as typeof state;
    const r = row("sensors.flowlogs");
    expect(rowState(r, input(carried, { journal: [] })).status).toEqual({ kind: "applying" });
    expect(rowState(r, input(carried, { journal: [{ record_sha256: genesis, outcome: "applied" }] })).status).toEqual({
      kind: "applied",
    });
  });
});
