import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AgentBudget } from "../../agent/ceilings.js";
import type { ResolveContext } from "../../agent/followup.js";
import { FollowUpRead } from "../../agent/turn.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { aggregates, event, evidence, finding, RUN_ID, receipt, T0, T1 } from "../../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../../model/config.js";
import { HandleTable } from "../../normalise/handles.js";
import { FollowupExecutor, type FollowupPorts } from "./followup.js";
import { FollowupNotWired } from "./ports.js";

// (wiring audit 2 D4): one request of a follow-up plan that is not wired or is refused leaves that request unanswered;
// the rest of the plan still answers.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const NOW = Date.parse("2026-10-20T10:00:00.000Z");
const KEY = "AKIAABCDEFGHIJKLMNOP";
const W = { from: "2026-09-08T05", to: "2026-09-08T06" };

function setup(urgency: "suspected" | "active_attack", over: Partial<FollowupPorts>) {
  const table = new HandleTable();
  const cred = table.string(KEY);
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T1,
    horizon: T0,
    evidence: [evidence()],
    events: [event()],
    findings: [finding()],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [receipt()], controls: [], regions_by_account: {}, clusters: [] },
  });
  const budget = new AgentBudget({
    ceilings: DEFAULT_AGENT_CEILINGS,
    lock: LOCK,
    prices: null,
    daySpend: { ok: true, day: "2026-10-20", usd: 0, gb: 0, chats: new Map() },
    cases: [{ id: "case-1", status: urgency, jewel_reach: false, still_growing: false }],
    runId: "r",
    runStartMs: NOW,
    clock: () => NOW,
  });
  const ports: FollowupPorts = {
    lookupEvents: () => Promise.resolve({ events: [] }),
    insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
    iamEntity: () => Promise.resolve({ evidence: [] }),
    simulate: () => Promise.resolve({ evidence: [] }),
    sweepCache: () => ({ evidence: [] }),
    storedEvents: () => [],
    lookupSlack: () => 100,
    keyed: (v) => (v === KEY ? "fedcba9876543210fedcba9876543210" : "00000000000000000000000000000000"),
    ...over,
  };
  const resolve: Omit<ResolveContext, "closure"> = {
    urgency,
    lookup: (h) => table.expand(h)?.text,
    k8s_identities: new Set(),
    embers: new Set(),
  };
  const ex = new FollowupExecutor({ ports, budget, store, table, resolve, case_id: "case-1" });
  return { ex, cred, budget };
}

const byCred = (cred: string) => FollowUpRead.parse({ read: "trail.by_credential", credential: cred, window: W });

describe("a follow-up plan with one refused request still answers the rest", () => {
  it("answers a suspected read from the store when its Insights request is not granted", async () => {
    const { ex, cred, budget } = setup("suspected", {
      insights: () => Promise.reject(new FollowupNotWired("insights")),
      // An event the lane stored, in the read's window, made with the key the read names.
      storedEvents: () => [{ ...event(), tid: "t/00000000-0000-4000-8000-00000000abcd" }],
    });
    const before = budget.dayBlock().gb;
    const a = await ex.read(byCred(cred), new Set([cred]));
    expect(a.ok).toBe(true);
    // The stored event the key used is the answer; the refused query is charged its hold, never left unbooked.
    expect(ex.addendum().events).toHaveLength(1);
    expect(budget.dayBlock().gb - before).toBeGreaterThan(0);
  });

  it.each([
    [50, true, true],
    [2, true, true],
    [0, true, true],
    [50, false, false],
    [51, false, true],
  ] as const)("combines %i retained rows with upstream truncation %s", async (count, truncated, expected) => {
    const events = [...Array.from({ length: count }, () => event()), { invalid: true }];
    const { ex, cred } = setup("active_attack", { lookupEvents: async () => ({ events, truncated }) });
    const answer = await ex.read(byCred(cred), new Set([cred]));
    expect(answer).toMatchObject({ ok: true, value: { truncated: expected } });
    if (answer.ok) expect(answer.value).toHaveProperty("events.length", Math.min(50, count));
  });

  it("is refused only when every request of the plan is", async () => {
    const { ex, cred } = setup("active_attack", {
      lookupEvents: () => Promise.reject(new Error("AccessDenied")),
    });
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(false);
  });
});
