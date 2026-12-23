import { describe, expect, it } from "vitest";
import { OBS_FILTERS } from "../../tools/alarms.js";
import { defendIntegrity } from "../defend/integrity.js";
import { finding } from "../model/__fixtures__/samples.js";
import type { Finding } from "../model/finding.js";
import { ObsBlock } from "../model/ledger.js";
import { WebhookHealth, webhookHealth } from "../notify/destination.js";
import { DEFEND_SOLO_CRITICAL, replayDefend } from "../replay/defend.js";
import { STOLEN_KEY } from "../replay/stolen-key.js";
import { baseInput } from "../rules/__fixtures__/estate.js";
import { RULES, RuleCtxInput, runDetection } from "../rules/index.js";
import { isSelfCode, selfCodeSpec } from "../rules/selfcodes/index.js";
import { obsBlock } from "../run/obs-block.js";
import type { TrustedTime } from "../time/trusted.js";
import { EMPTY_STATE } from "../verifier/ledger.js";
import { baseDraft, iso, span, T0, ulid, witnessView } from "./__fixtures__/telemetry.js";
import { CATALOG } from "./catalog.js";
import { NEVER_ORACLE_SAFE_CODES } from "./contract.js";
import { type HealthInput, healthOf, INTEGRITY_CHECKS, recentRunOf } from "./health.js";
import { buildTelemetry, HealthVerdict, type RunTelemetry, type RunTelemetryDraft } from "./telemetry.js";
import { NOTICE_CODES } from "./thresholds.js";
import { checkSentence, headlineText } from "./words.js";

// the oracle test (4.0 rule 6, 7.1). One install, one instant, one configuration, replayed several ways: a quiet
// control; a detection (the stolen-key replay's findings and a Witness statement that carries a detection-class burn);
// a signed Defend act with a containment still being signed; an investigation with planner spans, spend, claims and a
// canary hit; and all of them at once. Every surface a reader outside the console can see by default and that exists in
// this tree is rendered from the product's own code and must be byte-identical across all of them: `/health.json` (the
// integrity verdict), the ledger `obs` block, what the always-on metric filters read of the ledger record, and the
// webhook health words. The console's full verdict is rendered too, as the control that proves the scenarios reach the
// product: it is allowed to move, and does.
//
// Every variant runs at the same instant with the same run ids, so the "except timestamps and run counters" clause of
// 7.1 needs no masking here: the bytes must be equal outright.
//
// Extended later, never weakened: add the `liveness` and `process` expositions (and move their members from
// AWAITING_PROOF to PROVEN_METRICS, which is what lets the catalogue claim `oracleSafe`); the EMF summary lines; the
// real burn statement; the real Defend act (done: below); the real investigation.

// ---- The catalogue's claims ----

// Catalogue members whose every series this test renders and holds equal. Only these may claim `oracleSafe: true`.
// Empty in M1: no Prometheus encoder, metrics reader or EMF writer exists in this tree yet, so no metric surface can be
// rendered, and nothing is claimed that was not proven (principle 7).
const PROVEN_METRICS: readonly string[] = [];

// The default-visible members (3.3.2 `liveness` and `process`, and the EMF summary) still waiting for the surface that
// proves them, with the change that brings it. A member leaves this list for PROVEN_METRICS in the change that renders
// it here; the list may only shrink.
const AWAITING_PROOF: Readonly<Record<string, "OB-29/OB-30" | "OB-38">> = Object.freeze({
  "wardensec.build_info": "OB-29/OB-30",
  "wardensec.up": "OB-29/OB-30",
  "wardensec.obs.projection_age": "OB-29/OB-30",
  "wardensec.telemetry.age": "OB-29/OB-30",
  "wardensec.run.last_finished_timestamp": "OB-29/OB-30",
  "wardensec.run.last_complete_timestamp": "OB-29/OB-30",
  "wardensec.run.interval": "OB-29/OB-30",
  "wardensec.run.last_state": "OB-29/OB-30",
  "wardensec.runs": "OB-29/OB-30",
  "wardensec.runs_died": "OB-29/OB-30",
  "wardensec.receipt.coverage": "OB-29/OB-30",
  "wardensec.chain_ok": "OB-29/OB-30",
  "wardensec.witness.statement_age": "OB-29/OB-30",
  "wardensec.witness.integrity_ok": "OB-29/OB-30",
  "wardensec.license.state": "OB-29/OB-30",
  "wardensec.license.expiry_timestamp": "OB-29/OB-30",
  "wardensec.health.status": "OB-29/OB-30",
  "wardensec.health.driver": "OB-29/OB-30",
  "wardensec.slo": "OB-29/OB-30",
  "wardensec.slo.budget_remaining": "OB-29/OB-30",
  "wardensec.slo.target": "OB-29/OB-30",
  "wardensec.obs.start_time": "OB-29/OB-30",
  "wardensec.obs.read_errors": "OB-29/OB-30",
  "wardensec.obs.label_refused": "OB-29/OB-30",
  "wardensec.scrapes": "OB-29/OB-30",
  "wardensec.process.up": "OB-29/OB-30",
  "wardensec.process.heap_used": "OB-29/OB-30",
  "wardensec.eventloop.lag": "OB-29/OB-30",
  "wardensec.process.start_time": "OB-29/OB-30",
});

// ---- One install, one instant ----

const HOUR = 3600;
const FINISH = T0 + 600_000; // baseDraft's sealed_at
const NOW_MS = FINISH + 600_000;
const WALL_MS = 60_000;

function trusted(ms: number): TrustedTime {
  return { local_ms: ms, aws_ms: ms, skew_ms: 0, now: { early: ms, late: ms }, skewed: false, slow_readings: 0 };
}

// A V-025 finding raising a self code, as the board holds it.
function selfFinding(code: string, state: Finding["state"], band: Finding["severity"]["assigned"]): Finding {
  return {
    ...finding(),
    finding_id: `self-${code}-${state}`,
    rule_id: "V-025",
    mode: "meta",
    evidence: [],
    state,
    severity: { floor: band, ceiling: band, assigned: band, reasons: [] },
    facts: { code, subject: "s" },
  };
}

const live = (fs: readonly Finding[]): Finding[] => fs.filter((f) => f.state !== "UNOBSERVED");
const detect = (input: unknown): Finding[] =>
  live(runDetection({ ctx: RuleCtxInput.parse(input), rules: RULES }).findings);

// The estate the quiet control watches, and the same estate under the stolen-key intrusion.
const QUIET_BOARD = detect(baseInput());
const ATTACK_BOARD = detect(STOLEN_KEY.input());

// What every variant's board holds besides its detections: a notice code first raised this run (so notice_new is not
// trivially zero) and a standing critical code (which must never be counted again).
const STANDING: readonly Finding[] = [
  selfFinding("STEP_NEAR_WALL", "NEW", "medium"),
  selfFinding("RUN_STOPPED", "PERSISTING", "high"),
];

interface World {
  board: Finding[];
  draft: RunTelemetryDraft;
  witness: ReturnType<typeof witnessView>;
}

type Baseline = "healthy" | "degraded";

// The quiet control. `degraded` is the same install with a tenth of its reads failing and an unread Witness check, so
// the integrity verdict is not trivially `healthy`.
function quiet(baseline: Baseline): World {
  const d = baseDraft();
  d.collect.cells_expected = 900;
  d.collect.status.OK = baseline === "healthy" ? 900 : 810;
  d.collect.status.FAILED = baseline === "healthy" ? 0 : 90;
  d.alarms_read_at = iso(T0);
  d.steps = (["boot", "collect_aws", "rules", "model", "persist_post"] as const).map((step, i) => ({
    step,
    span_id: `${String(i + 1).padStart(16, "0")}`,
    start_ms: i * 1000,
    duration_ms: 6_000,
    wall_ms: WALL_MS,
    outcome: "ok" as const,
    heap_peak_mb: 300,
    rss_peak_mb: 500,
  }));
  d.integrity.authority = { seq: 10, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 };
  d.integrity.defend = QUIET_DEFEND;
  d.intel.model_state = "on";
  d.intel.day_cap_micros = 5_000_000;
  d.intel.run_cap_micros = 1_000_000;
  const w = witnessView();
  w.at = iso(FINISH + 300_000);
  w.open = [{ band: "medium", class: "integrity", n: 1 }];
  if (baseline === "degraded") w.integrity = { ...w.integrity, [Object.keys(w.integrity)[0] as string]: "UNREAD" };
  return { board: [...QUIET_BOARD, ...STANDING], draft: d, witness: w };
}

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;

// The detection: the intrusion's findings on the board, the estate counts they move in the run record, and a Witness
// statement carrying the burn of an Ember as detection-class open codes (the reader's view; brings the real statement).
function detection(w: World): void {
  w.board = [...ATTACK_BOARD, ...STANDING];
  for (const f of ATTACK_BOARD) {
    const s = f.severity.assigned;
    w.draft.estate.open[s] += 1;
    if (f.state === "NEW" || f.state === "BASELINE" || f.state === "REOPENED") w.draft.estate.opened[s] += 1;
  }
  w.witness.open = [...w.witness.open, { band: "critical", class: "detection", n: 2 }];
}

// a real Defend act. One keeper signs a critical containment, confirms it by mail, waits the announced hold, and the
// verifier runs it on the account (src/replay/defend.ts, the product's own judge, hold, ledger and hands); the run
// record's numbers are what src/defend/integrity.ts reads from that ledger, with the containment still in force. The
// quiet control is the same verifier with an empty ledger, ticking as recently. A second containment is still being
// signed (pending in the authority lock; the authority side stays modelled).
const LIVE_ACT = await replayDefend({ ...DEFEND_SOLO_CRITICAL, revert: false });
const QUIET_DEFEND = defendIntegrity({
  state: EMPTY_STATE,
  entries: [],
  last_healthy_tick_ms: 0,
  now: LIVE_ACT.integrity.tick_age_s * 1000,
});
function defend(w: World): void {
  w.draft.integrity.defend = LIVE_ACT.integrity;
  w.draft.integrity.authority = { seq: 12, ok: true, refused_new: 0, pending_locked: 1, active_quiet: 0, keepers: 2 };
}

// An investigation: phase A cases, phase B planner calls and their spans, spend, claims, planted canaries and one
// that surfaced in model output (LLM_CANARY_HIT, raised on the board), and the model step running close to its wall.
function investigation(w: World): void {
  const i = w.draft.intel;
  i.phase_a = { cases: 3, skipped: 1, row_visits: 240, wall_ms: 4_000 };
  i.phase_b = { calls: 4, row_visits: 120, wall_ms: 9_000 };
  i.run_usd_micros = 420_000;
  i.day_usd_micros = 900_000;
  i.claims = [{ by: "t4", status: "confirmed", n: 2 }];
  i.canary.planted = { ...i.canary.planted, decoy: 2, prompt_leak: 1 };
  i.canary.hits = [{ subject: "prompt_leak", kind: "decoy_read" }];
  w.draft.spans = [span(1, "run", 50_000), span(2, "phase", 9_000), span(3, "planner_call", 2_000)];
  const model = w.draft.steps.find((s) => s.step === "model");
  if (model !== undefined) model.duration_ms = Math.floor(WALL_MS * 0.95);
  w.draft.self_codes = [{ code: "LLM_CANARY_HIT", band: "high", since: iso(T0), first_this_run: true }];
  w.board = [...w.board, selfFinding("LLM_CANARY_HIT", "NEW", "high")];
}

const SCENARIOS = {
  quiet: [] as ((w: World) => void)[],
  detection: [detection],
  defend: [defend],
  investigation: [investigation],
  everything: [detection, defend, investigation],
} as const;
type Scenario = keyof typeof SCENARIOS;

// ---- What each variant shows ----

interface Surfaces {
  health_json: string;
  obs_block: string;
  filter_reads: string;
  webhook_words: string;
  // Console only: allowed to move.
  console_full: string;
}

// What a run does with its world, in the product's order: seal the telemetry, judge integrity over it, write the
// verdict into the record, then build the ledger's obs block from the board and the record.
function run(baseline: Baseline, scenario: Scenario): { s: Surfaces; t: RunTelemetry } {
  const w = quiet(baseline);
  for (const edit of SCENARIOS[scenario]) edit(w);
  const sealed = buildTelemetry(w.draft, { scopeSize: 50 });
  const log = buildTelemetry({ ...baseDraft(), profile: "log", run_id: ulid(2) }, { scopeSize: 50 });
  w.witness.heads = { full: sealed.run_id, log: log.run_id };
  const input = (t: RunTelemetry): HealthInput => ({
    telemetry: { full: t, log, orders: null },
    heads: {
      full: { run_id: t.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      log: { run_id: log.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      orders: null,
    },
    recent_full: [recentRunOf(t)],
    orders_on: false,
    witness: w.witness,
    witness_prev: w.witness,
    witness_absent: false,
    intervals_s: { full: 6 * HOUR, log: HOUR },
    exports: [],
    scrape: null,
    projection_at: null,
    filters: "match",
    rollups: { missing: 0, unsealed: 0 },
    now: trusted(NOW_MS),
  });
  const integrity = healthOf(input(sealed), "integrity");
  const full = healthOf(input(sealed), "full");
  if (integrity.scope !== "integrity" || full.scope !== "full") throw new Error("healthOf returned the wrong scope");
  const t: RunTelemetry = { ...sealed, health: full, health_integrity: integrity };
  const block = obsBlock({
    findings: w.board,
    telemetry: t,
    written: { counters: true, telemetry: true },
    logOverride: false,
  });
  ObsBlock.parse(block);
  HealthVerdict.parse(integrity);
  // The ledger record as the hub's filters see it; profile and state are the run's, not the scenario's.
  const record = { profile: "full", state: "COMPLETE", obs: block };
  const words = webhookHealth(integrity);
  WebhookHealth.parse(words);
  return {
    t,
    s: {
      health_json: JSON.stringify(integrity),
      obs_block: JSON.stringify(block),
      filter_reads: JSON.stringify(filterReads(record)),
      webhook_words: JSON.stringify({
        health: words,
        headline: headlineText(integrity),
        checks: integrity.checks.map((c) => checkSentence(c.id, c.status)),
      }),
      console_full: JSON.stringify(full),
    },
  };
}

// The selectors the always-on filters read ($.a.b in a pattern or a value), and what each finds in the record.
const SELECTOR = /\$\.([a-z_]+(?:\.[a-z_0-9]+)*)/g;
function filterSelectors(): string[] {
  const out = new Set<string>();
  for (const f of OBS_FILTERS) {
    for (const m of `${f.pattern} ${f.value}`.matchAll(SELECTOR)) out.add(m[1] as string);
  }
  return [...out].sort();
}
function filterReads(record: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const sel of filterSelectors()) {
    let v: unknown = record;
    for (const k of sel.split("."))
      v = v !== null && typeof v === "object" ? (v as Record<string, unknown>)[k] : undefined;
    out[sel] = v === undefined ? "<absent>" : v;
  }
  return out;
}

const DEFAULT_SURFACES = ["health_json", "obs_block", "filter_reads", "webhook_words"] as const;
const SCENARIO_NAMES = Object.keys(SCENARIOS) as Scenario[];

describe("the observability oracle test", () => {
  it("replays a real detection: the intrusion's board holds findings the quiet board does not", () => {
    const quietIds = new Set(QUIET_BOARD.map((f) => f.finding_id));
    const fresh = ATTACK_BOARD.filter((f) => !quietIds.has(f.finding_id));
    expect(fresh.length).toBeGreaterThan(3);
    expect(fresh.some((f) => f.severity.assigned === "critical" || f.severity.assigned === "high")).toBe(true);
    expect(SEV_ORDER.length).toBe(5);
  });

  for (const baseline of ["healthy", "degraded"] as const) {
    describe(`over a ${baseline} install`, () => {
      const control = run(baseline, "quiet");

      for (const scenario of SCENARIO_NAMES.filter((n) => n !== "quiet")) {
        it(`shows nothing outside the console when the run holds ${scenario}`, () => {
          const v = run(baseline, scenario);
          for (const surface of DEFAULT_SURFACES) expect(v.s[surface], surface).toBe(control.s[surface]);
        });
      }

      it("lets the console's full verdict see what the outside does not", () => {
        expect(run(baseline, "investigation").s.console_full).not.toBe(control.s.console_full);
      });
    });
  }

  it("replays a real Defend act (DF-S57): signed, confirmed, held, announced and run, its containment in force", () => {
    expect(LIVE_ACT.mails).toEqual(["SIGN", "CONFIRM", "HOLD", "APPROVED", "ACTED"]);
    expect(LIVE_ACT.ledger[0]).toBe("accepted");
    expect(LIVE_ACT.audit.signals).toEqual([]);
    expect(LIVE_ACT.integrity).toMatchObject({ live: 1, applied_24h: 1, reverted_24h: 0, paused: false });
    expect(LIVE_ACT.integrity.tick_age_s).toBe(QUIET_DEFEND.tick_age_s);
    expect(LIVE_ACT.integrity.seq).toBeGreaterThan(QUIET_DEFEND.seq);
    // The console sees the act; nothing outside it does (the scenario loop above).
    expect(run("healthy", "defend").t.integrity.defend).toEqual(LIVE_ACT.integrity);
  });

  it("is a live probe: the default surfaces do move with integrity, and differ between the two baselines", () => {
    const healthy = run("healthy", "quiet");
    const degraded = run("degraded", "quiet");
    expect(JSON.parse(healthy.s.health_json).verdict).toBe("healthy");
    expect(JSON.parse(degraded.s.health_json).verdict).not.toBe("healthy");
    for (const surface of DEFAULT_SURFACES) expect(degraded.s[surface], surface).not.toBe(healthy.s[surface]);
  });

  it("counts the standing board, so the obs block is not trivially empty", () => {
    const b = JSON.parse(run("healthy", "everything").s.obs_block) as ObsBlock;
    expect(b).toMatchObject({ notice_new: 1, self_critical_new: 0, receipts_ok: 900, receipts_wanted: 900 });
  });

  it("reads only fields of the ledger record this test builds from product code or holds as run facts", () => {
    // A filter that reads anything else (a finding count, a severity) would pass here vacuously, so it is refused
    // until this test renders that field across the scenarios.
    for (const sel of filterSelectors())
      expect(["profile", "state", "msg"].includes(sel) || sel.startsWith("obs."), sel).toBe(true);
  });

  it("judges integrity only by checks a detection cannot move: none reads findings, Defend, the model or the estate", () => {
    for (const id of ["self.critical", "chain.defend", "defend.sweep", "model.canary", "model.spend"]) {
      expect(INTEGRITY_CHECKS.has(id as never), id).toBe(false);
    }
  });

  it("keeps every code a hostile input can raise out of the always-on counts", () => {
    for (const code of NEVER_ORACLE_SAFE_CODES.filter(isSelfCode)) {
      expect(NOTICE_CODES as readonly string[], code).not.toContain(code);
      expect(selfCodeSpec(code).band[1], code).not.toBe("critical");
      for (const band of selfCodeSpec(code).band) {
        const b = obsBlock({
          findings: [selfFinding(code, "NEW", band)],
          telemetry: null,
          written: { counters: true, telemetry: true },
          logOverride: false,
        });
        expect(b.self_critical_new + b.notice_new, code).toBe(0);
      }
    }
  });

  describe("the catalog's oracle-safe claims", () => {
    it("claims oracleSafe only for members this test proves, and never in the defend family", () => {
      const proven = new Set(PROVEN_METRICS);
      for (const m of CATALOG) if (m.oracleSafe) expect(proven.has(m.otel), m.otel).toBe(true);
      for (const name of PROVEN_METRICS) expect(CATALOG.find((m) => m.otel === name)?.family).not.toBe("defend");
    });

    it("lists every default-visible member as proven or awaiting a named surface, and nothing else", () => {
      const defaults = CATALOG.filter((m) => m.family === "liveness" || m.family === "process" || m.emf === "summary");
      const listed = new Set([...PROVEN_METRICS, ...Object.keys(AWAITING_PROOF)]);
      expect([...defaults.map((m) => m.otel)].filter((n) => !listed.has(n))).toEqual([]);
      const known = new Set(CATALOG.map((m) => m.otel));
      expect([...listed].filter((n) => !known.has(n))).toEqual([]);
      for (const n of PROVEN_METRICS) expect(n in AWAITING_PROOF, n).toBe(false);
    });
  });
});
