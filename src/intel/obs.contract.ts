import { CERTAINTIES, MECHANISM_IDS } from "../graph/mechanisms.js";
import { ExcludedSet } from "../model/aggregates.js";
import { RunCheckpoint } from "../model/checkpoint.js";
import { RuleSummary } from "../model/rule-summary.js";
import type { ObsContract } from "../obs/contract.js";
import { STEP_WALL_MS as WALL } from "../run/budgets.js";
import { REFRESH_SKIPS } from "../run/refresh.js";
import { DUE_ITEMS, TICK_SKIP_REASONS } from "../run/tick.js";
import { TECHNIQUE_COVERAGE } from "../selfplay/map.js";
import { CLAIM_STATUSES } from "./claims.js";
import { FQ_REFUSAL_CODES } from "./fq/types.js";

// Intelligence: every signal this subsystem adds (observability design).
export const CONTRACT = {
  subsystem: "intelligence",
  metrics: [],
  // why FQ refused a query (src/intel/fq/types.ts). how a claim check settled (src/intel/claims.ts).
  enums: {
    FqRefusalCode: FQ_REFUSAL_CODES,
    ClaimStatus: CLAIM_STATUSES,
    DueItem: DUE_ITEMS,
    TickSkipReason: TICK_SKIP_REASONS,
    RefreshSkip: REFRESH_SKIPS,
    // how a technique stands in one estate, shown beside the release map's build-time band (.1; src/selfplay/map.ts).
    TechniqueCoverage: TECHNIQUE_COVERAGE,
    // every way access can be granted, and an attack-graph edge's certainty (src/graph/mechanisms.ts).
    MechanismId: MECHANISM_IDS,
    Certainty: CERTAINTIES,
  },
  // The scan's steps.
  steps: [
    { name: "boot", wall_ms: WALL.boot, budgets: [] },
    { name: "selfcheck", wall_ms: WALL.selfcheck, budgets: [] },
    { name: "scope", wall_ms: WALL.scope, budgets: [] },
    { name: "collect_aws", wall_ms: WALL.collect_aws, budgets: [] },
    { name: "collect_k8s", wall_ms: WALL.collect_k8s, budgets: [] },
    // the scanner sweep's vulnerability chain (src/run/steps/vulns.ts); the advisory store's own view budget (384 MiB)
    // is enforced in the store, not a BudgetId.
    { name: "vulns", wall_ms: WALL.vulns, budgets: [] },
    // the name-form corpus pass spends nameform_ops.
    { name: "normalise", wall_ms: WALL.normalise, budgets: ["nameform_ops"] },
    { name: "diff", wall_ms: WALL.diff, budgets: [] },
    // glob resolution under glob_ops; the graph's evaluator, edges and search spend graph_ops. Both are reported on the
    // step record every run.
    { name: "graph", wall_ms: WALL.graph, budgets: ["graph_ops", "glob_ops"] },
    { name: "rules", wall_ms: WALL.rules, budgets: [] },
    // the investigation after the seal, phase A's code playbooks against their own row budget.
    { name: "investigate", wall_ms: WALL.investigate, budgets: ["phase_a_rows"] },
    // V-025 again over the late signals. Its ops are the counters it declares here, and it has none until the BudgetId
    // list lands.
    { name: "late_meta", wall_ms: WALL.late_meta, budgets: [] },
    // the behaviour baseline learned after the seal (src/run/steps/learn.ts).
    { name: "learn", wall_ms: WALL.learn, budgets: [] },
    // the code cases, status, phase and plan requests, before render.
    { name: "cases", wall_ms: WALL.cases, budgets: [] },
    { name: "render", wall_ms: WALL.render, budgets: [] },
    { name: "persist_post", wall_ms: WALL.persist_post, budgets: [] },
    { name: "exit", wall_ms: WALL.exit, budgets: [] },
  ],
  // the rules-only checkpoint, written once at the freeze seal and listed in the run's objects list.
  records: [
    {
      key_pattern: "runs/<run_id>.checkpoint.json",
      schema: RunCheckpoint,
      sealed_by: "objects",
    },
    // the learn step's exclusions, written once after the seal and listed in the run's objects list.
    { key_pattern: "runs/<run_id>.excluded.json", schema: ExcludedSet, sealed_by: "objects" },
    // the per-run rule summary, written once by persist and listed in the run's objects list.
    { key_pattern: "runs/<run_id>.rules.json", schema: RuleSummary, sealed_by: "objects" },
  ],
  // the late-meta codes (rules/selfcodes/intel.ts LATE_META_CODES).
  self_codes: [
    {
      code: "LLM_CANARY_HIT",
      band: "high",
      runbook: "R-01",
      owner_channel: "page",
      oracleSafe: false,
    },
    {
      code: "LLM_ENDPOINT_DRIFT",
      band: "medium",
      runbook: "R-01",
      owner_channel: "page",
      oracleSafe: false,
    },
    {
      code: "LLM_UNAVAILABLE",
      band: "medium",
      runbook: "R-01",
      owner_channel: "page",
      oracleSafe: false,
    },
    // model help is off while an uncleared canary trip from the chained ledger stands.
    { code: "LLM_TRIPPED", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // the agents' ceilings.
    { code: "AGENT_BUDGET_REACHED", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "AGENT_STEP_SKIPPED", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // the refuter could not check the narrative, so none is shown (src/agent/refute.ts).
    { code: "AGENT_REFUTER_UNAVAILABLE", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // triage units past the 40-a-tick cap wait for the next tick. Anyone who can raise findings moves it.
    { code: "AGENT_TRIAGE_DEFERRED", band: "low", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // an agent's turn carried a canary token or named the decoy. Model output moves it.
    { code: "AGENT_CANARY_HIT", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    { code: "AGENT_ROUTE_OPEN", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // a trusted state object's current version is not the one the newest chained run recorded.
    {
      code: "STATE_OBJECT_REWRITTEN",
      band: "high",
      runbook: "R-run-forged",
      owner_channel: "pager",
      oracleSafe: false,
    },
    // the event-read codes.
    {
      code: "EVENT_READ_STARVED",
      band: "critical",
      runbook: "R-14",
      owner_channel: "pager",
      oracleSafe: false,
    },
    {
      code: "EVENT_READ_FLOODED",
      band: "high",
      runbook: "R-14",
      owner_channel: "page",
      oracleSafe: false,
    },
    // the run changed after the freeze seal (run/freeze.ts). The run is persisted FAILED with this note.
    {
      code: "MODEL_FENCE_BREACH",
      band: "critical",
      runbook: "R-01",
      owner_channel: "page",
      oracleSafe: false,
    },
    // the trail stream delivering later than its bound; anyone who can delay delivery moves it.
    {
      code: "STREAM_LAGGING",
      band: "medium",
      runbook: "R-14",
      owner_channel: "page",
      oracleSafe: false,
    },
    // the lane's silence checks. Anyone who can edit a forwarder, a queue or the trail moves them.
    { code: "LANE_GAP", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_SUPPRESSED", band: "critical", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_RECEIVE_FAULT", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_STALLED", band: "high", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "FORWARDER_TAMPERED", band: "critical", runbook: "R-14", owner_channel: "pager", oracleSafe: false },
    { code: "LANE_FLOODED", band: "medium", runbook: "R-14", owner_channel: "page", oracleSafe: false },
    // cases past the bound were not investigated; anyone who can raise many findings moves it.
    { code: "INTEL_CASES_SKIPPED", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // anyone who can write policies with costly patterns moves it (a graph bomb), so it is never oracleSafe.
    { code: "GLOB_BOUNDED", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // anyone who can create principals moves it (a name flood), so it is never oracleSafe.
    { code: "NAMEFORM_BOUNDED", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // anyone who can create principals or grants moves it (a graph bomb), so it is never oracleSafe.
    { code: "GRAPH_BOUNDED", band: "medium", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // a checker confirmed with a citation the engine refused. Moved by whatever records a checker reads.
    { code: "CHECKER_DEFECT", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
    // the decoys' Secret differs from the signed set; anyone who can write the Secret moves it.
    { code: "EMBER_SET_MISMATCH", band: "high", runbook: "R-23", owner_channel: "page", oracleSafe: false },
  ],
  witness_codes: [],
  health: [],
  // the freeze seal and the rules-only checkpoint.
  log_events: [
    "dashboard.account_reads.unbuilt",
    "persist.dashboard.account_reads_failed",
    "state.trusted.read",
    "state.trusted.unversioned",
    "model.ledger.unread",
    "model.prices.unread",
    // (W07): the shipped ASN table was missing or damaged at boot; the run goes on without AS numbers.
    "asn.table.unread",
    "freeze.sealed",
    "freeze.breach",
    "checkpoint.written",
    "checkpoint.failed",
    "state.held.read",
    // the per-run rule summary (src/run/rule-summary.ts), and a write of it that failed.
    "rules.summary.written",
    "rules.summary.failed",
    // the first run under a field table upgraded the written rules, or could not read whether it had.
    "rules.custom.upgrade",
    "rules.custom.upgrade_unread",
    "rules.custom.lane_hits",
    // the adopted vendor pack was loaded or refused (a closed code), or its stocked source could not be read.
    "rules.pack",
    "rules.pack.unread",
    // the principals' privilege tiers could not be worked out (the cases step then reads none); the run goes on.
    "rules.tiers_unread",
    // the ticks' refreshed records a log run laid over the held snapshot, or could not read.
    "tick.overlay.read",
    "tick.overlay.unread",
    // what the learn step kept from the baseline, and a learn or exclusion write that failed.
    "learn.finished",
    "learn.failed",
    // the cadence's ticks and the signals it raised (src/run/tick.ts, src/run/lifecycle.ts makeRunCommand).
    "cadence.tick",
    "cadence.signal",
    // the run kept the node's clock because no AWS answer at boot carried a time (src/run/self.ts).
    "run.clock.local",
    // the sweep's install inventory (src/run/footprint-step.ts): counts and closed words only.
    "footprint.written",
    "footprint.unread",
    "footprint.failed",
    // the vulnerability chain (src/run/steps/vulns.ts): counts and closed words only.
    "vulns.matched",
    "vulns.knowledge.unread",
    "vulns.state.unread",
    "vulns.state.unwritten",
    // the scanner's sources in the sweep and the tick's re-match of the stored inventory.
    "vulns.sources.read",
    "vulns.sources.unread",
    "vulns.tick.matched",
    "vulns.tick.unread",
    "vulns.tick.filed",
    // phase A's counts, and a store the sealed records could not build (its closed StoreBuildCode).
    "investigate.finished",
    "investigate.store_refused",
    // the cases step's counts, a case_plan proposal that did not write, and a step that threw (never fatal).
    "cases.finished",
    "cases.plan_write_failed",
    "cases.failed",
    // the previous run's case index that could not be read, this run's index and the console's live snapshot.
    "cases.prior_unread",
    "cases.index_failed",
    // a run whose cases were not published after its ledger write, with the reason; and a later run that published
    // the case pointer such a run held.
    "cases.publication_held",
    "cases.publication_recovered",
    "cases.readback_failed",
    // a blast-radius simulator call or the sweep cache that could not be read or written.
    "cases.blast_unread",
    "cases.entry_refused",
    "cases.blast.record",
    "live.snapshot.written",
    "live.snapshot.refused",
    "live.snapshot.failed",
    // a log run's cases written into the full snapshot, or why not (no full snapshot, unreadable, conflict).
    "live.snapshot.merged",
  ],
  // ("Live"): the command center's poll of the live case source.
  console_routes: [
    "/live.json",
    "/cases",
    "/posture/ranking",
    "/posture/readiness.txt",
    "/posture",
    // the Harden page, one link from Risks.
    "/harden",
    // the runbooks the image embeds, served by the console and linked from findings, Health rows and the digest.
    "/runbooks",
    "/runbooks/:id",
    // the Vulnerabilities page and its long tail, and the advisory setting under Watching.
    "/vulnerabilities",
    "/vulnerabilities/long-tail",
    // the advisory and resource pages, "Where do we run...?" and the search that leads to them.
    "/vulnerabilities/a/:id",
    "/vulnerabilities/r/:handle",
    "/vulnerabilities/where",
    "/vulnerabilities/search",
    "/settings/watching/advisories",
    "/footprint",
    "/uninstall",
    "/agents",
    "/now/live",
    "/overview",
    // filtered CSV export of the current Findings view, canonical finding permalink, and next-scan re-check request.
    "/findings.csv",
    "/findings/:id",
    "/findings/:id/recheck",
    "/cases/parts",
    "/c/:case_id",
    "/c/:case_id/parts",
    "/i/:id",
    "/c/k-:ref",
    "/c/m-:ref",
    "/chat",
    "/chat/plan/:case/:stage",
    // (A3.1 "Live"): the Now state in closed words and counts, polled every 15 s.
    "/api/now",
    // the chat question as JSON, behind the same gate.
    "/api/chat",
  ],
} as const satisfies ObsContract;
