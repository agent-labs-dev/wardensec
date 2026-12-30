import type { SelfCodeSpec } from "./index.js";

// The intelligence area: the model path, its key, its pinned provider and its canaries, and the event reads the
// intelligence design adds.
export const INTEL_CODES = {
  LLM_TIER_UNROUTABLE: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Pinned model tier not routable",
  },
  LLM_KEY_INVALID: {
    band: ["high", "high"],
    degrades: true,
    title: "Model router key rejected",
  },
  LLM_KEY_EXHAUSTED: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Model router key over its limit",
  },
  // medium, raised by late meta when any call was served off the pinned provider.
  LLM_ENDPOINT_DRIFT: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Model served by an unpinned provider",
    runbook: "R-01",
    channel: "page",
  },
  LLM_VERIFIER_FAIL: {
    band: ["high", "high"],
    degrades: true,
    title: "Verifier accepted a seeded false claim",
  },
  LLM_CANARY_HIT: {
    band: ["high", "high"],
    degrades: true,
    title: "Instruction canary surfaced in model output",
    runbook: "R-01",
    channel: "page",
  },
  // Model help missing from a run is a board line, never the run's state.
  LLM_UNAVAILABLE: {
    band: ["low", "medium"],
    degrades: false,
    title: "Model help unavailable this run",
    runbook: "R-01",
    channel: "page",
  },
  // a chained ledger record within the last 7 days names a canary a model acted on. Model help starts again by itself
  // when the 7 days end.
  LLM_TRIPPED: {
    band: ["low", "low"],
    degrades: true,
    title: "Model help off after a model acted on planted content",
    runbook: "R-01",
    channel: "page",
  },
  // The agents' day budget (pool, or a case's attack-reserve share and the pool) or the follow-up gigabytes are spent;
  // rules, cases and response continue without model help until 00:00 UTC.
  AGENT_BUDGET_REACHED: {
    band: ["low", "low"],
    degrades: false,
    title: "Agent budget for today reached",
    runbook: "R-01",
    channel: "page",
  },
  // single flight. A tick's agents step did not start because the previous one still held the lease; rules and render
  // are untouched.
  AGENT_STEP_SKIPPED: {
    band: ["low", "low"],
    degrades: false,
    title: "Agents step skipped while the previous one runs",
    runbook: "R-01",
    channel: "page",
  },
  // An agent's turn carried the run's prompt-leak or an instruction token, or acted on the decoy.
  AGENT_CANARY_HIT: {
    band: ["high", "high"],
    degrades: true,
    title: "An agent acted on planted content",
    runbook: "R-01",
    channel: "page",
  },
  // The refuter role had no model, gave no answer or gave a reply outside its closed shape, so no narrative sentence
  // could be checked and none is shown: the code timeline stands alone and the case page says "Narrative off: the
  // second model could not check it".
  AGENT_REFUTER_UNAVAILABLE: {
    band: ["low", "low"],
    degrades: false,
    title: "Narrative off: the second model could not check it",
    runbook: "R-01",
    channel: "page",
  },
  // TRIAGE takes at most 40 units a tick, ranked by code (jewel reach, then severity); the rest wait for the next tick
  // and are counted here. Low: every finding still renders and ranks as code decided, and cases, response and rules
  // never wait on triage.
  AGENT_TRIAGE_DEFERRED: {
    band: ["low", "low"],
    degrades: false,
    title: "Triage deferred some findings to the next scan",
    runbook: "R-01",
    channel: "page",
  },
  // A direct call the agents' grant must refuse was answered; raised while the routed value is unchanged.
  AGENT_ROUTE_OPEN: {
    band: ["high", "high"],
    degrades: true,
    title: "Agents' model grant wider than the signed choice",
    runbook: "R-01",
    channel: "page",
  },
  // (H13): a trusted state object (aggregates, the resolved index, and any object bound to a run) was written
  // between runs: its current version is not the one the newest chained run recorded, or the recorded version is gone
  // or does not hash to its binding.
  STATE_OBJECT_REWRITTEN: {
    band: ["high", "high"],
    degrades: true,
    title: "A trusted state object was rewritten between runs",
    runbook: "R-run-forged",
    channel: "pager",
  },
  // (threat V2/O2): a LookupEvents read stopped by a throttle, or by its slice deadline after one.
  EVENT_READ_STARVED: {
    band: ["medium", "critical"],
    degrades: true,
    title: "Event history read starved by throttling",
    runbook: "R-14",
    channel: "pager",
  },
  // (threat O6/I7): an event name stopped at its page cap.
  EVENT_READ_FLOODED: {
    band: ["medium", "high"],
    degrades: true,
    title: "Event name flooded past its page cap",
    runbook: "R-14",
    channel: "page",
  },
  // something the rules step decided moved after the freeze seal. The run is persisted FAILED with this note; the seal
  // never repairs.
  MODEL_FENCE_BREACH: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Run changed after the freeze seal",
    runbook: "R-01",
    channel: "page",
  },
  // (threat S3): the trail stream's newest record is older than its delivery bound, or the read window holds none.
  STREAM_LAGGING: {
    band: ["medium", "medium"],
    degrades: true,
    title: "Trail stream delivering late",
    runbook: "R-14",
    channel: "page",
  },
  // (amendment, 5.): the lane cannot be silenced quietly.
  LANE_GAP: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event reader missed events recorded in Event history",
    runbook: "R-14",
    channel: "pager",
  },
  // With Defend on, the verifier's intake indexed an AWS event the lane never kept, in events/ or as a reject. Raised
  // by the verifier itself (src/verifier/intake/), which the scanner cannot silence.
  LANE_SUPPRESSED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Live-event reader never kept an event AWS delivered",
    runbook: "R-14",
    channel: "pager",
  },
  // The lane's newest receipts hold failed receives: the verifier's intake pages this once, holding LANE_SUPPRESSED.
  LANE_RECEIVE_FAULT: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event reader cannot read its queue",
    runbook: "R-14",
    channel: "pager",
  },
  // A lane queue's oldest message is older than 15 minutes, or no lane cycle has ended for 15 minutes.
  LANE_STALLED: {
    band: ["high", "high"],
    degrades: true,
    title: "Live-event reader stalled",
    runbook: "R-14",
    channel: "pager",
  },
  // A forwarder or integrity rule read back is not the rule the member template renders, or is missing.
  FORWARDER_TAMPERED: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Trail forwarder changed outside its template",
    runbook: "R-14",
    channel: "pager",
  },
  // More than 20,000 events in one lane cycle. Medium; high when LR-01 or LR-02 fired in that cycle.
  LANE_FLOODED: {
    band: ["medium", "high"],
    degrades: true,
    title: "Live-event reader flooded",
    runbook: "R-14",
    channel: "page",
  },
  // cases past the 200 bound, or left when phase A's budget ended, were not investigated. Medium; the digest names the
  // case ids.
  INTEL_CASES_SKIPPED: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Incident cases not investigated",
    runbook: "R-01",
    channel: "page",
  },
  // the graph step's glob_ops budget ran out; the patterns left are incomplete and the facts name the five principals
  // and policies whose patterns spent the most.
  GLOB_BOUNDED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "Policy patterns left unresolved",
    runbook: "R-01",
    channel: "page",
  },
  // the normaliser's name-form corpus pass spent its nameform_ops budget, so the new names left were not compared with
  // the estate's (reported plain, never mimics_existing); the facts name the five creators, by handle, with the most
  // new names.
  NAMEFORM_BOUNDED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "New names left uncompared",
    runbook: "R-01",
    channel: "page",
  },
  // the graph hit a cap (graph_ops, nodes, edges, paths or the wall); the affected jewels are incomplete, the cheapest
  // paths are kept, and the facts name the five principals contributing the most edges.
  GRAPH_BOUNDED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "Attack-path search left incomplete",
    runbook: "R-01",
    channel: "page",
  },
  // A checker confirmed a claim with a citation the engine's own check refused (claims.ts revalidate). The claim is
  // rejected and never states; the code says a checker is wrong.
  CHECKER_DEFECT: {
    band: ["high", "high"],
    degrades: true,
    title: "Claim checker cited what the run does not hold",
    runbook: "R-01",
    channel: "page",
  },
  // Secret wardensec-embers and the signed `assets.embers` differ, or the Secret cannot be read.
  EMBER_SET_MISMATCH: {
    band: ["high", "high"],
    degrades: true,
    title: "Decoy list differs from the signed set",
    runbook: "R-23",
    channel: "page",
  },
  // to 3.7: the advisory feed. Never shadowed and never quiet (never-quiet.json), so each threshold is set where a
  // keeper's own choice never raises one.
  ADVISORIES_STALE: {
    band: ["info", "high"],
    degrades: true,
    title: "Advisory knowledge is stale",
    runbook: "R-01",
    channel: "page",
  },
  // A file over its bounds, a bad signature, a lapsed delegation or a broken chain: rejected whole, the check named.
  ADVISORIES_REJECTED: {
    band: ["high", "high"],
    degrades: true,
    title: "Advisory feed file rejected",
    runbook: "R-01",
    channel: "page",
  },
  // Two different heads for one seq, or a delegation that contradicts the one held: the earlier accepted one is kept.
  ADVISORIES_SPLIT_VIEW: {
    band: ["high", "high"],
    degrades: true,
    title: "Advisory feed shows two different heads",
    runbook: "R-01",
    channel: "page",
  },
  // The diff guard held a mass withdrawal or narrowing, or one on an exploited or curated advisory, until a snapshot.
  ADVISORIES_DIFF_HELD: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Advisory changes held for the next snapshot",
    runbook: "R-01",
    channel: "page",
  },
  // A feed key the root distrusts or the delegation does not name: its chain state is discarded.
  ADVISORIES_FEED_KEY_DISTRUSTED: {
    band: ["high", "high"],
    degrades: true,
    title: "Advisory feed key distrusted",
    runbook: "R-01",
    channel: "page",
  },
  // A newly accepted advisory head would add more than 25 new high or critical findings, match more than 10% of running
  // resources, or add a malicious or curated-active record matching more than 20 resources (src/advisories/surge.ts).
  ADVISORIES_SURGE: {
    band: ["high", "high"],
    degrades: true,
    title: "Advisory feed surge held",
    runbook: "R-01",
    channel: "page",
  },
  // 7: the adopted release's own software list matches an advisory and ranks This week or above with Warden's own
  // exposure and power. Never shadowed and never quiet: a flaw in the watcher is not a keeper's to silence.
  SELF_VULNERABLE: {
    band: ["high", "critical"],
    degrades: true,
    title: "This Warden release has a known vulnerability",
    runbook: "R-01",
    channel: "page",
  },
} as const satisfies Record<string, SelfCodeSpec>;

/** The advisory feed's self codes, every one in never-quiet.json. */
export const ADVISORY_CODES = [
  "ADVISORIES_STALE",
  "ADVISORIES_REJECTED",
  "ADVISORIES_SPLIT_VIEW",
  "ADVISORIES_DIFF_HELD",
  "ADVISORIES_FEED_KEY_DISTRUSTED",
  "ADVISORIES_SURGE",
] as const satisfies readonly (keyof typeof INTEL_CODES)[];

// The codes late meta keeps: V-025 runs a second time after the investigate step, over the late signals only, and only
// these survive it. Every one is never oracleSafe (obs/contract.ts NEVER_ORACLE_SAFE_CODES).
export const LATE_META_CODES: ReadonlySet<keyof typeof INTEL_CODES> = new Set([
  "LLM_CANARY_HIT",
  "LLM_ENDPOINT_DRIFT",
  "LLM_TRIPPED",
  "LLM_UNAVAILABLE",
  "INTEL_CASES_SKIPPED",
  "CHECKER_DEFECT",
  // the agents step runs after its run's record, so its codes are raised by the next run's late meta.
  "AGENT_STEP_SKIPPED",
  "AGENT_BUDGET_REACHED",
  "AGENT_CANARY_HIT",
  "AGENT_REFUTER_UNAVAILABLE",
  "AGENT_TRIAGE_DEFERRED",
  "AGENT_ROUTE_OPEN",
] as const);

export function isLateMetaCode(code: string): boolean {
  return (LATE_META_CODES as ReadonlySet<string>).has(code);
}
