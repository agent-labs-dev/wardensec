import { createHash } from "node:crypto";
import type { EventFamilySummary } from "../model/event.js";
import type { Finding } from "../model/finding.js";
import { countOpenFindings, firstRaised, OPEN_STATES } from "../model/finding-counts.js";
import type { LedgerDelivery } from "../model/ledger.js";
import type { SnapshotManifest, UnwatchedPlaces } from "../model/manifest.js";
import { isOwnFinding } from "../model/own-finding.js";
import { Sev } from "../model/primitives.js";
import { EMAIL_TARGET } from "../notify/delivery.js";
import type { RunCapture } from "../obs/capture.js";
import { BUCKETS } from "../obs/catalog.js";
import { logLevelOverride } from "../obs/env-guard.js";
import { errorInfo } from "../obs/errors.js";
import { BOUND_PATTERNS, LABEL_DOMAINS } from "../obs/labels.js";
import {
  buildTelemetry,
  type HealthVerdict,
  type RunTelemetry,
  type RunTelemetryDraft,
  zeroCounts,
} from "../obs/telemetry.js";
import { isSelfCode } from "../rules/selfcodes.js";
import { VERSION } from "../version.js";
import { authorityBlock } from "./authority.js";
import type { Composition } from "./composition.js";
import type { StepContext } from "./lifecycle.js";
import { runClockSkewMs } from "./self.js";
import { investigationOf } from "./steps/common.js";
import { phaseASpan, phaseATelemetry } from "./steps/investigate.js";
import { eventSourceOf } from "./trail-source.js";

// The run's telemetry record (.1; gap W18), built at persist from what the run itself holds: the capture (steps,
// memory, collection), its clock, its board, its authority fold and its chain walk.

// The record's ids: deterministic per run, so a retried persist writes the same bytes (the object is write-once).
function idOf(run_id: string, path: string, hex: number): string {
  const h = createHash("sha256").update(`wardensec telemetry\n${run_id}\n${path}`, "utf8").digest("hex");
  const id = h.slice(0, hex);
  // The all-zero id is reserved by the trace format; a sha256 prefix of zeros only would be a 2^-64 event.
  return /^0+$/u.test(id) ? `${"0".repeat(hex - 1)}1` : id;
}

export const traceIdOf = (run_id: string): string => idOf(run_id, "trace", 32);
export const spanIdOf = (run_id: string, path: string): string => idOf(run_id, `span/${path}`, 16);

// The rule every self code is raised under (src/rules/core/V-025.ts), and the states that mean "first raised now".
const SELF_RULE = "V-025";
const DAY_MS = 86_400_000;
const FIRST_RAISED: ReadonlySet<Finding["state"]> = new Set<Finding["state"]>(["NEW", "BASELINE", "REOPENED"]);

function unknownHealth<S extends "full" | "integrity">(scope: S, at: string): Extract<HealthVerdict, { scope: S }> {
  const v = { scope, verdict: "unknown", driver: "none", as_of: at, headline: "unknown", slots: {}, checks: [] };
  return v as unknown as Extract<HealthVerdict, { scope: S }>;
}

const emptyHist = () => ({ b: "ttx_s" as const, c: new Array<number>(BUCKETS.ttx_s.length + 1).fill(0), sum: 0, n: 0 });

// The rule and check a first privileged use is raised under (src/rules/core/V-043.ts).
const PRIVILEGED_RULE = "V-043";
const FIRST_PRIVILEGED_USE = "FIRST_PRIVILEGED_USE";

/**
 * the findings this run lost sight of, by severity: on the board now as UNOBSERVED (the engine's own declared coverage
 * notes aside) and on the previous board as anything else. Null when there is a previous board this run did not read; a
 * bootstrap run has none, so it lost sight of nothing.
 */
export function lostSightOf(
  findings: readonly Finding[],
  previous: { readonly findings: readonly Pick<Finding, "fingerprint" | "state">[] } | null,
  bootstrap: boolean,
): Record<Finding["severity"]["assigned"], number> | null {
  const out = zeroCounts(Sev.options);
  if (previous === null) return bootstrap ? out : null;
  const before = new Map(previous.findings.map((f) => [f.fingerprint, f.state]));
  for (const f of findings) {
    if (isOwnFinding(f) || f.state !== "UNOBSERVED" || f.facts.declared_unobserved === true) continue;
    const was = before.get(f.fingerprint);
    if (was !== undefined && was !== "UNOBSERVED") out[f.severity.assigned] += 1;
  }
  return out;
}

function estateOf(
  findings: readonly Finding[],
  lostSight: Record<Finding["severity"]["assigned"], number> | null,
): RunTelemetryDraft["estate"] {
  const estate = findings.filter((f) => !isOwnFinding(f));
  const open = countOpenFindings(estate, (f) => f.severity.assigned).by;
  const opened = zeroCounts(Sev.options);
  const resolved = zeroCounts(Sev.options);
  const reopened = zeroCounts(Sev.options);
  // open findings by exposure class.
  const exposure: Record<(typeof LABEL_DOMAINS.exposure)[number], number> = {
    internet: 0,
    anyone: -1,
    external_principal: 0,
  };
  let firstPrivileged = 0;
  for (const f of estate) {
    const s = f.severity.assigned;
    if (f.state === "RESOLVED") resolved[s] += 1;
    else if (OPEN_STATES.has(f.state)) {
      if (f.exposure.internet) exposure.internet += 1;
      if (f.exposure.external_principal) exposure.external_principal += 1;
    }
    if (firstRaised(f)) opened[s] += 1;
    if (f.state === "REOPENED") reopened[s] += 1;
    if (f.rule_id === PRIVILEGED_RULE && f.facts.check === FIRST_PRIVILEGED_USE && FIRST_RAISED.has(f.state)) {
      firstPrivileged += 1;
    }
  }
  return {
    open,
    opened,
    resolved,
    // No time-to-detect or time-to-resolve sample is taken by this run yet: empty histograms, not zero-second ones.
    ttd: zeroCounts(Sev.options, emptyHist),
    ttr: zeroCounts(Sev.options, emptyHist),
    exposure_open: exposure,
    techniques: zeroCounts(LABEL_DOMAINS.tactic, () => zeroCounts(LABEL_DOMAINS.coverage)),
    reopened,
    lost_sight: lostSight,
    first_privileged_uses: firstPrivileged,
  };
}

// the run's own dead-man alarm as CloudWatch answered it (src/selfcheck/deadman.ts), under its closed token, and every
// other alarm of the plane the same call found: the console names a firing alarm from the newest run that read it.
const DEADMAN_ALARM_TOKEN = { full: "deadman_full", log: "deadman_log" } as const;

function alarmsOf(c: Composition, profile: string): Pick<RunTelemetryDraft, "alarms" | "alarms_read_at"> {
  const d = c.deadman;
  const token = DEADMAN_ALARM_TOKEN[profile as keyof typeof DEADMAN_ALARM_TOKEN];
  if (d === null || token === undefined) return { alarms: [], alarms_read_at: null };
  const at = d.alarm_read_at ?? null;
  if (d.alarm.status === "unobserved")
    return { alarms: [{ alarm: token, state: "UNREAD", since: null }], alarms_read_at: at };
  const others = (d.others ?? []).filter((o) => o.alarm !== token);
  const v = d.alarm.value;
  const own: RunTelemetryDraft["alarms"] =
    v === null
      ? []
      : [{ alarm: token, state: v.state ?? "UNREAD", since: v.state === undefined ? null : (v.state_since ?? null) }];
  return { alarms: [...own, ...others], alarms_read_at: at };
}

/**
 * what the previous run of this profile delivered, from its record's delivery block: the notice e-mail's last outcome
 * inside that run and each webhook target's.
 */
export function deliveryPrevOf(
  prev:
    | {
        readonly run_id: string;
        readonly started: string;
        readonly finished: string;
        readonly delivery?: LedgerDelivery | undefined;
      }
    | null
    | undefined,
): RunTelemetryDraft["delivery_prev"] {
  if (prev == null || prev.delivery === undefined) return null;
  const from = Date.parse(prev.started);
  const to = Date.parse(prev.finished);
  const lastIn = (t: LedgerDelivery["targets"][number]) =>
    t.history.filter((h) => Date.parse(h.at) >= from && Date.parse(h.at) <= to).at(-1)?.outcome ?? null;
  const notice = prev.delivery.targets.find((t) => t.target_id === EMAIL_TARGET);
  const webhooks = prev.delivery.targets
    .filter((t) => t.kind === "webhook")
    .map(lastIn)
    .filter((o): o is NonNullable<typeof o> => o !== null);
  return {
    run_id: prev.run_id as RunTelemetryDraft["run_id"],
    email: (notice === undefined ? null : lastIn(notice)) ?? "skipped",
    webhooks,
  };
}

// the authority fold's integrity numbers, copied from the run record's authority block.
function authorityIntegrityOf(c: Composition, generation: number): RunTelemetryDraft["integrity"]["authority"] {
  if (c.authority === null) return null;
  const b = authorityBlock(c.authority, generation);
  return {
    seq: b.head_seq ?? 0,
    ok: b.degraded === null && !b.alarm,
    refused_new: b.refused_new,
    pending_locked: b.pending.access + b.pending.root + b.pending.defend,
    active_quiet: b.active_quiet,
    keepers: b.keepers,
  };
}

// how much of the event window the run's LookupEvents reads did not reach back to, the widest over its scopes, in
// seconds (a read that drained its window reaches all of it). Null when the run read no event scope.
function windowShortfallOf(c: Composition): number | null {
  if (c.eventScopes.length === 0) return null;
  let worst = 0;
  for (const s of c.eventScopes) {
    if (s.reached_from === undefined) continue;
    const gap = Math.floor((Date.parse(s.reached_from) - Date.parse(s.from)) / 1000);
    if (Number.isFinite(gap) && gap > worst) worst = gap;
  }
  return worst;
}

// phase A's claims by how its checkers settled them.
function claimsOf(investigation: ReturnType<typeof investigationOf>): RunTelemetryDraft["intel"]["claims"] {
  if (investigation === null) return [];
  const n = { confirmed: 0, rejected: 0, undecidable: 0 };
  for (const k of investigation.result.cases) for (const cl of k.claims) n[cl.status] += 1;
  return (["confirmed", "rejected", "undecidable"] as const).map((status) => ({
    by: "playbook" as const,
    status,
    n: n[status],
  }));
}

function selfCodesOf(findings: readonly Finding[]): RunTelemetryDraft["self_codes"] {
  const out: RunTelemetryDraft["self_codes"] = [];
  for (const f of findings) {
    if (f.rule_id !== SELF_RULE || f.state === "RESOLVED" || f.state === "SUPPRESSED") continue;
    const code = f.facts.code;
    if (typeof code !== "string" || !isSelfCode(code)) continue;
    out.push({ code, band: f.severity.assigned, since: f.first_seen, first_this_run: FIRST_RAISED.has(f.state) });
  }
  return out;
}

/**
 * the undo ledger's integrity numbers, copied from this run's Defend anchor block. Null while Defend is off or any
 * number was not read: telemetry carries what was read, never a zero for what was not.
 */
export function defendIntegrityOf(c: Pick<Composition, "defend">): RunTelemetryDraft["integrity"]["defend"] {
  const a = c.defend?.anchor ?? null;
  if (a === null) return null;
  const { head_seq, live, applied_24h, reverted_24h, refused_24h, paused, tick_age_s } = a;
  if (live === null || applied_24h === null || reverted_24h === null) return null;
  if (paused === null || tick_age_s === null) return null;
  return {
    // A ledger that was read and holds nothing has no head: its seq is 0, as defend/integrity.ts counts it.
    seq: head_seq ?? 0,
    live,
    applied_24h,
    reverted_24h,
    ...(refused_24h === null || refused_24h === undefined ? {} : { refused_24h }),
    paused,
    tick_age_s,
  };
}

/** The read the Defend numbers needed and could not make, or the checks Defend on skipped; nothing otherwise. */
export function defendUnreadOf(
  c: Pick<Composition, "defend" | "defendSkipped">,
): Pick<RunTelemetryDraft["integrity"], "defend_unread"> {
  const unread = c.defend === null ? c.defendSkipped : c.defend.unread;
  return unread === null ? {} : { defend_unread: unread };
}

export function licenseOf(c: Pick<Composition, "authority">, nowMs: number): RunTelemetryDraft["license"] {
  const held = c.authority?.held.license;
  if (held === undefined) return { state: null, days_left: null, kid: null, bound: false };
  const l = held.license;
  return {
    state: held.state,
    // Counted up, as the console's license pill counts it, so one license reads one number everywhere.
    days_left: l === undefined ? null : Math.ceil((Date.parse(l.expires_at) - nowMs) / DAY_MS) + 0,
    kid: l?.kid ?? null,
    bound: l !== undefined && l.hub_account_id !== null,
  };
}

function phaseASpanOf(
  run_id: string,
  result: Parameters<typeof phaseASpan>[0],
  steps: readonly { step: string; start_ms: number }[],
): RunTelemetryDraft["spans"][number] {
  const row = steps.find((s) => s.step === "investigate");
  return phaseASpan(result, {
    span_id: spanIdOf(run_id, "phase/investigate.phase_a"),
    parent: spanIdOf(run_id, "step/investigate"),
    start_ms: row?.start_ms ?? 0,
  });
}

export interface TelemetryFacts {
  readonly manifest: Pick<SnapshotManifest, "image_digest" | "git_sha" | "rulepack_version">;
  readonly findings: readonly Finding[];
  readonly families: readonly EventFamilySummary[];
  readonly unwatched: UnwatchedPlaces | null;
  readonly newUnwatched: number | null;
  readonly sealedAt: string;
  // The previous record's rc hash this run chains from, for `integrity.rc.prev16`.
  readonly prevRc: string | null;
}

// The record, or null when the run has no capture to build it from (a stage driven outside the runner, or a capture
// replaced by one that keeps nothing).
export function runTelemetry(ctx: StepContext, c: Composition, f: TelemetryFacts): RunTelemetry | null {
  const capture = ctx.capture as Partial<Pick<RunCapture, "parts">> | undefined;
  if (capture === undefined || typeof capture.parts !== "function") return null;
  try {
    return build(ctx, c, f, capture as Pick<RunCapture, "parts">);
  } catch (e) {
    ctx.log.warn("telemetry.unwritten", { step: "telemetry", reason: "build", error: errorInfo(e) });
    return null;
  }
}

function build(ctx: StepContext, c: Composition, f: TelemetryFacts, capture: Pick<RunCapture, "parts">): RunTelemetry {
  const run_id = ctx.run.run_id;
  const parts = capture.parts({ spanId: (path) => spanIdOf(run_id, path) });
  const nowMs = Date.parse(f.sealedAt);
  const investigation = investigationOf(c);
  const unwatched = f.unwatched;
  // The manifest retains millisecond precision. The health record stores whole seconds.
  const lagP99 = c.stream?.result.lag.p99_s;
  const releaseName = `wardensec-${VERSION}`;
  const draft: RunTelemetryDraft = {
    v: 1,
    run_id,
    instance_id: ctx.run.config.config.instance_id,
    profile: ctx.run.config.config.scan.profile,
    trigger: ctx.run.trigger ?? "manual",
    release: BOUND_PATTERNS.release.test(releaseName) ? releaseName : "wardensec",
    image_digest: f.manifest.image_digest,
    git_sha: f.manifest.git_sha,
    rulepack_version: f.manifest.rulepack_version,
    trace_id: traceIdOf(run_id),
    scheduled_for: ctx.run.scheduled_for ?? null,
    started: ctx.run.started,
    sealed_at: f.sealedAt,
    aws_now_skew_ms: ctx.run.time === undefined ? null : runClockSkewMs(ctx.run.time),
    boot_delay_ms: ctx.run.start_delay_s === undefined ? null : Math.round(ctx.run.start_delay_s * 1000),
    log_level_override: logLevelOverride(ctx.run.env),
    stdout_foreign_lines: 0,
    steps: parts.steps,
    memory: parts.memory,
    collect: {
      ...parts.collect,
      families: [...f.families],
      event_source:
        eventSourceOf(c.eventScopes) === "mixed"
          ? "both"
          : eventSourceOf(c.eventScopes) === "lookup"
            ? "lookup_events"
            : "trail_stream",
      trail: {
        delivery_lag_s_max: null,
        window_shortfall_s: windowShortfallOf(c),
        stream_lag_s: lagP99 == null || !Number.isFinite(lagP99) ? null : Math.round(lagP99),
      },
      unwatched:
        unwatched === null
          ? { accounts: -1, regions: -1, clusters: -1, new_since_prev: -1 }
          : {
              accounts: unwatched.accounts.length,
              regions: unwatched.regions.length,
              clusters: unwatched.clusters.length,
              new_since_prev: f.newUnwatched ?? -1,
            },
    },
    intel: {
      model_state: c.model === null ? "off" : "on",
      tripped_until: null,
      calls: [],
      run_usd_micros: 0,
      day_usd_micros: 0,
      day_cap_micros: 0,
      run_cap_micros: 0,
      gates: zeroCounts(LABEL_DOMAINS.gate),
      fq_refusals: zeroCounts(LABEL_DOMAINS.gate),
      claims: claimsOf(investigation),
      canary: { planted: zeroCounts(LABEL_DOMAINS.canary_class), hits: [] },
      // phase A's own counts, when the investigate step ran.
      phase_a:
        investigation === null
          ? { cases: 0, skipped: 0, row_visits: 0, wall_ms: 0 }
          : phaseATelemetry(investigation.result),
      phase_b: { calls: 0, row_visits: 0, wall_ms: 0 },
      // the graph step's counts, when it ran.
      graph: c.graph === null ? null : c.graph.telemetry,
    },
    estate: estateOf(f.findings, lostSightOf(f.findings, c.baselineBoard, c.baseline?.mode === "BOOTSTRAP")),
    integrity: {
      rc:
        c.chainWalk === null
          ? null
          : {
              verified: c.chainWalk.verdict.ok,
              prev16: (f.prevRc ?? "0".repeat(64)).slice(0, 16),
              length: c.chainWalk.links.length,
            },
      authority: authorityIntegrityOf(c, ctx.run.config.config.authority.generation),
      defend: defendIntegrityOf(c),
      ...defendUnreadOf(c),
      witness: null,
    },
    self_codes: selfCodesOf(f.findings),
    ...alarmsOf(c, ctx.run.config.config.scan.profile),
    license: licenseOf(c, nowMs),
    delivery_prev: deliveryPrevOf(c.heads?.head),
    exports_prev: [],
    obs_prev: { scrapes_24h: null, otlp_failures_24h: null, endpoint_ready: null, netpol_probe: "unread" },
    // Persist owns objects_written and bytes_written (state/persist.ts); the ledger's size is not known before it is
    // written, so -1.
    footprint: { objects_written: 0, bytes_written: 0, ledger_bytes: -1, api_calls: parts.collect.api_calls },
    died: c.died?.died ?? [],
    // phase A as a child span of the investigate step's row, when that step ran.
    spans: investigation === null ? [] : [phaseASpanOf(run_id, investigation.result, parts.steps)],
    slo: { computed_at: f.sealedAt, levels: [] },
    health: unknownHealth("full", f.sealedAt),
    health_integrity: unknownHealth("integrity", f.sealedAt),
    labels_refused: 0,
  };
  return buildTelemetry(draft, { scopeSize: parts.scope_size });
}
