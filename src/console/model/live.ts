import type { DefendDeploymentState } from "../defend-deployment.js";
import { UNREAD_WORDS } from "../live-read.js";
import { isRulesActivity } from "../scanner-ai.js";
import { caseHeadline } from "../words/contain.js";
import {
  basisWords,
  type Case,
  type LiveSnapshot,
  NOT_RUNNING_WORDS,
  type PlanView,
  type Sentence,
  sentenceText,
} from "./cases.js";
import type { InstallWindowStatus } from "./install-window.js";
import { type CanonicalNeedEntry, type ConsoleFacts, mergeCanonicalNeeds, needsShown } from "./read-model.js";
import { recordStale } from "./record-time.js";

// What the pages poll (GET /live.json): a small projection of the live snapshot, enough to move the clock, the
// heartbeat, the counters and the Now state, slide in new timeline events and agent actions, tick plan steps and
// recolour the swarm tree, without a reload.

const TIMELINE_TAIL = 14;
const ACTIVITY_TAIL = 16;

/** A live snapshot older than 15 minutes is marked stale on /live.json. */
export const LIVE_SNAPSHOT_STALE_S = 15 * 60;
/** A last-event timestamp older than 30 minutes is marked stale on /live.json. */
export const LIVE_EVENT_STALE_S = 30 * 60;

export type LiveLaneState = "ok" | "behind" | "stalled" | "incomplete" | "unread" | "unknown";

export interface LiveLaneJson {
  readonly state: LiveLaneState;
  readonly last_cycle_at: string | null;
  readonly incomplete: boolean;
}

export interface LiveForwardingJson {
  readonly receiving_regions: number;
  readonly total_regions: number;
}

export interface LiveDefendJson {
  readonly state: DefendDeploymentState | "unknown";
  readonly read_at: string | null;
}

export interface LiveInstallWindowJson {
  readonly live_open: boolean | null;
  readonly live_marker: "yes" | "no" | null;
  readonly signed_open: boolean | null;
  readonly read_at: string | null;
}

export interface LiveVerdictJson {
  readonly kind: string;
  readonly label: string;
  readonly summary: string;
  readonly as_of: string | null;
  /** The red box of an open page: the state, its line in two parts and where to go. */
  readonly state?: string;
  readonly lead?: string;
  readonly rest?: string;
  readonly act?: { readonly href: string; readonly label: string } | null;
  /** How many things wait for a person, counted as Home, Needs you and the menu count them. */
  readonly needs_you?: number;
}

export interface LiveStatusExtras {
  readonly lane?: LiveLaneJson;
  readonly forwarding?: LiveForwardingJson;
  readonly defend?: LiveDefendJson;
  readonly installWindow?: InstallWindowStatus | null;
  readonly verdict?: LiveVerdictJson;
}

export function ageSecondsOf(iso: string | null, nowMs?: number): number | null {
  if (nowMs === undefined || iso === null) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  return Math.max(0, Math.floor((nowMs - ms) / 1000));
}

export function isLiveSnapshotStale(snapshotAt: string, lastEventAt: string | null, nowMs?: number): boolean {
  if (nowMs === undefined) return false;
  const snapAge = ageSecondsOf(snapshotAt, nowMs);
  if (snapAge !== null && snapAge > LIVE_SNAPSHOT_STALE_S) return true;
  const eventAge = ageSecondsOf(lastEventAt, nowMs);
  if (eventAge !== null && eventAge > LIVE_EVENT_STALE_S) return true;
  return recordStale(snapshotAt, nowMs);
}

export interface LiveCaseJson {
  case_id: string;
  origin?: "model-found";
  status: Case["status"];
  phase: Case["phase"];
  severity: string;
  severity_because: string;
  confidence: string;
  headline: string;
  updated_at: string;
  actors: { total: number; lineage: number; contained: number; generations: number; still_growing: boolean };
  reach: { text: string; certainty: string }[];
  response: { state: Case["response"]["state"]; plan_id: string | null; secure_plan_id: string | null };
  timeline: { id: string; at: string; text: string; cites: string[]; by: string }[];
  swarm: { actor_id: string; generation: number; state: string }[];
  still_exposed: number;
}

export interface LivePlanJson {
  plan_id: string;
  case_id: string;
  stage: PlanView["stage"];
  state: PlanView["execution"]["state"];
  signed_at: string | null;
  signed_by: string | null;
  expires_at: string;
  steps: { n: number; status: string; started_at: string | null; finished_at: string | null; result: string | null }[];
  follow: { armed: boolean; until: string; contained: number; max: number } | null;
}

export type LiveJson =
  // `none`: no source is wired (the agent is not running).
  // The state of Warden itself is known without the record, so an alarm still reaches an open page.
  | { v: 1; live: false; reason: "none" | "unread"; at: string; words: string; verdict?: LiveVerdictJson }
  | {
      v: 1;
      // False when the snapshot is stale or the live event lane is stalled/incomplete.
      live: boolean;
      stale: boolean;
      version: string;
      at: string;
      snapshot_at: string;
      snapshot_age_s: number | null;
      last_event_at: string | null;
      last_event_age_s: number | null;
      label: string | null;
      lane: LiveLaneJson;
      forwarding: LiveForwardingJson;
      defend: LiveDefendJson;
      install_window: LiveInstallWindowJson;
      verdict?: LiveVerdictJson;
      heartbeat: { last_event_at: string | null; last_full_read_at: string | null };
      now: { state: LiveSnapshot["now"]["state"]; headline: string; cause: string | null; since: string | null };
      counters: {
        active: number;
        suspected: number;
        contained: number;
        actors: number;
        actors_contained: number;
        needs_you: number;
        handled: number;
        plans_waiting: number;
        steps_done: number;
        steps_total: number;
      };
      cases: LiveCaseJson[];
      advisory_cases?: LiveCaseJson[];
      plans: LivePlanJson[];
      activity: { id: string; at: string; job: string; what: string; why: string; evidence: string[] }[];
      needs_you: { id: string; kind: string; text: string; href: string; urgency: string }[];
      handled: { id: string; kind: string; text: string; basis: string; at: string; until: string | null }[];
      agent?: { state: string; today_usd: number | null; ceiling_day_usd: number | null };
      next_full_scan_at?: string | null;
      open_findings?: {
        total: number;
        by_severity: Record<string, number>;
        since_fresh: number;
        since_critical: number;
      } | null;
      coverage?: {
        made: number;
        tried: number;
        denominator: string;
        whole: boolean;
        word: string;
      } | null;
      live_lag?: {
        kind: "ok" | "absent" | "failed";
        label: string;
        lag_minutes: number | null;
        as_of: string | null;
        status: string;
        newest_event_at: string | null;
        last_forwarded_at: string | null;
        last_processed_at: string | null;
        newest_event_clock: string | null;
        newest_event_text: string | null;
      };
      hourly_failure?: {
        source: string;
        label: string;
        cause: string;
        read_at: string;
        sentence: string;
      } | null;
    };

const text = (s: Sentence | null): string | null => (s === null ? null : sentenceText(s));
const CONTAINED = new Set(["held", "isolated", "disabled", "contained"]);

function caseJson(c: Case): LiveCaseJson {
  const lineage = c.actors.filter((a) => a.entry === "lineage" && a.role_in_case !== "infrastructure");
  return {
    case_id: c.case_id,
    ...(c.origin === undefined ? {} : { origin: c.origin }),
    status: c.status,
    phase: c.phase,
    severity: c.severity.word,
    severity_because: sentenceText(c.severity.because),
    confidence: basisWords(c.confidence),
    headline: sentenceText(c.origin === "model-found" ? c.headline : caseHeadline(c)),
    updated_at: c.updated_at,
    actors: {
      total: c.actors.length,
      lineage: lineage.length,
      contained: lineage.filter((a) => CONTAINED.has(a.state)).length,
      generations: c.swarm?.generations ?? 0,
      still_growing: c.swarm?.still_growing ?? false,
    },
    reach: c.blast_radius.jewels.slice(0, 3).map((j) => ({ text: sentenceText(j.how), certainty: j.certainty })),
    response: {
      state: c.response.state,
      plan_id: c.response.contain_plan_id,
      secure_plan_id: c.response.secure_plan_id,
    },
    timeline: c.timeline.slice(-TIMELINE_TAIL).map((t) => ({
      id: t.id,
      at: t.at,
      text: sentenceText(t.sentence),
      cites: [...t.cites],
      by: t.proposed_by,
    })),
    swarm: (c.swarm?.nodes ?? []).map((n) => ({ actor_id: n.actor_id, generation: n.generation, state: n.state })),
    still_exposed: c.still_exposed.length,
  };
}

function planJson(p: PlanView): LivePlanJson {
  return {
    plan_id: p.plan_id,
    case_id: p.case_id,
    stage: p.stage,
    state: p.execution.state,
    signed_at: p.execution.signed_at,
    signed_by: p.execution.signed_by,
    expires_at: p.plan.expires_at,
    steps: p.execution.steps.map((s) => ({
      n: s.n,
      status: s.status,
      started_at: s.started_at,
      finished_at: s.finished_at,
      result: text(s.result),
    })),
    follow: p.execution.follow,
  };
}

type NoRecordJson = Extract<LiveJson, { reason: string }>;

export function notRunningJson(at: Date): NoRecordJson {
  return { v: 1, live: false, reason: "none", at: at.toISOString(), words: NOT_RUNNING_WORDS };
}

export function unreadJson(at: Date): NoRecordJson {
  return { v: 1, live: false, reason: "unread", at: at.toISOString(), words: UNREAD_WORDS };
}

function deriveLaneFromFacts(facts?: ConsoleFacts): LiveLaneJson {
  if (facts === undefined) return { state: "unknown", last_cycle_at: null, incomplete: false };
  const lag = facts.liveLag;
  if (lag.kind === "failed") return { state: "unread", last_cycle_at: null, incomplete: true };
  if (lag.kind === "absent") return { state: "unknown", last_cycle_at: null, incomplete: false };
  return {
    state: lag.behind ? "behind" : "ok",
    last_cycle_at: lag.asOf,
    incomplete: false,
  };
}

export function projectLive(
  s: LiveSnapshot,
  nowMs?: number,
  rulesOnly = false,
  nextFullScanAtIso?: string | null,
  noticeNeeds: readonly CanonicalNeedEntry[] = [],
  facts?: ConsoleFacts,
  status?: LiveStatusExtras,
): LiveJson {
  const steps = s.plans.flatMap((p) => p.execution.steps);
  const lineage = s.cases.flatMap((c) => c.actors.filter((a) => a.role_in_case !== "infrastructure"));
  const snapshotAt = s.at;
  const snapshotAgeS = ageSecondsOf(snapshotAt, nowMs);
  const lastEventAt = facts?.liveLag.newestEventAt ?? s.now.last_event_at;
  const lastEventAgeS = ageSecondsOf(lastEventAt, nowMs);
  const stale = isLiveSnapshotStale(snapshotAt, lastEventAt, nowMs);
  const lane: LiveLaneJson = status?.lane ?? deriveLaneFromFacts(facts);
  const forwarding: LiveForwardingJson = status?.forwarding ?? { receiving_regions: 0, total_regions: 0 };
  const defend: LiveDefendJson = status?.defend ?? { state: "unknown", read_at: null };
  const installWindow = status?.installWindow ?? null;
  const install_window: LiveInstallWindowJson =
    installWindow === null
      ? { live_open: null, live_marker: null, signed_open: null, read_at: null }
      : {
          live_open: installWindow.liveOpen,
          live_marker:
            installWindow.liveValue === "yes" || installWindow.liveValue === "no" ? installWindow.liveValue : null,
          signed_open: installWindow.signedOpen,
          read_at: installWindow.readAt,
        };
  const laneDegraded = lane.state === "stalled" || lane.incomplete;
  const markerOpen = installWindow?.liveValue === "yes";
  const extraNeeds: CanonicalNeedEntry[] = [];
  if (stale) {
    const mins = snapshotAgeS === null ? null : Math.floor(snapshotAgeS / 60);
    extraNeeds.push({
      id: "live-snapshot-stale",
      kind: "health",
      text:
        mins !== null && snapshotAgeS !== null && snapshotAgeS > LIVE_SNAPSHOT_STALE_S
          ? `Live snapshot is stale (${mins} min old). Check Install health.`
          : "Live event stream is stale. Check Install health.",
      href: "/install/reference/health",
      urgency: "today",
    });
  }
  if (laneDegraded) {
    extraNeeds.push({
      id: "live-lane-degraded",
      kind: "health",
      text:
        lane.state === "stalled"
          ? "Live event lane is stalled. Check Install health."
          : "Live event lane is incomplete. Check Install health.",
      href: "/install/reference/health",
      urgency: "now",
    });
  }
  if (markerOpen) {
    extraNeeds.push({
      id: installWindow.kind === "expired_marker_unclosed" ? "install-window-expired" : "install-window-open",
      kind: "health",
      text: installWindow.line,
      href: "/install/reference/parameters#param-gate-GateBootstrap",
      urgency: "now",
    });
  }
  const liveNeeds: CanonicalNeedEntry[] = needsShown(s).map((n) => ({
    id: n.id,
    kind: n.kind,
    text: sentenceText(n.sentence),
    href: n.href,
    urgency: n.urgency,
  }));
  const allNeeds = mergeCanonicalNeeds(liveNeeds, [...noticeNeeds, ...extraNeeds]);
  const isLive = !stale && !laneDegraded && (nowMs === undefined || !recordStale(snapshotAt, nowMs));
  const degradedReasons: string[] = [];
  if (stale) {
    const mins = snapshotAgeS === null ? null : Math.floor(snapshotAgeS / 60);
    degradedReasons.push(
      mins !== null && snapshotAgeS !== null && snapshotAgeS > LIVE_SNAPSHOT_STALE_S
        ? `Live snapshot is stale (${mins} min old)`
        : "Live event stream is stale",
    );
  }
  if (laneDegraded) {
    degradedReasons.push(lane.state === "stalled" ? "live event lane is stalled" : "live event lane is incomplete");
  }
  if (markerOpen) {
    degradedReasons.push(`the stack marker reads yes (signed target: ${installWindow.signedValue ?? "unknown"})`);
  }
  const rawHeadline = sentenceText(s.now.headline);
  const needsHonestNow = degradedReasons.length > 0 && s.now.state === "watching";
  const nowState = stale || laneDegraded ? (s.now.state === "watching" ? "not_watching" : s.now.state) : s.now.state;
  const nowHeadline = needsHonestNow ? `${degradedReasons.join("; ")}.` : rawHeadline;
  const nowCause = needsHonestNow ? degradedReasons.join("; ") : text(s.now.cause);
  return {
    v: 1,
    live: isLive,
    stale,
    version: s.version,
    at: snapshotAt,
    snapshot_at: snapshotAt,
    snapshot_age_s: snapshotAgeS,
    last_event_at: lastEventAt,
    last_event_age_s: lastEventAgeS,
    label: s.label,
    lane,
    forwarding,
    defend,
    install_window,
    ...(status?.verdict === undefined ? {} : { verdict: status.verdict }),
    heartbeat: { last_event_at: s.now.last_event_at, last_full_read_at: s.now.last_full_read_at },
    now: { state: nowState, headline: nowHeadline, cause: nowCause, since: s.now.since },
    counters: {
      active: s.cases.filter((c) => c.status === "active_attack").length,
      suspected: s.cases.filter((c) => c.status === "suspected").length,
      contained: s.cases.filter((c) => c.status === "contained").length,
      actors: lineage.length,
      actors_contained: lineage.filter((a) => CONTAINED.has(a.state)).length,
      needs_you: allNeeds.length,
      handled: s.handled.length,
      plans_waiting: s.plans.filter((p) => p.execution.state === "drafted").length,
      steps_done: steps.filter((x) => x.status === "done").length,
      steps_total: steps.length,
    },
    cases: s.cases.map(caseJson),
    ...(s.advisory_cases === undefined ? {} : { advisory_cases: s.advisory_cases.map(caseJson) }),
    plans: s.plans.filter((p) => p.execution.state !== "superseded").map(planJson),
    activity: (rulesOnly ? s.activity.filter(isRulesActivity) : s.activity).slice(0, ACTIVITY_TAIL).map((a) => ({
      id: a.id,
      at: a.at,
      job: a.job,
      what: sentenceText(a.what),
      why: sentenceText(a.why),
      evidence: [...a.evidence],
    })),
    needs_you: allNeeds.map((n) => ({
      id: n.id,
      kind: n.kind,
      text: n.text,
      href: n.href,
      urgency: n.urgency,
    })),
    handled: s.handled.map((h) => ({
      id: h.id,
      kind: h.kind,
      text: sentenceText(h.sentence),
      basis: sentenceText(h.basis),
      at: h.at,
      until: h.until,
    })),
    ...(rulesOnly
      ? {}
      : {
          agent: {
            state: s.agent.state,
            today_usd: s.agent.lanes?.length ? null : s.agent.today_usd,
            ceiling_day_usd: s.agent.lanes?.length ? null : s.agent.ceiling_day_usd,
          },
        }),
    ...(nextFullScanAtIso === undefined ? {} : { next_full_scan_at: nextFullScanAtIso }),
    ...(facts === undefined
      ? {}
      : {
          open_findings:
            facts.board === null || facts.boardFailed
              ? null
              : {
                  total: facts.openFindings,
                  by_severity: { ...facts.openBySeverity },
                  since_fresh: facts.since.fresh,
                  since_critical: facts.since.critical,
                },
          coverage:
            facts.coverage === null
              ? null
              : {
                  made: facts.coverage.made,
                  tried: facts.coverage.tried,
                  denominator: facts.coverage.denominatorText,
                  whole: facts.coverage.whole,
                  word: facts.coverage.word,
                },
          live_lag: {
            kind: facts.liveLag.kind,
            label: facts.liveLag.label,
            lag_minutes: facts.liveLag.lagMinutes,
            as_of: facts.liveLag.asOf,
            status: facts.liveLag.statusText,
            newest_event_at: facts.liveLag.newestEventAt,
            last_forwarded_at: facts.liveLag.lastForwardedAt,
            last_processed_at: facts.liveLag.lastProcessedAt,
            newest_event_clock: facts.liveLag.newestEventClock,
            newest_event_text: facts.liveLag.newestEventText,
          },
          hourly_failure:
            facts.hourlyFailure === null
              ? null
              : {
                  source: facts.hourlyFailure.source,
                  label: facts.hourlyFailure.label,
                  cause: facts.hourlyFailure.cause,
                  read_at: facts.hourlyFailure.readAt,
                  sentence: facts.hourlyFailure.sentence,
                },
        }),
  };
}

/** JSON with <, >, &, U+2028 and U+2029 escaped, so the body is inert even if a client ever misread it as markup. */
export function inertJson(value: unknown): string {
  return JSON.stringify(value).replace(
    /[<>&\u2028\u2029]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}
