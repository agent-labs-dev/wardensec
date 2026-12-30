import { randomInt } from "node:crypto";
import { z } from "zod";
import type { PreviewView, Case as ShownCase } from "../../console/model/cases.js";
import type { ExactTarget } from "../../defend/case-input.js";
import { actorsOf } from "../../intel/actor.js";
import type { BlastRadius, ReachTests } from "../../intel/blast.js";
import { type SimOutcome, type SweepCache, sweepCachePut } from "../../intel/blast.js";
import {
  buildCases,
  type Case,
  type CaseInput,
  type CaseStatement,
  caseIdentities,
  originOf,
  type PriorCase,
  seedIdentityInput,
} from "../../intel/casefile.js";
import { type CaseId, type CaseSeed, freshState, heldBack, missedSeeds, reseedCases } from "../../intel/cases.js";
import { eventsByKey } from "../../intel/check/seen_active.js";
import { type CodeClaim, checkCodeClaim } from "../../intel/claims.js";
import {
  type CoverageSource,
  casePhase,
  coverageSpans,
  type HeldDark,
  heldDarkUnder,
  heldStartOf,
  type PhaseActor,
  type PhaseGap,
  type PhaseResult,
  type TrailStart,
} from "../../intel/coverage-phase.js";
import { buildPlanRequest } from "../../intel/planreq.js";
import { type CaseInvestigation, investigateCase } from "../../intel/playbook.js";
import { caseConfidence, caseSeverity, type SeverityInput, sourcesOf } from "../../intel/severity.js";
import {
  type CodeStatement,
  caseDecisionsOf,
  caseStatus,
  couldSignal,
  factsOf,
  type StatusFact,
  type StatusInput,
  type StatusResult,
  signalsOf,
} from "../../intel/status.js";
import type { EvidenceStore } from "../../intel/store.js";
import { swarmOf, swarmStatements } from "../../intel/swarm.js";
import type { SweepState } from "../../model/blast-sweep.js";
import type { CaseIndex, CaseIndexEntry } from "../../model/case-index.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import type { Finding } from "../../model/finding.js";
import { QUARTER_HOUR_MS } from "../../model/grid.js";
import { scopeProfile } from "../../model/manifest.js";
import {
  type AccountId,
  type Eid,
  GLOBAL_REGION,
  type IsoDateTime,
  type KeyedHash,
  type Region,
  type RegionOrGlobal,
  type Sha256Hex,
  sha256Hex,
  type Tid,
} from "../../model/primitives.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import { globRegistriesFor } from "../../normalise/globs.js";
import { errorInfo } from "../../obs/errors.js";
import { changedCitedRefs } from "../../rules/evidence-view.js";
import { caseJewelReach } from "../../rules/facts/reach.js";
import { isVerifiedTrue } from "../../rules/facts/types.js";
import { canonicalJson } from "../../state/chain.js";
import { NOT_YET_WATCHING } from "../../state/manifest.js";
import { beforeDeadline, detailDeadline, optionalWrite } from "../../state/optional-details.js";
import type { StateStore } from "../../state/s3.js";
import { caseBlastOf, jewelsOfRun, runSimulator, runSweep, sweepCandidates } from "../blast-step.js";
import { STEP_WALL_MS } from "../budgets.js";
import { episodesOf, latestAttack, withHistory } from "../case-history.js";
import { fullRows } from "../case-review.js";
import { type ArnIndex, adminCandidates, hostResponsesOf, runArnIndex, runCaseTargets } from "../case-targets.js";
import { type Composition, compositionOf, hasComposition } from "../composition.js";
import { caseForDefendOf, previewPlansOf } from "../defend-preview.js";
import { holdTheSeal, sealOf } from "../freeze.js";
import { laneSourced, type RunArtifacts, type Stage, type StageOutcome, type StepContext } from "../lifecycle.js";
import { type CaseRead, heldLine, responseModeOf, shownCasesOf } from "../live-snapshot.js";
import { readFromOf } from "../read-continuity.js";
import {
  advisorySeeds,
  CASE_NOTICE_KINDS,
  type CarriedCase,
  type CaseNotice,
  type CaseRecord,
  type CasesResult,
  type EarlierView,
  investigationOf,
  type PhaseMend,
  priorAgentsOf,
  runSeeds,
  type StageDeps,
  setCases,
  watchingOf,
} from "./common.js";

// The cases step.

export {
  CASE_PLAN_KIND,
  casePlanProposal,
  type ProposalAt,
  type ProposalWriter,
  writeCasePlans,
} from "../plan-proposals.js";

import { type ProposalWriter, writeCasePlans, writeDefendCases } from "../plan-proposals.js";
import { scanReadPass } from "../scan-read.js";

export type { CaseNotice, CaseNoticeKind, CaseRecord, CasesResult } from "./common.js";
export { CASE_NOTICE_KINDS, casesOf } from "./common.js";

export interface CasesInput {
  readonly store: EvidenceStore;
  readonly seeds: readonly CaseSeed[];
  readonly investigations: readonly CaseInvestigation[];
  readonly prior: readonly PriorCase[];
  /** The fold's applied case.close and case.downgrade records (`case_records.decisions`). */
  readonly decisions: readonly Parameters<typeof caseDecisionsOf>[0][number][];
  readonly sources: readonly CoverageSource[];
  readonly tick_ms: number;
  readonly exact: Readonly<Record<string, ExactTarget>>;
  readonly task_arns?: Composition["taskArns"];
  readonly protected_arns: readonly string[];
  /** each case's blast radius by case id, worked out by the step (blast-step.ts); absent: none. */
  readonly blast?: ReadonlyMap<string, BlastRadius>;
  /** each case's access tests behind its radius, by case id; never part of the case or its hash. Absent: none. */
  readonly reach_tests?: ReadonlyMap<string, ReachTests>;
  /** What earlier runs of either profile decided, the newest verdict per case (priorVerdictsOf); absent: none. */
  readonly verdicts?: readonly PriorVerdict[];
  /** The verdicts among them no run ever published (unpublishedVerdicts): an attack one holds was told to nobody. */
  readonly untold?: ReadonlySet<string>;
}

const ms = (s: string): number => Date.parse(s);
const iso = (n: number): IsoDateTime => new Date(n).toISOString() as IsoDateTime;
function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const TRAIL_STOPS: ReadonlySet<string> = new Set(["StopLogging", "DeleteTrail", "PutEventSelectors"]);

/** The one reading of "the customer's deployer made this trail change" for coverage (cf. a provenDeployment helper). */
function deployerChange(e: EventRecord): boolean {
  return e.deployer_via === "iac";
}

interface TrailStatus {
  /** The trail's keyed ARN, what a call's request.trail_h and resources[].arn_h name. */
  readonly id_h: KeyedHash;
  readonly account: string;
  readonly organization: boolean;
  readonly multi_region: boolean;
  readonly home: string | null;
  readonly logging: boolean;
  readonly stopped: number | null;
  /** When it last started logging, as its status records it; null when not recorded. */
  readonly started: number | null;
  /** Whether its selectors record management write calls; null when they were not read. */
  readonly manages: boolean | null;
  readonly observed: number;
}

const TrailStatusMaterial = z.looseObject({
  IsMultiRegionTrail: z.boolean().optional(),
  IsOrganizationTrail: z.boolean().optional(),
  HomeRegion: z.string().optional(),
  Status: z.looseObject({ IsLogging: z.boolean(), TimeLoggingStopped: z.string().optional() }),
});
const TrailStartedVolatile = z.looseObject({ Status: z.looseObject({ StartLoggingTime: z.string() }) });
const Equals = z.array(z.looseObject({ Field: z.string().optional(), Equals: z.array(z.string()).optional() }));
const TrailSelectors = z.looseObject({
  EventSelectors: z
    .array(z.looseObject({ ReadWriteType: z.string().optional(), IncludeManagementEvents: z.boolean().optional() }))
    .optional(),
  AdvancedEventSelectors: z.array(z.looseObject({ FieldSelectors: Equals.optional() })).optional(),
});

function managesOf(material: unknown): boolean | null {
  const s = TrailSelectors.safeParse(material);
  if (!s.success) return null;
  const advanced = s.data.AdvancedEventSelectors ?? [];
  if (advanced.length > 0) {
    return advanced.some((a) => {
      const eq = (f: string) => (a.FieldSelectors ?? []).filter((x) => x.Field === f).flatMap((x) => x.Equals ?? []);
      const ro = eq("readOnly");
      return eq("eventCategory").includes("Management") && (ro.length === 0 || ro.includes("false"));
    });
  }
  const basic = s.data.EventSelectors ?? [];
  if (basic.length === 0) return null;
  return basic.some(
    (b) => b.IncludeManagementEvents !== false && (b.ReadWriteType === "All" || b.ReadWriteType === "WriteOnly"),
  );
}

function trailStatusesOf(store: EvidenceStore): TrailStatus[] {
  const out: TrailStatus[] = [];
  for (const eid of store.byKind.get("cloudtrail.trail") ?? []) {
    const r = store.evidence.get(eid);
    const m = TrailStatusMaterial.safeParse(r?.material);
    if (r === undefined || !m.success) continue;
    const stopped = Date.parse(m.data.Status.TimeLoggingStopped ?? "");
    const v = TrailStartedVolatile.safeParse(r.volatile);
    const started = v.success ? Date.parse(v.data.Status.StartLoggingTime) : Number.NaN;
    out.push({
      id_h: r.resource.stable_id_h,
      account: r.source.account,
      organization: m.data.IsOrganizationTrail === true,
      multi_region: m.data.IsMultiRegionTrail === true,
      home: m.data.HomeRegion ?? null,
      logging: m.data.Status.IsLogging,
      stopped: Number.isFinite(stopped) ? stopped : null,
      started: Number.isFinite(started) ? started : null,
      manages: managesOf(r.material),
      observed: ms(r.observed_at),
    });
  }
  return out;
}

const OrgMaterial = z.looseObject({ MasterAccountId: z.string() });
const OrgAccountMaterial = z.looseObject({ Id: z.string() });

/** The organization as read in full: its management account and members; null unless every orgs read is OK. */
function organizationOf(store: EvidenceStore): { management: string; members: ReadonlySet<string> } | null {
  const receipts = store.coverage.receipts.filter((r) => r.collector === "orgs");
  if (receipts.length === 0 || receipts.some((r) => r.status !== "OK")) return null;
  const material = (kind: EvidenceKind) =>
    (store.byKind.get(kind) ?? []).map((eid) => store.evidence.get(eid)?.material);
  const org = material("orgs.organization").flatMap((m) => {
    const p = OrgMaterial.safeParse(m);
    return p.success ? [p.data.MasterAccountId] : [];
  });
  if (org.length !== 1 || org[0] === undefined) return null;
  const members = material("orgs.account").flatMap((m) => {
    const p = OrgAccountMaterial.safeParse(m);
    return p.success ? [p.data.Id] : [];
  });
  return { management: org[0], members: new Set([org[0], ...members]) };
}

type Org = ReturnType<typeof organizationOf>;
type Window = { from: IsoDateTime; to: IsoDateTime | null };

/** The trails that log `account`: its own, and an organization trail only from the management account for members. */
function trailsOf(trails: readonly TrailStatus[], org: Org, account: string): TrailStatus[] {
  return trails.filter(
    (t) => t.account === account || (t.organization && t.account === org?.management && org.members.has(account)),
  );
}

/**
 * Whether trail call `e`, made in the trail's home region, can reach the source in `region`: its own region always;
 * another only when a multi-region trail, or a trail with no status read, is homed there. A deleted trail has no status
 * left to say, so its delete reaches every region.
 */
function reaches(trails: readonly TrailStatus[], e: EventRecord, region: string): boolean {
  if (e.region === region || e.event_name === "DeleteTrail") return true;
  const homed = trails.filter((t) => t.home === e.region || t.home === null);
  return homed.length === 0 || homed.some((t) => t.multi_region);
}

const covers = (t: TrailStatus, region: string): boolean => t.multi_region || t.home === region || t.home === null;

/** A stop call and the stop time its trail's status records are at most this far apart. */
const STOP_MATCH_MS = 60_000;

/**
 * The trails call `e` acts on: the one its request names, else the ones its resources name, else for a StopLogging
 * those homed where it was made whose status records a stop within a minute of it; null when nothing ties it.
 */
function targetsOf(trails: readonly TrailStatus[], e: EventRecord): TrailStatus[] | null {
  const called = trails.filter((t) => t.id_h === e.request.trail_h);
  if (called.length > 0) return called;
  const named = trails.filter((t) => e.resources.some((r) => r.arn_h === t.id_h));
  if (named.length > 0) return named;
  if (e.event_name !== "StopLogging") return null;
  const timed = trails.filter(
    (t) =>
      (t.home === e.region || t.home === null) &&
      t.stopped !== null &&
      Math.abs(t.stopped - ms(e.time)) <= STOP_MATCH_MS,
  );
  return timed.length > 0 ? timed : null;
}

/** One trail's stops and starts in time order, or those of the calls tied to no trail. */
interface Lane {
  open: IsoDateTime | null;
  /** The hold from before the watch that `open`, a stop after it, took over from; null when none. */
  held: IsoDateTime | null;
  /** The latest selector change after the watch began, which set what the trail records now. */
  selected: IsoDateTime | null;
  started: number;
  /** Until when, in watched time, the read cannot say whether the trail logged: a stop it cannot date the end of. */
  unsure: number;
  readonly dark: Window[];
  /** The keyed ARN the lane's calls name: its trail's, or for calls tied to no trail the one their request names. */
  trail: string | null;
}

const laneOf = (): Lane => ({
  open: null,
  held: null,
  selected: null,
  started: Number.NEGATIVE_INFINITY,
  unsure: Number.NEGATIVE_INFINITY,
  dark: [],
  trail: null,
});

/**
 * A stop at `at` on lane `l`. The read holds every start of the lane's trail from `wholeMs` on: a lane still open from
 * before then may have been answered by a start the read lacks, so a later stop opens the lane afresh (a window from it
 * is true, one from the earlier stop may not be). A hold from before the watch is left to the status; a stop after the
 * watch opens its own window.
 */
function stopAt(l: Lane, at: IsoDateTime, watchMs: number, wholeMs: number): void {
  if (l.open !== null && ms(l.open) < wholeMs) {
    l.open = at;
    l.held = null;
    return;
  }
  if (l.open !== null && ms(l.open) < watchMs && ms(at) >= watchMs) l.held = l.open;
  if (l.open === null || (ms(l.open) < watchMs && ms(at) >= watchMs)) l.open = at;
}

/**
 * Where lane `l`'s window opens, or null when no window can be dated from its stop: the read holds every start of the
 * lane's trail from `wholeMs` on, and a stop before then may have been answered by a start it lacks, so neither a later
 * start (one on a trail already logging among them) nor the status's own start says when it ended. Under a later stop,
 * a hold from before the watch opens the window at the watch's start when trail `t` never logged between: its
 * status's own start is not after the hold, or is after the later stop with no start of the read between them.
 */
function sinceOf(l: Lane, t: TrailStatus | null, watchMs: number, wholeMs: number): number | null {
  if (l.open === null) return null;
  const open = ms(l.open);
  if (open < wholeMs) return null;
  if (l.held === null || t === null) return Math.max(open, watchMs);
  const out = t.started === null ? !t.logging : t.started > open || t.started <= ms(l.held);
  return out ? watchMs : open;
}

function startAt(l: Lane, at: IsoDateTime, watchMs: number, wholeMs: number, t: TrailStatus | null): void {
  l.started = ms(at);
  const from = sinceOf(l, t, watchMs, wholeMs);
  if (l.open !== null && from !== null && ms(at) > from) {
    l.dark.push({ from: from === ms(l.open) ? l.open : iso(from), to: at });
  }
  if (l.open !== null && from === null && ms(at) > watchMs) l.unsure = Math.max(l.unsure, ms(at));
  l.open = null;
  l.held = null;
}

/** The keyed ARN of the trail a call names: by its request, else by its resources. */
function trailNamed(e: EventRecord): string | undefined {
  const h = e.request.trail_h ?? e.resources.find((r) => r.type === "AWS::CloudTrail::Trail")?.arn_h;
  return typeof h === "string" ? h : undefined;
}

/** Whether the starts of `account` in `region` were read by name over the whole window. */
function startsDrained(store: EvidenceStore, account: string, region: string): boolean {
  const scope = store.coverage.event_families?.find((s) => s.account === account && s.region === region);
  const starts = scope?.families.find((f) => f.family === "trail_start");
  return starts?.names.some((n) => n.name === "StartLogging" && n.exhausted) ?? false;
}

/**
 * When trail `t`, stopped at `open`, logs again by its own status: its own start, else its logging read; "on" when it
 * logs and its own start predates `open`, so it never stopped; null while its status does not say.
 */
function backOf(t: TrailStatus, open: number): number | "on" | null {
  if (!t.logging || t.observed < open) return null;
  if (t.started === null) return t.observed;
  return t.started < open ? "on" : Math.min(t.started, t.observed);
}

function intersect(a: readonly Window[], b: readonly Window[]): Window[] {
  const out: Window[] = [];
  for (const x of a) {
    for (const y of b) {
      const from = ms(x.from) >= ms(y.from) ? x.from : y.from;
      const to = x.to === null ? y.to : y.to === null || ms(x.to) <= ms(y.to) ? x.to : y.to;
      if (to === null || ms(to) > ms(from)) out.push({ from, to });
    }
  }
  return out;
}

/** Overlapping windows as one, by start. */
function merged(ws: readonly Window[]): Window[] {
  const out: Window[] = [];
  for (const w of [...ws].sort((a, b) => ms(a.from) - ms(b.from))) {
    const last = out.at(-1);
    if (last !== undefined && (last.to === null || ms(w.from) <= ms(last.to))) {
      if (last.to !== null && (w.to === null || ms(w.to) > ms(last.to))) out[out.length - 1] = { ...last, to: w.to };
    } else out.push(w);
  }
  return out;
}

/**
 * The run's CloudTrail sources per account-region. A region is dark while every trail that logs it is off, or from a
 * stop tied to no trail that reaches it; never before `watching`. A trail logs a region when its selectors record
 * management write calls. A trail is off from a stop of its own until a StartLogging of its own, its own start as its
 * status records it, or from its own off status. A stop from before `watching` counts only from `watching`, and only
 * until a start or while the status reads off; before the first signature (NOT_YET_WATCHING) nothing is dark. A start
 * answers the stop before it, and one with no stop open opens nothing. A start dates the end of a stop only when the
 * read holds every start of that trail since the stop: its starts read by name to the end, or the stop no older than
 * where the read reached; a stop it cannot date is told only while the status reads off, and otherwise leaves the
 * source unread until the call that closed it. Only an OK read, or a capped one from where it reached, vouches for the
 * window.
 */
export function coverageSourcesOf(
  store: EvidenceStore,
  from: IsoDateTime,
  watching: IsoDateTime | null = null,
): CoverageSource[] {
  const watchMs = watching === null ? Number.NEGATIVE_INFINITY : ms(watching);
  const trail = [...store.events.values()]
    .filter((e) => e.event_source === "cloudtrail.amazonaws.com" && e.error_code === undefined)
    .sort((a, b) => ms(a.time) - ms(b.time) || cmp(a.tid, b.tid));
  const statuses = trailStatusesOf(store);
  const org = organizationOf(store);
  const reads = new Map<
    string,
    { account: CollectorReceipt["account"]; region: RegionOrGlobal; read_from: number; nothing: boolean }
  >();
  for (const r of store.coverage.receipts) {
    if (r.collector !== "cloudtrail-events" || r.region === undefined) continue;
    const id = `trail:${r.account}:${r.region}`;
    const prev = reads.get(id) ?? { account: r.account, region: r.region, read_from: ms(from), nothing: false };
    const readFrom = readFromOf(r, ms(from));
    const read_from = Math.max(prev.read_from, readFrom ?? ms(from));
    reads.set(id, { ...prev, nothing: prev.nothing || readFrom === null, read_from });
  }
  // Every successful start and stop the read holds, each with the keyed ARN of the trail it names: a start succeeds
  // only in its trail's home Region and owner account, so both are listed on every source, and only a held window of
  // that same trail closes on them (heldDarkUnder).
  const callsOf = (is: (name: string) => boolean): TrailStart[] =>
    trail.flatMap((e) => {
      const named = trailNamed(e);
      return is(e.event_name) && named !== undefined ? [{ at: e.time, trail: named, tid: e.tid }] : [];
    });
  const starts = callsOf((n) => n === "StartLogging");
  const stops = callsOf((n) => TRAIL_STOPS.has(n));
  const selectors = callsOf((n) => n === "PutEventSelectors");
  const out: CoverageSource[] = [];
  for (const [id, read] of reads) {
    const logs = trailsOf(statuses, org, read.account);
    const region = read.region;
    const cover = region === "global" ? null : logs.filter((t) => covers(t, region));
    const lanes = new Map((cover ?? []).map((t) => [t, { ...laneOf(), trail: t.id_h as string }]));
    // Where the read holds every start of a trail homed in `home` from: the whole window when its starts were read by
    // name to the end, else where the region's read reached (a start that came only in the capped write sample may be
    // lost before it), and none when that read held nothing.
    const wholeOf = (home: string | null): number => {
      const at = home === null ? region : home;
      if (startsDrained(store, read.account, at)) return Number.NEGATIVE_INFINITY;
      const r = reads.get(`trail:${read.account}:${at}`) ?? read;
      return r.nothing ? Number.POSITIVE_INFINITY : r.read_from;
    };
    // Calls tied to no trail, a lane per trail they name ("" for none): a start ends only its own trail's stops.
    const unnamed = new Map<string, Lane>();
    for (const e of trail) {
      if (e.account !== read.account) continue;
      const stop = TRAIL_STOPS.has(e.event_name) && !deployerChange(e);
      if (!stop && e.event_name !== "StartLogging") continue;
      const named = cover === null ? null : targetsOf(logs, e);
      const here = (named ?? []).filter((t) => lanes.has(t));
      if (named !== null && here.length === 0) continue;
      // A call tied to a trail moves only that trail's lane; one tied to none only the untied lane of its name.
      const moved: [Lane, TrailStatus | null, number][] = here.map((t) => [lanes.get(t) as Lane, t, wholeOf(t.home)]);
      if (named === null && reaches(logs, e, region)) {
        const u = unnamed.get(String(e.request.trail_h ?? "")) ?? {
          ...laneOf(),
          trail: typeof e.request.trail_h === "string" ? e.request.trail_h : null,
        };
        unnamed.set(String(e.request.trail_h ?? ""), u);
        moved.push([u, null, wholeOf(e.region)]);
      }
      for (const [l, t, wholeMs] of moved) {
        if (stop) stopAt(l, e.time, watchMs, wholeMs);
        else startAt(l, e.time, watchMs, wholeMs, t);
        if (stop && e.event_name === "PutEventSelectors" && ms(e.time) >= watchMs) l.selected = e.time;
      }
    }
    const settle = (l: Lane): IsoDateTime | null => (l.open === null || ms(l.open) < watchMs ? null : l.open);
    for (const [t, l] of lanes) {
      const open = settle(l);
      const back = open === null ? null : backOf(t, ms(open));
      const since = sinceOf(l, t, watchMs, wholeOf(t.home));
      // A stop the read cannot date the end of is told only while the status still reads off.
      if (open !== null && back !== "on" && since === null && back !== null) l.unsure = Math.max(l.unsure, back);
      else if (open !== null && back !== "on") {
        const from = since ?? ms(open);
        l.dark.push({ from: from === ms(open) ? open : iso(from), to: back === null ? null : iso(back) });
      } else if (open === null && !t.logging && l.started < t.observed && watching !== NOT_YET_WATCHING) {
        // Before the first signature nothing is dark: a trail still off then is dark from genesis in the first run
        // that knows it.
        l.dark.push({ from: iso(Math.max(t.stopped ?? Math.max(ms(from), watchMs), watchMs)), to: null });
      }
    }
    // Only a trail whose selectors record management write calls logs the region; one whose selectors a call after
    // the watch began left without them is off from that call. With neither, each trail whose selectors were not
    // read darkens the region on its own.
    const vouch = (cover ?? []).filter((t) => t.manages === true);
    const lost = (cover ?? []).filter((t) => t.manages === false && (lanes.get(t) as Lane).selected !== null);
    const unread = (cover ?? []).filter((t) => t.manages === null);
    // A stop tied to no trail: back once every trail that logs here reads logging after it; none dark while one
    // of them never stopped.
    for (const u of unnamed.values()) {
      const open = settle(u);
      const backs = open === null ? [] : vouch.map((t) => backOf(t, ms(open)));
      if (open !== null && !backs.includes("on")) {
        const known = backs.length > 0 && backs.every((b) => b !== null);
        u.dark.push({ from: open, to: known ? iso(Math.max(...(backs as number[]))) : null });
      }
    }
    const unsure = [...lanes.values()].map((l) => l.unsure);
    const counted = [...vouch, ...lost];
    const darkOf = (t: TrailStatus) => {
      const l = lanes.get(t) as Lane;
      return t.manages === false && l.selected !== null ? merged([...l.dark, { from: l.selected, to: null }]) : l.dark;
    };
    const all = counted.length > 0 ? counted.map(darkOf).reduce(intersect) : unread.flatMap(darkOf);
    // The trails a start would bring back: read not logging, with selectors that record management writes, and a
    // window open at the read's end. A trail dark for its selectors, or whose selectors or status were not read, is none.
    const stopped = vouch
      .filter((t) => !t.logging && (lanes.get(t) as Lane).dark.some((w) => w.to === null))
      .map((t) => t.id_h as string);
    // With no trail status read (a tick's check reads none), the source is dark while an untied stop is open, until a
    // start of the trail it named: with one such open, not a selector cut, that trail is the one a start brings back.
    const open = [...unnamed.values()].filter((u) => u.dark.some((w) => w.to === null));
    const only = open.length === 1 && open[0]?.selected === null ? open[0].trail : null;
    if (logs.length === 0 && typeof only === "string") stopped.push(only);
    out.push({
      id,
      account: read.account,
      region: region === "global" ? null : region,
      // A stop whose end the read cannot date leaves the source unread until the call or status that closed it.
      read_from: iso(read.nothing ? read.read_from : Math.min(Math.max(read.read_from, ...unsure), ms(store.horizon))),
      read_through: read.nothing ? from : store.horizon,
      dark: merged([...[...unnamed.values()].flatMap((u) => u.dark), ...all]),
      ...(starts.length === 0 ? {} : { starts }),
      ...(stops.length === 0 ? {} : { stops }),
      ...(selectors.length === 0 ? {} : { selectors }),
      ...(stopped.length === 0 ? {} : { stopped: [...new Set(stopped)].sort() }),
    });
  }
  return out.sort((a, b) => cmp(a.id, b.id));
}

/** The `swarm` fact: the case's actors meet the bar, dated at the latest record its growth claims cite. */
function swarmFacts(
  origin: Tid | undefined,
  actors: Parameters<typeof swarmOf>[0]["actors"],
  statements: readonly CaseStatement[],
  swarmStmts: readonly CaseStatement[],
  store: EvidenceStore,
  tick_ms: number,
): StatusFact[] {
  if (swarmOf({ origin, actors, statements, protected_h: [], tick_ms }, store) === null) return [];
  const last = factsOf(swarmStmts, [], store).sort((a, b) => ms(b.at) - ms(a.at))[0];
  return [{ ...last, at: last?.at ?? store.aws_now, kind: "swarm" }];
}

const LINEAGE_CREDENTIALS_MAX = 64;

/**
 * `seen_active` for the lineage credentials the playbook's queries did not reach. Phase A checks the keys of the
 * seed's principals and their first children; a replicating lineage grows keys past that, and the case must not fall
 * quiet while those are still calling.
 */
function lineageActivity(
  inv: CaseInvestigation,
  lineage: readonly { readonly actor_id: string; readonly kind: string }[],
  ids: Readonly<Record<string, string>>,
  store: EvidenceStore,
): CodeStatement[] {
  const ours = new Set(lineage.filter((a) => a.kind === "access_key" || a.kind === "session").map((a) => a.actor_id));
  const have = new Set(codeStatementsOf(inv).map((c) => JSON.stringify(c.claim)));
  const latest: EventRecord[] = [];
  for (const [k, id] of Object.entries(ids)) {
    if (!ours.has(id)) continue;
    const at = k.indexOf(":");
    const last = eventsByKey(k.slice(at + 1) as KeyedHash, store)
      .filter((e) => e.error_code === undefined)
      .at(-1);
    if (last !== undefined) latest.push(last);
  }
  latest.sort((a, b) => ms(b.time) - ms(a.time) || cmp(a.tid, b.tid));
  const out: CodeStatement[] = [];
  for (const e of latest.slice(0, LINEAGE_CREDENTIALS_MAX)) {
    const claim: CodeClaim = { t: "seen_active", subject: e.tid };
    if (have.has(JSON.stringify(claim))) continue;
    const o = checkCodeClaim(claim, { closure: [e.tid] }, store);
    if (o.status === "confirmed" && !o.defect) out.push({ claim, status: o.status, cites: o.cites });
  }
  return out;
}

function codeStatementsOf(inv: CaseInvestigation): CodeStatement[] {
  return inv.claims
    .filter((c) => c.claim.t === "seen_active")
    .map((c) => ({ claim: c.claim as CodeClaim, status: c.status, cites: c.cites }));
}

function phaseActorsOf(evidence: readonly string[], store: EvidenceStore): PhaseActor[] {
  const out = new Map<string, PhaseActor>();
  for (const t of evidence) {
    const e: EventRecord | undefined = store.events.get(t as Tid);
    if (e === undefined) continue;
    const key = `${e.account}:${e.region}`;
    const prev = out.get(key);
    const first = prev === undefined || ms(e.time) < ms(prev.first_seen) ? e.time : prev.first_seen;
    const last = prev === undefined || ms(prev.last_seen) < ms(e.time) ? e.time : prev.last_seen;
    out.set(key, { account: e.account, region: e.region, first_seen: first, last_seen: last });
  }
  return [...out.values()];
}

/**
 * Where a case's own findings sit, from their first sighting to their last: each finding's region, and the account and
 * region of every event and record it cites. A finding with neither adds no place; global calls are logged in GLOBAL_REGION.
 */
export function evidencePlacesOf(findings: readonly Finding[], store: EvidenceStore): PhaseActor[] {
  const out = new Map<string, PhaseActor>();
  for (const f of findings) {
    const at: { account: string; region: string | undefined }[] = [{ account: f.account, region: f.region }];
    for (const c of f.evidence) {
      const e = store.events.get(c.ref as Tid);
      const r = e === undefined ? store.evidence.get(c.ref as Eid)?.source : e;
      if (r !== undefined) at.push({ account: r.account, region: r.region });
    }
    for (const p of at) {
      if (p.region === undefined || p.region === "") continue;
      const region = (p.region === "global" ? GLOBAL_REGION : p.region) as Region;
      const key = `${p.account}:${region}`;
      const prev = out.get(key);
      const first = prev === undefined || ms(f.first_seen) < ms(prev.first_seen) ? f.first_seen : prev.first_seen;
      const last = prev === undefined || ms(prev.last_seen) < ms(f.last_seen) ? f.last_seen : prev.last_seen;
      out.set(key, { account: p.account as AccountId, region, first_seen: first, last_seen: last });
    }
  }
  return [...out.values()];
}

/** A window the read holds both ends of takes the start that closed it: the stopped trail's own, at its end. */
export function withGapStarts(phase: PhaseResult, sources: readonly CoverageSource[]): PhaseResult {
  if (phase.gaps === undefined) return phase;
  const gaps = phase.gaps.map((g): PhaseGap => {
    if (g.start !== undefined) return g;
    const s = sources.find((x) => x.id === g.id);
    const stopped = new Set((s?.stops ?? []).filter((x) => ms(x.at) === ms(g.from)).map((x) => x.trail));
    const start = (s?.starts ?? []).find((x) => ms(x.at) === ms(g.to) && stopped.has(x.trail))?.tid;
    return start === undefined ? g : { ...g, start };
  });
  return { ...phase, gaps };
}

/** Each dark source of a case as the index keeps it: since its window open at `now` began, and the trails that hold it. */
function heldOf(dark: readonly string[], sources: readonly CoverageSource[], now: IsoDateTime): HeldIndex {
  return dark.flatMap((id) => {
    const since = blindSince([id], sources, now);
    const s = sources.find((x) => x.id === id);
    return since === null ? [] : [{ source: id, since, trails: (s?.stopped ?? []).slice(0, 8) }];
  });
}
type HeldIndex = NonNullable<CaseIndexEntry["dark"]>;

/** When the dark sources of a blind case went dark: the earliest start among their windows open at `now`. */
export function blindSince(
  dark: readonly string[],
  sources: readonly CoverageSource[],
  now: IsoDateTime,
): IsoDateTime | null {
  const starts = sources
    .filter((x) => dark.includes(x.id))
    .flatMap((x) => x.dark)
    .filter((w) => ms(w.from) <= ms(now) && (w.to === null || ms(w.to) >= ms(now)))
    .map((w) => ms(w.from));
  return starts.length > 0 ? iso(Math.min(...starts)) : null;
}

/**
 * Whether a case's radius reaches a jewel for severity: a jewel the simulator or the graph answered `allowed`. A tier
 * estimate or a simulator answer missing context is only `possible`, and a guess never raises a severity.
 */
export function reachesJewel(r: BlastRadius | null | undefined): boolean {
  return isVerifiedTrue(caseJewelReach(r, null));
}

const CLOSED_STATES: ReadonlySet<string> = new Set(["RESOLVED", "SUPPRESSED", "SHADOW"]);

/**
 * Whether this board reads a reason to lower an attack an earlier run decided: one of the case's findings is history or
 * only the install's own, or is a row of a signal rule that is no signal now (its target unresolved or resolved away, a
 * posture row, its calls history, or the finding resolved). A finding that has only left the read window, or that a
 * short read did not return, is no reason: the clock alone never lowers an attack.
 */
function loweringFinding(fingerprints: ReadonlySet<string>, store: EvidenceStore): Finding | undefined {
  for (const f of store.findings.values()) {
    if (f.mode === "meta" || !fingerprints.has(f.fingerprint)) continue;
    if (heldBack(f, store)) return f;
    if (couldSignal(f) && (CLOSED_STATES.has(f.state) || signalsOf([f], store).length === 0)) return f;
  }
  return undefined;
}

export function lowersAttack(fingerprints: ReadonlySet<string>, store: EvidenceStore): boolean {
  return loweringFinding(fingerprints, store) !== undefined;
}

// The attack an earlier run decided on this case (its kept id or any id it absorbed), the newest one: null if none did.
function heldAttackOf(ids: readonly string[], verdicts: readonly PriorVerdict[]): PriorVerdict | null {
  const mine = new Set(ids);
  return (
    verdicts
      .filter((v) => mine.has(v.prior.case_id) && v.entry.status === "active_attack")
      .sort((a, b) => ms(a.entry.updated_at) - ms(b.entry.updated_at))
      .at(-1) ?? null
  );
}

/** The run's (or the lane cycle's) case records, plan requests and notices. Pure; the same inputs give the same out. */
export function decideCases(input: CasesInput): CasesResult {
  const { store } = input;
  const now = store.aws_now;
  const bySeed = new Map(input.seeds.map((s) => [s.case_id, s]));
  const invs = [...input.investigations].sort((a, b) => cmp(a.case_id, b.case_id));
  // Every seed's case id as buildCases decides it, so the attack an earlier run decided on the case is read first.
  const identities = caseIdentities(
    input.seeds.map((s) => seedIdentityInput(s, store)),
    input.prior,
  );
  const prepared: {
    input: CaseInput;
    code: CodeStatement[];
    status: StatusResult;
    phase: PhaseResult;
    severity: Omit<SeverityInput, "reach">;
    attack: ReturnType<typeof episodesOf>;
    held: boolean;
  }[] = [];
  for (const inv of invs) {
    const seed = bySeed.get(inv.case_id);
    if (seed === undefined) continue;
    // Code's own swarm statements join the case's statements before its status is decided: a lineage that replicates,
    // or a swarm that meets the bar, is an anchor, with agents off. Only code proposes them.
    const origin = originOf(seed, store);
    const given: readonly CaseStatement[] = inv.statements;
    const swarmStmts = swarmStatements(origin, actorsOf(seed, given, store).actors, store);
    const statements: readonly CaseStatement[] = [...given, ...swarmStmts];
    const { actors, ids } = actorsOf(seed, statements, store);
    const lineage = actors.filter((a) => a.entry === "lineage");
    const code = [...codeStatementsOf(inv), ...lineageActivity(inv, lineage, ids, store)];
    const findings = seed.seed_findings
      .map((id) => store.findings.get(id))
      .filter((f): f is Finding => f !== undefined);
    const signals = signalsOf(findings, store);
    const phaseActors = phaseActorsOf(
      lineage.flatMap((a) => a.evidence),
      store,
    );
    const phase = withGapStarts(
      casePhase({
        now,
        horizon: store.horizon,
        tick_ms: input.tick_ms,
        actors: phaseActors,
        evidence: evidencePlacesOf(findings, store),
        sources: input.sources,
      }),
      input.sources,
    );
    const identity = identities[seed.case_id];
    let statusInput: StatusInput = {
      now,
      tick_ms: input.tick_ms,
      seeds: [...findings.map((f) => f.first_seen), seed.last_seed_at].sort(),
      signals,
      facts: [
        ...factsOf(statements, code, store),
        ...swarmFacts(origin, actors, statements, swarmStmts, store, input.tick_ms),
      ],
      actors: lineage.map((a) => ({ actor_id: a.actor_id, kind: a.kind, entry: a.entry, first_seen: a.first_seen })),
      holds: [],
      workloads: [],
      decisions: caseDecisionsOf(input.decisions, identity?.case_id ?? seed.case_id),
      coverage: coverageSpans(phaseActors, input.sources, now),
      ...(seed.custom_only === true ? { custom_only: true } : {}),
    };
    // An attack an earlier run decided stands unless this board reads a reason to lower it.
    const held = heldAttackOf(
      identity === undefined ? [seed.case_id] : [identity.case_id, ...identity.merged_from],
      input.verdicts ?? [],
    );
    const fps = new Set([...(held?.prior.seed_fingerprints ?? []), ...findings.map((f) => f.fingerprint)]);
    const caseIds = new Set(identity === undefined ? [seed.case_id] : [identity.case_id, ...identity.merged_from]);
    const shown = (input.verdicts ?? [])
      .filter((v) => caseIds.has(v.prior.case_id))
      .sort((a, b) => ms(a.entry.updated_at) - ms(b.entry.updated_at))
      .at(-1)?.entry.severity;
    if (held !== null && !lowersAttack(fps, store)) {
      statusInput = { ...statusInput, carried_attack: held.entry.updated_at };
    }
    const status = caseStatus(statusInput);
    const confidence = caseConfidence({
      statements,
      activity_seen: code.some((c) => c.status === "confirmed"),
      sources: sourcesOf(statements, store),
    });
    const severityInput: Omit<SeverityInput, "reach"> = {
      status,
      phase: phase.phase,
      signals,
      confidence: confidence.level,
      ...(shown === undefined ? {} : { shown }),
      findings: findings.map((f) => ({ rule_id: f.rule_id, severity: f.severity.assigned })),
    };
    // Reach is decided once the case's id (and so its radius) is known, below; the builder sees the reachless row.
    const severity = caseSeverity({ ...severityInput, reach: caseJewelReach(null, now) });
    prepared.push({
      input: {
        seed,
        statements,
        decided: { status: status.status, severity: severity.severity, severity_because: severity.because, confidence },
        prior: input.prior,
        holds: [],
        coverage: { tick_ms: input.tick_ms, verified: phase.phase !== "blind", source_dark: phase.dark.length > 0 },
      },
      code,
      status,
      phase,
      severity: severityInput,
      attack: episodesOf(
        statusInput,
        status.status === "active_attack",
        [identity?.case_id ?? seed.case_id, ...(identity?.merged_from ?? [])].flatMap((id) =>
          (input.verdicts ?? []).filter((v) => v.entry.case_id === id).map((v) => v.entry),
        ),
      ),
      held: held !== null,
    });
  }
  const built = buildCases(
    prepared.map((p) => p.input),
    store,
  );
  // The cases the newest earlier verdict already held as an attack: told once, whichever board dates it.
  const continuing = new Set<string>();
  const cases: CaseRecord[] = built.map((c0, i) => {
    const p = prepared[i] as (typeof prepared)[number];
    if (p.held && input.untold?.has(c0.case_id) !== true) continuing.add(c0.case_id);
    // The phase is coverage's (casePhase), not the builder's booleans.
    const blast_radius = input.blast?.get(c0.case_id) ?? null;
    // severity's reach is the radius's, proven: a jewel the simulator or the graph allows.
    const origins = c0.actors.filter((a) => a.entry === "lineage" && a.role_in_case === "origin").length;
    const sev = caseSeverity({ ...p.severity, reach: caseJewelReach(blast_radius, now), origins });
    const hostResponses = hostResponsesOf(
      c0.findings.flatMap((id) => {
        const finding = store.findings.get(id);
        return finding === undefined ? [] : [finding];
      }),
      store,
    );
    for (const [id, response] of hostResponses) {
      if (response.host.kind.startsWith("k8s.") && !input.exact[id]?.kind.startsWith("k8s.")) hostResponses.delete(id);
    }
    const c: Case = {
      ...c0,
      actors: [...c0.actors, ...[...hostResponses.values()].map(({ actor }) => actor)],
      phase: p.phase.phase,
      blast_radius,
      severity: sev.severity,
      severity_because: sev.because,
    };
    const case_sha256 = sha256Hex(canonicalJson(c)) as Sha256Hex;
    const plan_request = buildPlanRequest(
      {
        case: c,
        case_sha256,
        built_at: now,
        statements: p.input.statements,
        code: p.code,
        exact: input.exact,
        protected_arns: input.protected_arns,
        task_arns: input.task_arns,
        host_findings: Object.fromEntries([...hostResponses].map(([id, { finding }]) => [id, finding])),
      },
      store,
    );
    const held = heldOf(p.phase.dark, input.sources, now);
    return {
      case: c,
      case_sha256,
      status: p.status,
      phase: p.phase,
      plan_request,
      ...p.attack,
      ...(held.length === 0 ? {} : { held }),
      ...reachTestsOf(input.reach_tests, c0.case_id),
    };
  });
  const notices: CaseNotice[] = [];
  for (const r of cases) {
    if (r.case.origin === "model-found" || r.case.status === "closed") continue;
    const base = { case_id: r.case.case_id, severity: r.case.severity, at: r.case.updated_at };
    const darkSince = blindSince(r.phase.dark, input.sources, now);
    if (r.case.phase === "blind" && darkSince !== null) {
      notices.push({ ...base, kind: "blinded", dark: r.phase.dark, since: darkSince });
    }
    if (r.case.status === "active_attack") {
      const since = r.active_since ?? r.case.opened_at;
      notices.push({
        ...base,
        kind: "under_attack",
        dark: [],
        since,
        ...(continuing.has(r.case.case_id) ? { continues: true } : {}),
      });
    }
  }
  notices.sort(
    (a, b) => CASE_NOTICE_KINDS.indexOf(a.kind) - CASE_NOTICE_KINDS.indexOf(b.kind) || cmp(a.case_id, b.case_id),
  );
  return { cases, notices };
}

async function indexOf(
  state: StateStore,
  ctx: Pick<StepContext, "log">,
  onUnread?: () => void,
  bounded: CaseRead = (get) => get(),
): Promise<CaseIndex | null> {
  try {
    return await scanReadPass("cases_and_render_state", () => bounded((signal) => state.getPriorCaseIndex(signal)));
  } catch (e) {
    onUnread?.();
    ctx.log.warn("cases.prior_unread", { code: "CASES_PRIOR_UNREAD", error: errorInfo(e) });
    return null;
  }
}

/**
 * The previous run's cases: the newest case index persist_post wrote (src/state/s3.ts getPriorCaseIndex), as
 * caseIdentity reads them. None yet, or one that cannot be read, is `[]` and a logged code: a case then re-mints its
 * id, which repeats a notice at worst and never hides a case.
 */
export async function priorCasesOf(state: StateStore | null, ctx: Pick<StepContext, "log">): Promise<PriorCase[]> {
  if (state === null) return [];
  const index = await indexOf(state, ctx);
  return (index?.cases ?? [])
    .filter((e) => e.origin !== "model-found")
    .map((e) => ({
      case_id: e.case_id,
      merged_from: [...e.merged_from],
      opened_at: e.opened_at,
      seed_fingerprints: [...e.seed_fingerprints],
    }));
}

/** One case of the newest case index of either profile: what an earlier run decided, to be decided again. */
export interface PriorVerdict {
  readonly prior: PriorCase;
  /** The case's line in that index: its status, its last record (updated_at), phase and severity. */
  readonly entry: CaseIndexEntry;
}

/**
 * The newest verdict on every case either profile's newest case index holds: the daily run and the hourly checks decide
 * cases each on their own board, and each re-decides what the other holds, so a case one opens is never lost to the
 * other's snapshot. Per case, the index written last wins. An index that cannot be read adds nothing and is logged.
 */
export async function priorVerdictsOf(
  state: StateStore | null,
  ctx: Pick<StepContext, "log">,
  onUnread?: () => void,
  bounded?: CaseRead,
): Promise<PriorVerdict[]> {
  if (state === null) return [];
  const other = state.withProfile(scopeProfile(state.scope) === "full" ? "log" : "full");
  const read = await Promise.all([indexOf(state, ctx, onUnread, bounded), indexOf(other, ctx, onUnread, bounded)]);
  const by = new Map<CaseId, PriorVerdict & { at: string }>();
  for (const index of read) {
    for (const e of index?.cases ?? []) {
      if (e.origin === "model-found") continue;
      const was = by.get(e.case_id);
      if (was !== undefined && Date.parse(was.at) >= Date.parse(index?.at ?? "")) continue;
      by.set(e.case_id, {
        at: index?.at ?? "",
        entry: e,
        prior: {
          case_id: e.case_id,
          merged_from: [...e.merged_from],
          opened_at: e.opened_at,
          seed_fingerprints: [...e.seed_fingerprints],
        },
      });
    }
  }
  const redirects = new Set(
    [...by.values()].flatMap((v) =>
      v.entry.merged_from.filter((id) => Date.parse(by.get(id)?.at ?? "") <= Date.parse(v.at)),
    ),
  );
  return [...by.values()]
    .filter((v) => !redirects.has(v.entry.case_id))
    .sort((a, b) => cmp(a.prior.case_id, b.prior.case_id))
    .map(({ at: _at, ...v }) => v);
}

/**
 * The cases the previous run decided and never published because it could not read the earlier ones, as verdicts to be
 * decided again: without them they are lost, since none of their findings is fresh now. What a published index already
 * holds is that index's to say, so each keeps only the findings no published case has. One that shared findings with a
 * published case keeps no attack verdict: the calls that made it one may be the other case's.
 */
export function unpublishedVerdicts(
  entries: readonly CaseIndexEntry[],
  published: readonly PriorVerdict[],
): PriorVerdict[] {
  const known = new Set<string>(
    published.flatMap(({ entry: e }) => [e.case_id, ...e.merged_from, ...e.seed_fingerprints]),
  );
  return entries.flatMap((e) => {
    if (e.origin === "model-found" || e.status === "closed") return [];
    const all = [...new Set([e.case_id, ...e.seed_fingerprints])];
    const own = all.filter((f) => !known.has(f));
    const [first] = own;
    if (first === undefined) return [];
    const { episodes: _e, history: _h, ...rest } = e;
    const line = {
      ...(own.length === all.length ? e : { ...rest, status: "suspected" as const }),
      case_id: own.includes(e.case_id) ? e.case_id : first,
      merged_from: e.merged_from.filter((f) => !known.has(f)),
      seed_fingerprints: own.slice(0, 64),
    };
    const { case_id, merged_from, opened_at, seed_fingerprints } = line;
    return [{ entry: line, prior: { case_id, merged_from, opened_at, seed_fingerprints } }];
  });
}

/**
 * Every open case an earlier run decided that no seed of this run claims, seeded again from its findings on this
 * board (intel/cases.ts reseedCases) so it is decided by the same rules: a case is never dropped only because nothing
 * fresh seeded it, and one whose attack signal is gone, resolved away or history leaves the attack state.
 */
export function redecidedSeeds(
  store: EvidenceStore,
  fresh: readonly CaseSeed[],
  prior: readonly PriorVerdict[],
): CaseSeed[] {
  const claimed = new Set<string>();
  for (const s of fresh) {
    for (const id of s.seed_findings) {
      const f = store.findings.get(id);
      if (f !== undefined) claimed.add(f.fingerprint);
    }
  }
  // What a case already holds stays with it: a finding joins at most one case by its credential.
  const elsewhere = [...claimed];
  const pending: string[][] = [];
  for (const v of prior) {
    const fps = [v.prior.case_id, ...v.prior.seed_fingerprints];
    if (v.entry.status === "closed" || fps.some((f) => claimed.has(f))) elsewhere.push(...fps);
    else pending.push(fps);
  }
  return reseedCases(store, pending, { elsewhere, freshCaseIds: fresh.map((s) => s.case_id) });
}

/**
 * Every open case an earlier run decided that this run decided no case for: its findings have left this board (their
 * calls left the read window, or a short read did not return them), or what is left of them is history or the
 * install's own. Each keeps its id, its seeds and its view as Now last showed it, and its status is decided again by
 * the status rules from its last record: an attack stands until a signed close or downgrade through that record (or,
 * with no reason to lower it, nothing ends it); one this board reads a reason to lower (lowersAttack) is suspected; a
 * suspected case closes quietly a week after its last record while the run reads its sources without a gap.
 */
export function carriedCases(input: {
  readonly store: EvidenceStore;
  readonly verdicts: readonly PriorVerdict[];
  readonly decided: readonly CaseRecord[];
  readonly decisions: CasesInput["decisions"];
  readonly sources: readonly CoverageSource[];
  readonly tick_ms: number;
  readonly shown: ReadonlyMap<string, ShownCase>;
  /** The run read less than the checks before it (narrowedCases): it reads no reason to lower or close a case. */
  readonly narrow?: boolean;
}): CarriedCase[] {
  const now = input.store.aws_now;
  const taken = new Set<string>(input.decided.flatMap((r) => [r.case.case_id, ...r.case.merged_from]));
  // The run read every source it covers without a gap: the span since a carried case's last record stays covered.
  const unbroken = input.sources.length > 0 && input.sources.every((x) => x.dark.length === 0);
  const out: CarriedCase[] = [];
  for (const v of input.verdicts) {
    const { entry } = v;
    if (entry.status === "closed" || taken.has(entry.case_id)) continue;
    const lowered =
      input.narrow !== true && lowersAttack(new Set([entry.case_id, ...entry.seed_fingerprints]), input.store);
    const attack = (entry.status === "active_attack" || entry.status === "contained") && !lowered;
    const status = caseStatus({
      now,
      tick_ms: input.tick_ms,
      seeds: [entry.updated_at],
      signals: [],
      facts: [],
      actors: [],
      holds: [],
      workloads: [],
      decisions: caseDecisionsOf(input.decisions, entry.case_id),
      coverage:
        input.narrow !== true && unbroken && entry.phase !== "blind" ? [{ from: entry.updated_at, to: now }] : [],
      ...(attack ? { carried_attack: entry.updated_at } : {}),
    });
    // A held attack stays held: this step reads no holds, so it never lifts one.
    const decided = entry.status === "contained" && status.status === "active_attack" ? "contained" : status.status;
    const view = input.shown.get(entry.case_id);
    out.push({
      entry: { ...entry, status: decided },
      view: view === undefined ? null : { ...view, status: decided },
      status: { ...status, status: decided },
    });
  }
  return out.sort((a, b) => cmp(a.entry.case_id, b.entry.case_id));
}

const EVENT_SOURCES: ReadonlySet<string> = new Set(["cloudtrail", "cloudtrail_data", "event_lane"]);

/**
 * Where this run's read did not reach the calls an earlier view of a case showed: the read's span at the first call it
 * lacks inside its window (after its end, before where a short read reached); null where it read nothing; "read" when
 * no read could see them again.
 */
export function unreadByRun(
  view: ShownCase,
  store: EvidenceStore,
  sources: readonly CoverageSource[],
  windowFrom: IsoDateTime,
): EarlierView["read"] | "read" {
  for (const e of fullRows(view) ?? view.evidence) {
    if (!EVENT_SOURCES.has(e.source) || e.account === null || e.region === null) continue;
    if (e.event_id !== null && store.events.has(`t/${e.event_id}` as Tid)) continue;
    const at = ms(e.at);
    if (at < ms(windowFrom)) continue;
    const region = e.region === "global" ? GLOBAL_REGION : e.region;
    const here = sources.filter((s) => s.account === e.account && (s.region === null || s.region === region));
    if (here.some((s) => ms(s.read_from) <= at && at <= ms(s.read_through))) continue;
    const s = here.find((x) => ms(x.read_from) < ms(x.read_through));
    return s === undefined ? null : { from: s.read_from, to: s.read_through };
  }
  return "read";
}

/** Whether this run holds a call, or a CloudTrail event read of its account and region spans its time. */
export function inRead(
  e: ShownCase["evidence"][number],
  store: EvidenceStore,
  sources: readonly CoverageSource[],
): boolean {
  if (e.event_id !== null && store.events.has(`t/${e.event_id}` as Tid)) return true;
  if (e.account === null || e.region === null) return false;
  const at = ms(e.at);
  return trailReads(sources, e.account, e.region).some((s) => ms(s.read_from) <= at && at <= ms(s.read_through));
}

function trailReads(sources: readonly CoverageSource[], account: string, region: string): CoverageSource[] {
  const at = region === "global" ? GLOBAL_REGION : region;
  return sources.filter(
    (s) => s.id.startsWith("trail:") && s.account === account && (s.region === null || s.region === at),
  );
}

/** Whether this run read every call a view's steps cite (all, citing none); else the read's span there, or null. */
export function callsReadAgain(
  view: ShownCase,
  store: EvidenceStore,
  sources: readonly CoverageSource[],
): EarlierView["read"] | "read" {
  const cited = new Set((view.timeline ?? []).flatMap((t) => t.cites));
  for (const e of fullRows(view) ?? view.evidence) {
    if (!EVENT_SOURCES.has(e.source) || (cited.size > 0 && !cited.has(e.id)) || inRead(e, store, sources)) continue;
    const s =
      e.account === null || e.region === null
        ? undefined
        : trailReads(sources, e.account, e.region).find((x) => ms(x.read_from) < ms(x.read_through));
    return s === undefined ? null : { from: s.read_from, to: s.read_through };
  }
  return "read";
}

/**
 * The open cases this run decided again or carried without reading their calls again (unreadByRun), each with the view
 * Now last showed, and whether it read again every call the case rests on (callsReadAgain).
 */
export function earlierViewsOf(input: {
  readonly decided: readonly CaseRecord[];
  readonly carried: readonly CarriedCase[];
  readonly verdicts: readonly PriorVerdict[];
  readonly shown: ReadonlyMap<string, ShownCase>;
  readonly store: EvidenceStore;
  readonly sources: readonly CoverageSource[];
  readonly from: IsoDateTime;
  readonly check: EarlierView["check"];
}): Map<string, EarlierView> {
  const open = new Set(input.verdicts.filter((v) => v.entry.status !== "closed").map((v) => v.entry.case_id));
  const views: [string, ShownCase | undefined][] = [
    ...input.decided.map((r): [string, ShownCase | undefined] => {
      const id = [r.case.case_id, ...r.case.merged_from].find((x) => open.has(x) && input.shown.has(x));
      return [r.case.case_id, id === undefined ? undefined : input.shown.get(id)];
    }),
    ...input.carried.map((x): [string, ShownCase | undefined] => [x.entry.case_id, x.view ?? undefined]),
  ];
  const out = new Map<string, EarlierView>();
  for (const [id, view] of views) {
    if (view === undefined || view.status === "closed" || out.has(id)) continue;
    const read = unreadByRun(view, input.store, input.sources, input.from);
    if (read === "read") continue;
    const calls = callsReadAgain(view, input.store, input.sources);
    out.set(
      id,
      calls === "read" ? { view, read, again: true, check: input.check } : { view, read: calls, check: input.check },
    );
  }
  return out;
}

const STATUS_RANK: Readonly<Record<CaseIndexEntry["status"], number>> = {
  closed: 0,
  suspected: 1,
  active_attack: 2,
  contained: 2,
};
const SEVERITY_RANK: Readonly<Record<CaseIndexEntry["severity"], number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** What a check with a narrower read read: its own sources, to the end of its read. */
export interface NarrowRead {
  readonly sources: readonly CoverageSource[];
  readonly now: IsoDateTime;
  readonly horizon: IsoDateTime;
  readonly tick_ms: number;
}

/** Where the case Now last showed sits: each account and region its evidence names, from its first record to its last. */
function viewPlaces(view: ShownCase): PhaseActor[] {
  const out = new Map<string, PhaseActor>();
  for (const e of fullRows(view) ?? view.evidence) {
    if (e.account === null || e.region === null) continue;
    const region = (e.region === "global" ? GLOBAL_REGION : e.region) as Region;
    const key = `${e.account}:${region}`;
    const prev = out.get(key);
    const first = prev === undefined || ms(e.at) < ms(prev.first_seen) ? e.at : prev.first_seen;
    const last = prev === undefined || ms(prev.last_seen) < ms(e.at) ? e.at : prev.last_seen;
    out.set(key, { account: e.account as AccountId, region, first_seen: first, last_seen: last });
  }
  return [...out.values()];
}

const gapKey = (g: PhaseGap): string => `${g.id}|${g.from}|${g.to}`;

/**
 * What a narrower read closes of an open case's coverage. It only closes, never opens:
 * - a window the earlier verdict held, whose line names the trails that hold it, closes where heldCloseOf says (a start
 *   of one of those trails after the window opened, with no later stop of it read), and is told as a gap;
 * - every other held window stays as the line has it, a held source the check did not read included;
 * - the case is blind no more (live or quiet) only when every held window closed; a line that names no trail never
 *   clears here;
 * - the check's own decision of the case darkens it by what it read dark, and tells the closed windows it read on it.
 * A source the check read dark is never added to a case it did not decide: a carried case learns of it at the next
 * wider check.
 * Null when nothing changes, or with no view.
 */
function mendOf(
  view: ShownCase | undefined,
  was: CaseIndexEntry,
  own: PhaseResult | null,
  read: NarrowRead,
): PhaseMend | null {
  if (view === undefined) return null;
  const known = was.phase !== "blind" || was.dark !== undefined;
  const held: HeldDark[] =
    was.phase === "blind" ? (was.dark ?? []).map((d) => ({ id: d.source, since: d.since, trails: d.trails })) : [];
  const under = heldDarkUnder(read.sources, held);
  const places = viewPlaces(view);
  const named = view.actors.length > 0;
  const p = casePhase({
    now: read.now,
    horizon: read.horizon,
    tick_ms: read.tick_ms,
    actors: named ? places : [],
    ...(named ? {} : { evidence: places }),
    sources: under.sources,
  });
  const line = new Map<string, HeldIndex[number]>();
  const gaps = new Map<string, PhaseGap>();
  for (const h of held) {
    const source = read.sources.find((x) => x.id === h.id);
    const back = source === undefined ? null : heldStartOf(source, h);
    if (back === null || ms(back.at) >= ms(read.now)) {
      line.set(h.id, { source: h.id, since: h.since, trails: [...h.trails] });
      continue;
    }
    const g = { id: h.id, from: h.since, to: back.at, ...(back.tid === undefined ? {} : { start: back.tid }) };
    gaps.set(gapKey(g), g);
  }
  // The check's own decision of the case darkens it by what it read dark itself, as any decision does.
  for (const id of own?.dark ?? []) {
    const since = line.has(id) ? null : blindSince([id], read.sources, read.now);
    if (since === null) continue;
    const trails = (read.sources.find((x) => x.id === id)?.stopped ?? []).slice(0, 8);
    line.set(id, { source: id, since, trails: [...trails] });
  }
  for (const g of own?.gaps ?? []) if (!gaps.has(gapKey(g))) gaps.set(gapKey(g), g);
  // A window inside a wider one of the same source (a second stop inside an open window) is told by the wider one.
  const all = [...gaps.values()];
  for (const g of all) {
    const wider = all.some(
      (w) => w !== g && w.id === g.id && ms(w.from) <= ms(g.from) && ms(g.to) <= ms(w.to) && gapKey(w) !== gapKey(g),
    );
    if (wider) gaps.delete(gapKey(g));
  }
  const dark = [...line.keys()].sort();
  const live = p.phase === "live" || own?.phase === "live";
  const phase =
    dark.length > 0 ? "blind" : was.phase === "blind" && held.length > 0 ? (live ? "live" : "quiet") : was.phase;
  const kept = [...line.values()].sort((a, b) => cmp(a.source, b.source));
  const same =
    phase === was.phase &&
    JSON.stringify(kept) === JSON.stringify([...(was.dark ?? [])].sort((a, b) => cmp(a.source, b.source)));
  if (same && gaps.size === 0) return null;
  return {
    phase,
    dark,
    gaps: [...gaps.values()].sort((a, b) => ms(a.from) - ms(b.from) || cmp(a.id, b.id)),
    ...(known ? { held: kept } : {}),
  };
}

/** An index line with what a narrow check learned of its coverage: its phase, and the sources dark now. */
function mendedEntry(was: CaseIndexEntry, m: PhaseMend): CaseIndexEntry {
  const { dark, ...rest } = was;
  return { ...rest, phase: m.phase, ...(m.phase === "blind" ? heldLine(m.held ?? dark) : {}) };
}

/**
 * The cases a check with a narrower read decided, held to what the earlier verdicts stood on. A change check a tick
 * started reads only the lane's last minutes: not the day of CloudTrail, with every trail stop and start, that the
 * hourly check and the full run read. On an open case an earlier check decided, such a check may add (a raise of status
 * or severity, a source it read dark now, an actor it saw now) and never takes away what it did not read: it never
 * lowers the status, severity or phase, never moves the opening, and never drops an actor, a starting point, a first
 * sighting or a gap line. A case it decides nothing new for keeps its line and its view as Now last showed them (a
 * carried case). A case it raises keeps the raise, the earlier view under it (`kept`), and its notice; the snapshot lays
 * the new view over the kept one (live-snapshot.ts keptView). A signed close or downgrade it reads moves the status
 * the same way. A case no earlier verdict holds is the check's own.
 *
 * What it read of the sources themselves holds on every open case alike, decided, raised or carried (mendOf, in
 * `mended`): a start it read of the trail whose stop opened a window an earlier verdict held ends that darkness and is
 * told as a gap, and a
 * closed window it read is told on every case it reaches. That is not taking away what it did not read: it read the
 * start. Status, severity, actors, first sightings and every other source stay as the rule above holds them.
 */
export function narrowedCases(
  result: CasesResult,
  verdicts: readonly PriorVerdict[],
  shown: ReadonlyMap<string, ShownCase>,
  read?: NarrowRead,
): CasesResult {
  const open = verdicts.filter((v) => v.entry.status !== "closed");
  const priorOf = (c: CaseRecord["case"]): PriorVerdict | undefined =>
    open.find((v) => v.entry.case_id === c.case_id) ??
    open.find((v) => c.merged_from.includes(v.entry.case_id) || v.entry.merged_from.includes(c.case_id));
  const cases: CaseRecord[] = [];
  const carried: CarriedCase[] = [];
  const kept = new Map<string, ShownCase>(result.kept ?? []);
  const mended = new Map<string, PhaseMend>(result.mended ?? []);
  const mend = (id: string, was: CaseIndexEntry, own: PhaseResult | null): PhaseMend | null => {
    const m = read === undefined ? null : mendOf(shown.get(was.case_id), was, own, read);
    if (m !== null) mended.set(id, m);
    return m;
  };
  for (const x of result.carried ?? []) {
    const m = x.entry.status === "closed" ? null : mend(x.entry.case_id, x.entry, null);
    carried.push(m === null ? x : { ...x, entry: mendedEntry(x.entry, m) });
  }
  const quiet = new Set<string>();
  for (const r of result.cases) {
    const v = priorOf(r.case);
    if (v === undefined) {
      cases.push(r);
      continue;
    }
    const was = v.entry;
    // A signed close or downgrade is the owner's word, not a read: it moves the status whichever check reads it.
    const signed = r.status.basis === "signed_close" || r.status.basis === "signed_downgrade";
    const statusUp = signed || STATUS_RANK[r.case.status] > STATUS_RANK[was.status];
    const severityUp = SEVERITY_RANK[r.case.severity] > SEVERITY_RANK[was.severity];
    // A source this check read dark now, or an actor it saw now on a case that was quiet: what it read itself.
    const darkUp = r.phase.dark.length > 0 && was.phase !== "blind";
    const liveUp = r.case.phase === "live" && was.phase === "quiet";
    if (!statusUp && !severityUp && !darkUp && !liveUp) {
      quiet.add(r.case.case_id);
      if (!carried.some((x) => x.entry.case_id === was.case_id)) {
        const m = mend(was.case_id, was, r.phase);
        const view = shown.get(was.case_id) ?? null;
        const held = m === null ? was : mendedEntry(was, m);
        const entry =
          r.case.case_id === was.case_id && r.case.status === was.status && r.active_since !== null && r.episodes
            ? { ...held, episodes: r.episodes }
            : held;
        carried.push({ entry, view, observed: r, status: { ...r.status, status: was.status } });
      }
      continue;
    }
    const status = statusUp ? r.case.status : was.status;
    const m = darkUp || liveUp ? null : mend(r.case.case_id, was, r.phase);
    // A raise that read a source dark now words the earlier gap lines of that source as the mend does.
    if (darkUp)
      mended.set(r.case.case_id, {
        phase: r.phase.phase,
        dark: r.phase.dark,
        gaps: r.phase.gaps ?? [],
        ...(r.held === undefined ? {} : { held: r.held }),
      });
    const phase: PhaseResult =
      darkUp || liveUp
        ? r.phase
        : m !== null
          ? { phase: m.phase, dark: [], ...(m.gaps.length === 0 ? {} : { gaps: m.gaps }) }
          : { phase: was.phase, dark: [], ...(r.phase.gaps === undefined ? {} : { gaps: r.phase.gaps }) };
    const c = {
      ...r.case,
      status,
      severity: severityUp ? r.case.severity : was.severity,
      phase: phase.phase,
      opened_at: ms(was.opened_at) < ms(r.case.opened_at) ? was.opened_at : r.case.opened_at,
      // The seeds and merges the earlier line held stay on it, so the next wider check seeds the case from all of them.
      seed_fingerprints: [...new Set([...was.seed_fingerprints, ...r.case.seed_fingerprints])].slice(0, 64),
      merged_from: [...new Set([...was.merged_from, ...r.case.merged_from])].slice(0, 32),
    };
    // The sources still dark keep the trails that hold them: the tick's own when it read them dark, else the earlier.
    const still = darkUp || liveUp ? r.held : (m === null ? was : mendedEntry(was, m)).dark;
    const { held: _own, episodes, ...rest } = r;
    const publishedEpisodes = status === r.case.status ? episodes : was.episodes;
    cases.push({
      ...rest,
      ...(!shown.has(was.case_id) || r.phase.unread?.length ? { evidence_unread: true } : {}),
      case: c,
      case_sha256: sha256Hex(canonicalJson(c)) as Sha256Hex,
      status: { ...r.status, status },
      ...(publishedEpisodes === undefined ? {} : { episodes: publishedEpisodes }),
      ...(status !== r.case.status
        ? { active_since: status === "active_attack" ? (latestAttack(was.episodes)?.at ?? null) : null }
        : {}),
      phase,
      ...(still === undefined || still.length === 0 ? {} : { held: still }),
    });
    const view = shown.get(was.case_id);
    if (view !== undefined) kept.set(r.case.case_id, view);
  }
  return {
    ...result,
    cases,
    notices: result.notices.filter((n) => !quiet.has(n.case_id)),
    ...(carried.length === 0 ? {} : { carried: carried.sort((a, b) => cmp(a.entry.case_id, b.entry.case_id)) }),
    ...(kept.size === 0 ? {} : { kept }),
    ...(mended.size === 0 ? {} : { mended }),
  };
}

/** All optional reads share one cutoff, including the prior indexes and the snapshot after simulation. */
const CASE_WRITE_RESERVE_MS = 4_000;

function caseBudget(ctx: StepContext, reserve: number) {
  const remaining = () => Math.min(ctx.deadline.remaining(), STEP_WALL_MS.cases - ctx.deadline.elapsed()) - reserve;
  const ms = Math.max(0, Math.floor(remaining()));
  const until = performance.now() + ms;
  const signal = AbortSignal.any([ctx.signal, AbortSignal.timeout(ms)]);
  const left = () => Math.min(remaining(), until - performance.now());
  const bounded: CaseRead = async (get) => {
    // A per-read timer can win just before the shared abort. Cancel that transport immediately
    // without cancelling the other profile's independent read.
    const pending = new AbortController();
    const request = AbortSignal.any([signal, pending.signal]);
    try {
      return await beforeDeadline(() => get(request), Math.min(until, performance.now() + remaining()), request);
    } catch (error) {
      pending.abort();
      throw error;
    }
  };
  return { until, signal, left, bounded };
}

async function blastOf(
  ctx: StepContext,
  c: Composition,
  store: EvidenceStore,
  exact: Readonly<Record<string, ExactTarget>>,
  first: CasesResult,
  budget: ReturnType<typeof caseBudget>,
): Promise<{ radius: Map<string, BlastRadius>; tests: Map<string, ReachTests> } | null> {
  if (first.cases.every((r) => r.case.status === "closed")) return null;
  const now = store.aws_now;
  const { signal, left, until } = budget;
  const more = () => !signal.aborted && left() > 0;
  if (!more()) return null;
  const simulate = runSimulator(ctx, c.limiters, budget);
  // the rules' privilege tiers, by the record's keyed Arn_h; a principal ARN is keyed the same way.
  const tiers = c.tiers;
  const tierOfHash = (h: string) => tiers?.get(h);
  const { arns } = globRegistriesFor(c);
  const jewels = jewelsOfRun(store.evidence.values(), c.handles, c.keyed, tierOfHash, (hash) => arns.arnOf(hash));
  const state = c.store;
  let readSweep: Awaited<ReturnType<StateStore["getBlastSweep"]>> | undefined;
  if (state !== null) {
    try {
      readSweep = await scanReadPass("cases_and_render_state", () => budget.bounded((s) => state.getBlastSweep(s)));
      if (readSweep?.incomplete) ctx.log.warn("cases.blast_unread", { code: "BLAST_SWEEP_UNREAD" });
    } catch (e) {
      ctx.log.warn("cases.blast_unread", { code: "BLAST_SWEEP_UNREAD", error: errorInfo(e) });
    }
  }
  const sweep = readSweep?.sweep ?? null;
  let cache: SweepCache = { entries: (sweep?.entries ?? []) as readonly SimOutcome[] };
  // The daily uniform sweep, the full profile only: new principals and three cover ones, so a targeted call is
  // one among many identical ones.
  let last = sweep?.last_sweep_at ?? null;
  if (state !== null && ctx.run.config.config.scan.profile === "full") {
    const index = runArnIndex(c);
    const arnOf = (r: EvidenceRecord): string | null => {
      const h = r.material.Arn_h;
      const v = typeof h === "string" ? index?.byHash.get(h) : undefined;
      return v?.inventory === true ? v.arn : null;
    };
    const swept = await runSweep({
      state: sweep,
      candidates: sweepCandidates(store.evidence.values(), arnOf, tierOfHash),
      jewels,
      now,
      rng: () => randomInt(0, 1_000_000) / 1_000_000,
      simulate,
      more,
    });
    cache = swept.cache;
    last = swept.last_sweep_at;
  }
  const out = await caseBlastOf({
    cases: first.cases.map((r) => r.case),
    exact,
    jewels,
    cache,
    now,
    simulate,
    more,
    tierOf: (arn) => tierOfHash(c.keyed(arn)),
  });
  if (state !== null && readSweep !== undefined && more()) {
    const etag = readSweep?.etag ?? null;
    optionalWrite(
      async () => {
        const entries = sweepCachePut(cache, out.answers, now).entries;
        await state.putBlastSweep(
          { v: 1, last_sweep_at: last, entries: entries as SweepState["entries"] },
          etag,
          signal,
        );
        return "saved";
      },
      (outcome) =>
        ctx.log.info("cases.blast.record", {
          status: outcome.state,
          ...(outcome.state === "failed" && { reason: outcome.reason }),
        }),
      Math.min(detailDeadline(), until),
    );
  }
  return { radius: out.radius, tests: out.tests };
}

function reachTestsOf(tests: ReadonlyMap<string, ReachTests> | undefined, id: string): { reach_tests?: ReachTests } {
  const t = tests?.get(id);
  return t === undefined ? {} : { reach_tests: t };
}

/** The locked previews of the open cases, at most MAX_PREVIEW_CASES of them, most urgent first. */
function previewsOf(
  decided: CasesResult,
  p: {
    readonly exact: Readonly<Record<string, ExactTarget>>;
    readonly index: ArnIndex;
    readonly store: EvidenceStore;
    readonly handles: Composition["handles"];
    readonly ctx: StepContext;
  },
): Map<string, PreviewView[]> {
  const out = new Map<string, PreviewView[]>();
  const open = decided.cases
    .filter((r) => r.case.status === "active_attack" || r.case.status === "suspected")
    .sort(
      (x, y) =>
        Number(y.case.status === "active_attack") - Number(x.case.status === "active_attack") ||
        cmp(x.case.case_id, y.case.case_id),
    )
    .slice(0, MAX_PREVIEW_CASES);
  for (const record of open) {
    const plans = previewPlansOf({
      record,
      exact: p.exact,
      index: p.index,
      store: p.store,
      handles: p.handles,
      instance_id: p.ctx.run.config.config.instance_id,
      now_ms: p.ctx.run.clock.now(),
    });
    out.set(record.case.case_id, plans);
  }
  return out;
}

/** The most cases one run previews: the snapshot carries at most 20 previews. */
const MAX_PREVIEW_CASES = 20;

async function cases(deps: StageDeps, ctx: StepContext, a: RunArtifacts): Promise<StageOutcome> {
  const c = compositionOf(a);
  const inv = investigationOf(c);
  if (inv === null) return {};
  const { store, result } = inv;
  const fresh = runSeeds(store, a.groups, c.jewelReach).cases;
  const from = c.window?.[0] ?? store.horizon;
  const targets = await (deps.caseTargets ?? runCaseTargets)(ctx, a);
  let priorUnread = false;
  const unreadCases = new Set<string>();
  const unread = (id?: string) => {
    if (id === undefined) priorUnread = true;
    else unreadCases.add(id);
  };
  const reads = caseBudget(ctx, CASE_WRITE_RESERVE_MS);
  const published = await priorVerdictsOf(c.store, ctx, unread, reads.bounded);
  const unpublished = unpublishedVerdicts(c.unpublishedCases?.cases ?? [], published);
  const verdicts = [...published, ...unpublished];
  // A change check a tick started read only the lane's last minutes: it adds to the open cases and takes nothing away.
  const narrow = laneSourced(ctx.run);
  const watching = watchingOf(c, ctx.run.config.config.scan.profile, c.window?.[1] ?? store.horizon);
  // The open cases earlier runs of either profile decided, decided again here by the same playbook and status rules.
  const again = redecidedSeeds(store, fresh, verdicts);
  // The previous run published no cases and left no list of them: its fresh findings are read off its board instead.
  if (c.unpublishedCases?.cases === null && c.baseline?.run_id === c.unpublishedCases.run_id) {
    const was = (c.baselineBoard?.findings ?? []).filter(freshState).map((f) => f.fingerprint);
    const taken = [
      ...published.flatMap(({ entry: e }) => [e.case_id, ...e.merged_from, ...e.seed_fingerprints]),
      ...[...fresh, ...again].flatMap((s) =>
        s.seed_findings.flatMap((id) => store.findings.get(id)?.fingerprint ?? []),
      ),
    ];
    again.push(...missedSeeds(store, a.groups, was, taken));
  }
  let spent = { rows: 0, checks: 0 };
  const reinvestigated: CaseInvestigation[] = [];
  for (const seed of again) {
    const out = investigateCase(seed, store, spent);
    reinvestigated.push(out.investigation);
    spent = out.spent;
  }
  const seeds = [...fresh, ...again];
  const prior = verdicts.map((v) => v.prior);
  const caseInput: CasesInput = {
    store,
    seeds,
    investigations: [...result.cases, ...reinvestigated],
    prior,
    verdicts,
    untold: new Set(unpublished.map((v) => v.entry.case_id)),
    decisions: c.authority?.held.case_records.decisions ?? [],
    sources: coverageSourcesOf(store, from, watching),
    tick_ms: QUARTER_HOUR_MS,
    exact: targets.exact,
    task_arns: c.taskArns,
    protected_arns: targets.protected_arns,
  };
  const first = decideCases(caseInput);
  // Persist can already publish these verified decisions if optional enrichment fails. Until
  // the earlier views are checked, never claim complete evidence or count a new suspected case.
  setCases(c, { ...first, prior_unread: true, new_suspected: 0 });
  // The open cases this run decided nothing for are carried, never dropped by the clock or a short read. Which cases
  // these are does not rest on the blast radius, so the earlier views are read before the simulator spends the time: a
  // view left unread holds every case this run found.
  const waiting = verdicts.filter(
    (v) => v.entry.status !== "closed" && !first.cases.some((r) => r.case.case_id === v.entry.case_id),
  );
  const openBefore = new Set(published.filter((v) => v.entry.status !== "closed").map((v) => v.entry.case_id));
  const decidedAgain = first.cases.some((r) => [r.case.case_id, ...r.case.merged_from].some((x) => openBefore.has(x)));
  const shown =
    waiting.length === 0 && !narrow && !decidedAgain
      ? new Map<string, ShownCase>()
      : await shownCasesOf(c.store, ctx.log, unread, reads.bounded);
  // each case's blast radius through the run's own IAM sessions, then the cases again with it, so the case and its hash
  // carry it.
  const blast = await blastOf(ctx, c, store, targets.exact, first, reads);
  const redecided =
    blast === null ? first : decideCases({ ...caseInput, blast: blast.radius, reach_tests: blast.tests });
  const carried =
    waiting.length === 0
      ? []
      : carriedCases({
          store,
          verdicts,
          decided: redecided.cases,
          decisions: caseInput.decisions,
          sources: caseInput.sources,
          tick_ms: caseInput.tick_ms,
          shown,
          narrow,
        });
  // A case decided again or carried by a read that did not reach its calls keeps what Now last showed of it; a check
  // that reads only the lane adds to the open cases and says nothing of a read it did not make.
  const earlier = narrow
    ? new Map<string, EarlierView>()
    : earlierViewsOf({
        decided: redecided.cases,
        carried,
        verdicts,
        shown,
        store,
        sources: caseInput.sources,
        from,
        check: {
          kind: ctx.run.config.config.scan.profile === "log" ? "change_check" : "full_scan",
          started: ctx.run.started,
        },
      });
  // A later read can retain the event ID while losing the fields originally cited.
  // Keep the previously retained case rows alongside this check's verified evidence.
  const kept = new Map(redecided.kept);
  for (const { case: c } of redecided.cases) {
    const previous = shown.get(c.case_id);
    if (!previous) continue;
    const findings = c.findings.flatMap((id) => store.findings.get(id) ?? []);
    if (changedCitedRefs(findings, store).size > 0) kept.set(c.case_id, previous);
  }
  const all: CasesResult = {
    ...redecided,
    ...(kept.size ? { kept } : {}),
    cases: redecided.cases.map((r) =>
      [r.case.case_id, ...r.case.merged_from].some((id) => unreadCases.has(id)) ? { ...r, evidence_unread: true } : r,
    ),
    ...(priorUnread ? { prior_unread: true } : {}),
    ...(carried.length === 0 ? {} : { carried }),
    ...(earlier.size === 0 ? {} : { earlier }),
  };
  const read: NarrowRead = {
    sources: caseInput.sources,
    now: store.aws_now,
    horizon: store.horizon,
    tick_ms: caseInput.tick_ms,
  };
  const decided = withHistory(narrow ? narrowedCases(all, published, shown, read) : all, caseInput, loweringFinding);
  const taken = new Set([
    ...decided.cases.flatMap((r) => [r.case.case_id, ...r.case.merged_from]),
    ...(decided.carried ?? []).map((r) => r.entry.case_id),
  ]);
  const closed = verdicts.map((v) => v.entry).filter((e) => e.status === "closed" && !taken.has(e.case_id));
  // while Defend is off, the plan Defend would run for each open case, in preview mode. Read-only and in process: it
  // writes nothing, assumes no role and can never be signed.
  const fold = c.authority?.state ?? null;
  const index = runArnIndex(c);
  const previews =
    responseModeOf(fold) === "watch" && index !== null
      ? previewsOf(decided, { exact: targets.exact, index, store, handles: c.handles, ctx })
      : null;
  // A case the previous run decided and never published is new to its reader now.
  const priorIds = new Set(published.map((v) => v.entry.case_id));
  const newSuspected = priorUnread
    ? 0
    : decided.cases.filter(
        ({ case: record, evidence_unread }) =>
          record.status === "suspected" &&
          evidence_unread !== true &&
          ![record.case_id, ...record.merged_from].some((id) => priorIds.has(id) || unreadCases.has(id)),
      ).length;
  const out: CasesResult = {
    ...decided,
    closed,
    new_suspected: newSuspected,
    ...(previews === null ? {} : { previews }),
    detected_at: new Date(ctx.run.clock.now()).toISOString(),
    decideAdvisory: (publication) => decideAdvisoryCases(publication, c),
  };
  setCases(c, out);
  let writes = { written: 0, failed: 0 };
  const state = c.store;
  if (state !== null && ctx.run.config.config.scan.profile === "full") {
    // The write-once path can also read back an existing object. Bound it to the write
    // reserve and leave time to return the step result before the runner's wall.
    const writesBy = caseBudget(ctx, 500);
    const writer: ProposalWriter = {
      putBytesOnce: (key, bytes, type) =>
        writesBy.bounded((signal) => state.putBytesOnce(key, bytes, type, undefined, undefined, signal)),
    };
    writes = await writeCasePlans(
      writer,
      out.cases.map((r) => r.plan_request),
      {
        prefix: state.prefix,
        instance_id: ctx.run.config.config.instance_id,
        run_id: ctx.run.run_id,
        created_ms: ctx.run.clock.now(),
      },
    );
    if (writes.failed > 0)
      ctx.log.error("cases.plan_write_failed", { code: "CASE_PLAN_WRITE_FAILED", count: writes.failed });
    // the open cases as Defend reads them, so the verifier plans from the version the ask or proposal names.
    const admins = adminCandidates(store, index, c);
    const open = out.cases
      .filter((r) => r.case.status === "active_attack" || r.case.status === "suspected")
      .sort(
        (x, y) =>
          Number(y.case.status === "active_attack") - Number(x.case.status === "active_attack") ||
          cmp(x.case.case_id, y.case.case_id),
      )
      .map((r) => caseForDefendOf(r, targets.exact, store, index, admins));
    const handed = await writeDefendCases(writer, state.prefix, open);
    if (handed.failed > 0)
      ctx.log.error("cases.plan_write_failed", { code: "CASE_PLAN_WRITE_FAILED", count: handed.failed });
  }
  ctx.log.info("cases.finished", {
    cases: out.cases.length,
    previews: [...(out.previews?.values() ?? [])].length,
    active: out.cases.filter((r) => r.case.status === "active_attack").length,
    blind: out.notices.filter((n) => n.kind === "blinded").length,
    plans_written: writes.written,
  });
  return {};
}

/** Model leads are investigated separately once baseline publication has finished. */
function decideAdvisoryCases(ctx: StepContext, c: Composition): readonly CaseRecord[] {
  const inv = investigationOf(c);
  if (inv === null || ctx.deadline.remaining() <= 0) return [];
  const { store } = inv;
  const seeds = advisorySeeds(store, priorAgentsOf(c)).cases;
  if (seeds.length === 0) return [];
  const from = c.window?.[0] ?? store.horizon;
  const watching = watchingOf(c, ctx.run.config.config.scan.profile, c.window?.[1] ?? store.horizon);
  let spent = { rows: 0, checks: 0 };
  const investigations: CaseInvestigation[] = [];
  for (const seed of seeds) {
    if (ctx.deadline.remaining() <= 0) break;
    const result = investigateCase(seed, store, spent);
    investigations.push(result.investigation);
    spent = result.spent;
  }
  return decideCases({
    store,
    seeds,
    investigations,
    prior: [],
    decisions: [],
    sources: coverageSourcesOf(store, from, watching),
    tick_ms: QUARTER_HOUR_MS,
    exact: {},
    protected_arns: [],
  }).cases;
}

// Holds the seal first, like the investigation: a run that changed after it is FAILED and gets no cases.
export function stage(deps: StageDeps = {}): Stage {
  return async (ctx, a) => {
    if (!hasComposition(a)) return {};
    const held = holdTheSeal(ctx, a);
    if (held.state === "FAILED" || sealOf(compositionOf(a)) === null) return held;
    try {
      return { ...held, ...(await cases(deps, ctx, a)) };
    } catch (e) {
      // Never fails the run: the step's work is read-only over the sealed run, and the digest still renders.
      ctx.log.error("cases.failed", { code: "CASES_STEP_FAILED", error: errorInfo(e) });
      return held;
    }
  };
}
