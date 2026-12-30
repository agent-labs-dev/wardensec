import { z } from "zod";
import { GUARD_DUTY_WORDS } from "../console/words/guardduty.js";
import { countOpenFindings, firstRaised, OPEN_STATES } from "../model/finding-counts.js";
import { knownGoodCandidatesOf } from "../model/known-good.js";
import { AI_CHECKS_UNAVAILABLE_CODE, SIGNED_INVESTIGATION_CODE } from "../model/scanner-words.js";
import { findingContextWords, staticText } from "../rules/finding-words.js";
import { ADMIN_KEY_MFA } from "../rules/iam/key-posture-terms.js";
import { SIGNING_USAGE } from "../rules/shared/keys.js";

export { staticText };

import type { LifecycleCounts } from "../diff/lifecycle.js";
import { markerReason, sameScope } from "../fieldpolicy/finding-value.js";
import type { StageResult } from "../llm/stage.js";
import type { FindingVerdict } from "../llm/verify.js";
import { hubAccountOf } from "../model/config.js";
import { GUARD_DUTY_FINDING_TYPE, guardDutyTypeName } from "../model/guardduty.js";
import { ECS_NOT_THERE_HEADING, ECS_NOT_THERE_LINES } from "../model/hosting-words.js";
import {
  AGGREGATE_WINDOW_DAYS,
  type Coverage,
  clusterObservation,
  type EventRecord,
  type EvidenceRecord,
  type Finding,
  type IsoDateTime,
  type LedgerCounts,
  type PolicyDeltaSummary,
  type RunId,
  type Sev,
  type Suppression,
  type Token,
} from "../model/index.js";
import { statePrefix } from "../model/manifest.js";
import {
  hasBlockedNodePortPath,
  isNodePortFinding,
  nodePortReadGaps,
  nodePortScopeIncomplete,
} from "../model/node-port.js";
import { isOwnFinding } from "../model/own-finding.js";
import type { RunProfile } from "../model/profile.js";
import {
  ACCOUNT_GRANULAR_COLLECTORS,
  type CollectorReceipt,
  ENDPOINT_REFUSED,
  ENDPOINT_UNRESOLVED,
  receiptReadGaps,
} from "../model/receipt.js";
import { CLOUDFORMATION_PRINCIPAL } from "../normalise/events.js";
import type { HandleTable, SideTableEntry } from "../normalise/handles.js";
import type { RuleStatusRow } from "../policy/shadow.js";
import { denylistHits } from "../redact/denylist.js";
import { buildAgentPrompt } from "../render/agent-prompt.js";
import { boardRefs, type DashboardHistory, type DashboardInput } from "../render/dashboard-types.js";
import { keyPostureWords } from "../render/key-posture.js";
import {
  boardUrl,
  type Ctx,
  chooseContentLayout,
  chooseLayout,
  configLines,
  consequenceOf,
  coverageCounts,
  coverageLine,
  declaredConfigCause,
  isBoardDayOf,
  llmConfigCode,
  llmLine,
  notMeasuredLines,
  notOpenServices,
  receiptClean,
  receiptDetail,
  trustFor,
} from "../render/layouts.js";
import { copyFor, observationTitle } from "../render/templates.js";
import {
  type AnalysisInput,
  type BoardInput,
  boardListed,
  type DigestInput,
  type DigestItem,
  type EstateCounts,
  type ExpiringSuppression,
  type FirstRunRule,
  type LlmNote,
  type RunFailure,
  type WhatSegment,
} from "../render/types.js";
import { REPLAY_COVERAGE } from "../replay/coverage.js";
import {
  type EvidenceScan,
  nameable,
  projectBoardCitations,
  projectEvidence,
  projectedScalars,
  projectGuardDutyGroup,
  projectRefs,
  projectScope,
  safeEvidenceText,
  safeResourceName,
} from "../rules/evidence-view.js";
import { detectorAbsentRegions } from "../rules/finding-checks.js";
import { collectorForNeed, ruleById } from "../rules/index.js";
import { appendHistory } from "../state/persist.js";
import { worstState } from "./exit.js";
import { type HeldHandles, NO_HELD, shownFirst } from "./held-handles.js";

// The owner a console-signed suppression carries on the board and in the digest: an operator's e-mail never goes there.
const CONSOLE_OWNER = "console";

// The renderer's input (render/types.ts DigestInput) assembled from the run's structured outputs.

const MAX_WHAT_HANDLES = 3;
const DAY_MS = 24 * 3600 * 1000;

// A board row's call behind its reason (a read that did not complete) and the services it names as not open.
function detailOf(r: CollectorReceipt): { detail?: string; not_open?: string[]; unresolved?: string[] } {
  const listedGaps = receiptReadGaps(r);
  if (listedGaps.length > 0)
    return {
      detail: listedGaps
        .map(({ detail }) => detail)
        .join("; ")
        .slice(0, 200),
    };
  const detail = r.status === "OK" ? undefined : receiptDetail(r)?.slice(0, 200);
  const notOpen = notOpenServices(r, ENDPOINT_REFUSED).slice(0, 16);
  const unresolved = notOpenServices(r, ENDPOINT_UNRESOLVED).slice(0, 16);
  return {
    ...(detail === undefined ? {} : { detail }),
    ...(notOpen.length === 0 ? {} : { not_open: notOpen }),
    ...(unresolved.length === 0 ? {} : { unresolved }),
  };
}

function factText(v: unknown): string | null {
  return typeof v === "string" && v !== "-" ? v : null;
}

// The what-line: the finding's static title, then its resource handles (a meta finding names its subject and status
// instead; it cites no resource). A finding outside `made` (the fingerprints this run's rules made) is carried from an
// earlier board with that run's handles, which this run's side table may hold for something else: its resources are
// told by kind and handle as text, never expanded.
// What a line says for a resource whose name was not read: never its handle.
const NAME_UNREAD = "(its name was not read)";

export function whatSegments(f: Finding, made?: ReadonlySet<string>, held: HeldHandles = NO_HELD): WhatSegment[] {
  const facts = projectedScalars(f);
  const title = staticText(f.title) ?? f.rule_id;
  if (f.mode === "meta") {
    const detail = [
      factText(facts.collector) ?? factText(facts.control) ?? factText(facts.subject),
      factText(facts.status) ?? factText(facts.reason),
    ].filter((d): d is string => d !== null);
    const text = detail.length === 0 ? title : (staticText(`${title} (${detail.join(", ")})`) ?? title);
    return [{ kind: "text", text }];
  }
  const out: WhatSegment[] = [{ kind: "text", text: title }];
  for (const text of findingContextWords(f.rule_id, facts)) out.push({ kind: "text", text });
  if (f.rule_id === "V-010" && facts.code === ADMIN_KEY_MFA)
    for (const sentence of keyPostureWords(facts)) out.push({ kind: "text", text: sentence });
  const shown = nameable(f, held.shown(f, made === undefined || made.has(f.fingerprint)));
  for (const r of shownFirst(shown, MAX_WHAT_HANDLES)) {
    // A resource with no name this run can give is told by its kind, never by another run's number.
    if (r.own !== null) out.push({ kind: "handle", handle: r.own });
    else out.push({ kind: "text", text: staticText(`${r.type} ${NAME_UNREAD}`) ?? "resource" });
  }
  const others = shown.length - MAX_WHAT_HANDLES;
  if (others > 0) out.push({ kind: "text", text: `and ${others} ${others === 1 ? "other" : "others"}` });
  pushDefined(out, quarantineSegment(f));
  pushDefined(out, byDesignSegment(f));
  pushDefined(out, boardHeldSegment(f));
  return out;
}

// Why a V-041 row kept the shape the board already gave it (V-041 aggregateFindings, `board_held`): an account's entry
// that now stands for one identity, or an identity at the check's floor that stays on its own row.
const BOARD_HELD_TEXT: Readonly<Record<string, string>> = {
  aggregate: "still this account's entry, now for one identity: the board reports it here, so the row keeps its place",
  apart: "kept on its own row, where the board already reports it, rather than folded into the account's entry",
};

export function boardHeldSegment(f: Finding): WhatSegment | undefined {
  const facts = projectedScalars(f);
  const held = facts.board_held;
  const text = typeof held === "string" && Object.hasOwn(BOARD_HELD_TEXT, held) ? BOARD_HELD_TEXT[held] : undefined;
  return text === undefined ? undefined : { kind: "text", text };
}

function pushDefined<T>(into: T[], value: T | undefined): void {
  if (value !== undefined) into.push(value);
}

// R-16's quarantine, in the finding's own words, on every surface the what-line reaches — the board row, the reply's
// Observed line, the HTML board.
const ISO_DAY = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

// Why an identity its owner declared or quarantined keeps its full severity (V-041 `lowering_withheld`).
const UNREAD_POLICY = "but not everything on it was read, so the severity is";

export function quarantineSegment(f: Finding): WhatSegment | undefined {
  const facts = projectedScalars(f);
  const raw = facts.quarantine_delete_after;
  // Re-checked here as well as in the rule: this is the one fact whose value comes off a tag, and a what-segment is
  // static text the side table never sees, so its shape is asserted on both sides of the boundary.
  const day = typeof raw === "string" && ISO_DAY.test(raw) ? raw : undefined;
  if (facts.quarantine_hold === true && day !== undefined) {
    return { kind: "text", text: `already quarantined (deny-all), removal due ${day}` };
  }
  if (facts.quarantine_watch === true && facts.lowering_withheld === true && day !== undefined) {
    // The policy nobody read may be the deny-all itself: then only the date is known.
    const state = facts.quarantined === true ? "already quarantined (deny-all), removal" : "tagged for removal,";
    return { kind: "text", text: `${state} due ${day}, ${UNREAD_POLICY} not held` };
  }
  if (facts.quarantine_overdue === true && day !== undefined) {
    return { kind: "text", text: `quarantined, removal was due ${day} and the identity is still there` };
  }
  // A removal date past R-16's watch holds nothing, and a row that did not say why would read as an ordinary
  // full-severity finding on an identity somebody has plainly already touched. The day count is the rule's (V-041
  // quarantineHold), so the words and the severity cannot drift.
  if (facts.quarantine_hold === false && typeof facts.quarantine_horizon_days === "number" && day !== undefined) {
    const days = facts.quarantine_horizon_days;
    return {
      kind: "text",
      text: `quarantined (deny-all), but removal is dated ${day}, ${days} days out, past the 14-day watch, so the severity is not held`,
    };
  }
  if (facts.quarantined === true && facts.quarantine_scheduled === false) {
    return { kind: "text", text: "already quarantined (deny-all), with no removal date" };
  }
  return undefined;
}

// The kept-idle-by-design entry, in the finding's own words.
const BY_DESIGN_KIND_WORD: Readonly<Record<string, string>> = {
  break_glass: "break glass",
  org_access: "organization access",
  bootstrap: "bootstrap",
  warden: "Warden itself",
};

function byDesignDay(f: Finding): string | undefined {
  const facts = projectedScalars(f);
  const raw = facts.dormant_by_design_expires;
  const day = typeof raw === "string" ? raw.slice(0, 10) : undefined;
  return day !== undefined && ISO_DAY.test(day) ? day : undefined;
}

export function byDesignSegment(f: Finding): WhatSegment | undefined {
  const facts = projectedScalars(f);
  if (facts.dormant_by_design !== true || facts.dormant_by_design_expired === true) return undefined;
  const kind = typeof facts.dormant_by_design_kind === "string" ? facts.dormant_by_design_kind : "";
  const word = BY_DESIGN_KIND_WORD[kind];
  const day = byDesignDay(f);
  return {
    kind: "text",
    text: `kept idle by design${word === undefined ? "" : ` (${word})`}${day === undefined ? "" : `, review lapses ${day}`}${facts.lowering_withheld === true ? `, ${UNREAD_POLICY} not lowered` : ""}`,
  };
}

// Which shelf an open finding belongs on (render/dashboard-types.ts `parked`). One whose policies were not all read asks
// for that today, whatever its owner declared.
export function parkedOf(f: Finding): { why: "quarantine" | "by_design"; until?: string } | undefined {
  const facts = projectedScalars(f);
  if (!OPEN_STATES.has(f.state) || facts.lowering_withheld === true) return undefined;
  if (facts.quarantine_hold === true) {
    const raw = facts.quarantine_delete_after;
    const day = typeof raw === "string" && ISO_DAY.test(raw) ? raw : undefined;
    return { why: "quarantine", ...(day === undefined ? {} : { until: day }) };
  }
  if (facts.dormant_by_design === true && facts.dormant_by_design_expired !== true) {
    const day = byDesignDay(f);
    return { why: "by_design", ...(day === undefined ? {} : { until: day }) };
  }
  return undefined;
}

export { OPEN_STATES } from "../model/finding-counts.js";

const ITEM_STATES: ReadonlySet<Finding["state"]> = new Set(["NEW", "CHANGED", "REOPENED", "OPEN", "BASELINE"]);
const OWNER_KEYS: ReadonlySet<string> = new Set(["owner", "team", "Owner", "Team", "app.kubernetes.io/part-of"]);
const TAG_KEY_PATH = /^(.*)\.(Key|key)$/;

export function isOpen(f: Finding): boolean {
  return OPEN_STATES.has(f.state);
}

// Why an UNOBSERVED finding could not be re-checked, read off the receipts of its own scope. The flag says nothing
// about the cause: a named reader over a FAILED receipt is a failure, a demoted CRITICAL in a region the run never
// visited is a failure, and a named reader over clean receipts is the build.
export type UnobservedCause = "failure" | "config" | "policy" | "build";

function namedCollector(f: Finding): string | undefined {
  const raw = f.facts.unobserved_collector ?? f.facts.collector;
  return typeof raw === "string" ? raw : undefined;
}

// Whether a receipt vouches for the finding's scope: its cluster (or the cluster's region), its region with the
// account's global and account-granular receipts, or — for an account-wide finding — anything in the account, since a
// global finding that needs a regional kind is proven only by every regional receipt.
function covers(r: CollectorReceipt, f: Finding, cov: Coverage): boolean {
  if (r.account !== f.account) return false;
  if (r.region === "global" || ACCOUNT_GRANULAR_COLLECTORS.has(r.collector)) return true;
  if (f.cluster !== undefined) {
    if (r.cluster !== undefined) return sameScope(r.cluster, f.cluster);
    const home = cov.clusters.find((c) => c.account === f.account && sameScope(c.name, f.cluster))?.region;
    return home !== undefined && r.region === home;
  }
  if (f.region === undefined || f.region === "global") return true;
  return sameScope(r.region, f.region);
}

// The read the finding depends on did not happen this run.
export function scopeUnread(f: Finding, cov: Coverage): boolean {
  const inAccount = cov.receipts.filter((r) => r.account === f.account);
  // An account with no receipt, a planned region with none, a planned collector with none anywhere: never visited,
  // whatever the finding's facts say about why it was withheld.
  if (inAccount.length === 0) return true;
  if (f.cluster === undefined && f.region !== undefined && f.region !== "global") {
    if (!inAccount.some((r) => sameScope(r.region, f.region))) return true;
  }
  if (cov.planned_collectors.some((c) => !cov.receipts.some((r) => r.collector === c))) return true;
  const named = namedCollector(f);
  const byName = named === undefined ? [] : cov.receipts.filter((r) => r.collector === named);
  // A demoted finding depended on scopes the lifecycle computed and this side cannot; the account is the widest they
  // can lie in, and the safe width.
  if (named === undefined) return inAccount.some((r) => !receiptClean(r));
  if (byName.length > 0) {
    const here = byName.filter((r) => covers(r, f, cov));
    return here.length === 0 || here.some((r) => !receiptClean(r));
  }
  return inAccount.filter((r) => covers(r, f, cov)).some((r) => !receiptClean(r));
}

// A declared gap's subject → the checks that read it, for a rule that names the collector it lacked but not the gap
// (V-002's trail-bucket clauses).
const GAP_SUBJECT_CHECKS: Readonly<Record<string, readonly string[]>> = {
  // The bucket's per-read checks are held UNOBSERVED under their own names when the read was refused (V-002).
  trail_bucket: [
    "bucket_unresolved",
    "ev_bucket_unresolved",
    "bucket_pab",
    "bucket_policy_condition",
    "bucket_versioning",
  ],
};

// The finding names a declared gap of its named reader in its account — by code, or by the check that reads the gap's
// subject — with a config cause or without one.
function namesDeclaredGap(f: Finding, cov: Coverage, config: boolean): boolean {
  const named = namedCollector(f);
  if (named === undefined) return false;
  const gaps = cov.receipts
    .filter((r) => r.account === f.account && r.collector === named)
    .flatMap((r) => (r.declared ?? []).filter((d) => declaredConfigCause(d.code) === config));
  if (gaps.length === 0) return false;
  const reason = f.facts.reason;
  if (typeof reason === "string") return gaps.some((d) => d.code === reason);
  const check = f.facts.check;
  return typeof check === "string" && gaps.some((d) => (GAP_SUBJECT_CHECKS[d.subject] ?? []).includes(check));
}

// The finding waits on a declared gap with a config cause: the fix reply 1 names.
function awaitsConfig(f: Finding, cov: Coverage): boolean {
  return namesDeclaredGap(f, cov, true);
}

function ownScope(r: CollectorReceipt, f: Finding): boolean {
  if (f.cluster !== undefined) return sameScope(r.cluster, f.cluster);
  if (f.region === undefined || f.region === "global") return false;
  return sameScope(r.region, f.region);
}

// The collectors a finding's rule reads (its `needs`, through the kind → collector map); a rule this build does not
// carry names none, and the account's receipts stand in.
let readersByRule: Map<string, ReadonlySet<string>> | undefined;
function ruleReaders(f: Finding): ReadonlySet<string> | undefined {
  readersByRule ??= new Map(
    [...ruleById().values()].map((r) => [
      r.id,
      new Set(r.needs.map(collectorForNeed).filter((c): c is NonNullable<typeof c> => c !== null)),
    ]),
  );
  return readersByRule.get(f.rule_id);
}

// The read was refused by a policy, not left unmade by the build.
function heldByPolicy(f: Finding, cov: Coverage): boolean {
  if (namesDeclaredGap(f, cov, false)) return true;
  const named = namedCollector(f);
  const covering = cov.receipts.filter((r) => r.account === f.account && covers(r, f, cov));
  const byName = named === undefined ? [] : covering.filter((r) => r.collector === named);
  // The named reader's receipts, flag or no flag: `declared_unobserved` only says the board never observed the
  // finding, not who withheld it.
  const here = named !== undefined ? byName : covering;
  // A ByPolicy skip holds only its own scope's findings (I1; rules/engine.ts): a regional skip says nothing about an
  // account-wide finding, whose hold has some other cause.
  if (here.some((r) => r.reason === "ByPolicy" && ownScope(r, f))) return true;
  // Only a declaration by one of the finding's own readers is its trace: a key its policy refuses holds the rule that
  // reads keys, not the workload rule held because every cluster is elsewhere.
  const readers = ruleReaders(f);
  return (
    named === undefined &&
    covering.some(
      (r) =>
        (readers === undefined || readers.has(r.collector)) &&
        (r.declared ?? []).some((d) => !declaredConfigCause(d.code)),
    )
  );
}

function projectedUnobservedCause(
  f: Finding,
  cov: Coverage,
  made: ReadonlySet<string> | undefined,
): UnobservedCause | undefined {
  if (f.state !== "UNOBSERVED") return undefined;
  if (!isNodePortFinding(f)) return unobservedCause(f, cov);
  if (!madeHere(f, made)) return "failure";
  if (hasBlockedNodePortPath(f)) return undefined;
  const here = cov.receipts.filter(
    (r) =>
      r.account === f.account &&
      (((r.collector === "ec2" || (r.collector === "elb" && f.facts.load_balancer_service === true)) &&
        sameScope(r.region, f.region)) ||
        (r.collector === "k8s" && sameScope(r.cluster, f.cluster))),
  );
  return nodePortScopeIncomplete(f, cov.receipts) || here.some((r) => !receiptClean(r)) ? "failure" : "build";
}

export function unobservedCause(f: Finding, cov: Coverage): UnobservedCause {
  if (f.rule_id === "V-010") {
    const facts = projectedScalars(f);
    if (facts.code === ADMIN_KEY_MFA && facts.posture_gap !== "request_context" && facts.posture_gap !== "admin_scope")
      return "failure";
  }
  if (scopeUnread(f, cov)) return "failure";
  if (awaitsConfig(f, cov)) return "config";
  if (heldByPolicy(f, cov)) return "policy";
  return "build";
}

function sevCounts(findings: readonly Finding[]): Record<Sev, number> {
  const out: Record<Sev, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const f of findings) if (f.state !== "RESOLVED") out[f.severity.assigned] += 1;
  return out;
}

export function estateLedgerCounts(findings: readonly Finding[]): LedgerCounts {
  return ledgerCounts(
    findings.filter((f) => !isOwnFinding(f)),
    null,
  );
}

export function estateCounts(findings: readonly Finding[]): EstateCounts {
  const estate = findings.filter((f) => !isOwnFinding(f));
  const open = countOpenFindings(estate, (f) => f.severity.assigned);
  const {
    new: added,
    changed,
    reopened,
    resolved,
    unobserved,
    suppressed,
    open_critical,
    open_high,
  } = countsForLedger(estate, null, open);
  return {
    new: added,
    changed,
    reopened,
    resolved,
    unobserved,
    suppressed,
    open_critical,
    open_high,
    open: open.open,
  };
}

export function ledgerCounts(findings: readonly Finding[], lifecycle: LifecycleCounts | null): LedgerCounts {
  return countsForLedger(
    findings,
    lifecycle,
    countOpenFindings(findings, (f) => f.severity.assigned),
  );
}

function countsForLedger(
  findings: readonly Finding[],
  lifecycle: LifecycleCounts | null,
  open: ReturnType<typeof countOpenFindings>,
): LedgerCounts {
  const count = (state: Finding["state"]) => findings.filter((f) => f.state === state).length;
  return {
    new: findings.filter(firstRaised).length,
    changed: count("CHANGED"),
    resolved: count("RESOLVED"),
    reopened: count("REOPENED"),
    persisting: count("PERSISTING") + count("OPEN"),
    unobserved: count("UNOBSERVED"),
    suppressed: count("SUPPRESSED"),
    learning: lifecycle?.learning ?? count("LEARNING"),
    shadow: count("SHADOW"),
    open_critical: open.by.critical,
    open_high: open.by.high,
    by_severity: sevCounts(findings),
  };
}

// `‹key=value›` from an owner-shaped tag or label on a cited record: the side table holds the key and value as separate
// handles; the pair becomes one string handle the renderer expands.
export function ownerHandleOf(
  f: Finding,
  byEid: ReadonlyMap<string, EvidenceRecord>,
  handles: HandleTable,
): string | undefined {
  for (const ref of projectRefs(f)) {
    const record = byEid.get(ref);
    if (record === undefined) continue;
    for (const [path, handle] of Object.entries(record.untrusted)) {
      const m = TAG_KEY_PATH.exec(path);
      if (m === null) continue;
      const key = handles.expand(handle)?.text;
      if (key === undefined || !OWNER_KEYS.has(key)) continue;
      const valuePath = `${m[1]}.${m[2] === "Key" ? "Value" : "value"}`;
      const valueHandle = record.untrusted[valuePath];
      const value = valueHandle === undefined ? undefined : handles.expand(valueHandle)?.text;
      if (value === undefined || value.length === 0) continue;
      return handles.string(`${key}=${value}`);
    }
  }
  return undefined;
}

export interface ItemArgs {
  findings: readonly Finding[];
  byEid: ReadonlyMap<string, EvidenceRecord>;
  handles: HandleTable;
  // The fingerprints this run's rules made (whatSegments); absent: all were.
  made?: ReadonlySet<string>;
  // A change check's held records; absent: none.
  held?: HeldHandles;
  ranking: ReadonlyMap<string, number> | null;
  // The verifier's verdict per finding it was asked about (finding claims); an annotation, never a filter.
  verdicts: ReadonlyMap<string, FindingVerdict> | null;
  // Fingerprints of the previous run's NEW set when its delivery was unconfirmed (Acceptance).
  repost: ReadonlySet<string>;
  // Rules running here for the first time: their findings are summarised in one reply rather than itemised.
  firstRun?: ReadonlySet<string>;
  // A finding a companion run of another profile posts (rules/profile.ts handedOffTo): counted, never an item here.
  handedOff?: (f: Finding) => boolean;
}

export function digestItems(args: ItemArgs): DigestItem[] {
  const out: DigestItem[] = [];
  for (const f of args.findings) {
    const reposted = f.state === "PERSISTING" && args.repost.has(f.fingerprint);
    if (!ITEM_STATES.has(f.state) && !reposted) continue;
    if (args.handedOff?.(f) === true) continue;
    // Only the baseline half, and not its criticals: a first-run rule can still raise a finding about something that
    // happened today (`freshness_sensitive`, which the lifecycle refuses to baseline), and that one is an item like any
    // other.
    const firstRunBacklog = args.firstRun?.has(f.rule_id) === true && f.state === "BASELINE";
    if (firstRunBacklog && f.severity.assigned !== "critical") continue;
    const finding = reposted ? { ...f, state: "NEW" as const } : f;
    const item: DigestItem = { finding, what: whatSegments(finding, args.made, args.held) };
    if (reposted) item.reposted = true;
    const owner = madeHere(f, args.made) ? ownerHandleOf(f, args.byEid, args.handles) : undefined;
    if (owner !== undefined) item.owner_handle = owner;
    if (finding.state === "OPEN") {
      const days = projectedScalars(finding).reminder_days;
      item.reminder_days = typeof days === "number" && days >= 1 ? days : Math.max(1, finding.age_days);
    }
    if (finding.state === "REOPENED") {
      const days = projectedScalars(finding).resolved_days_ago;
      item.resolved_days_ago = typeof days === "number" ? days : 0;
    }
    const rank = args.ranking?.get(finding.finding_id);
    if (rank !== undefined && rank >= 1) item.rank = rank;
    const verdict = args.verdicts?.get(finding.finding_id);
    if (verdict !== undefined) {
      // The verdict is the engine's to keep; the words are the model's. A reason the gate would refuse — a handle
      // outside the side table, a denied shape — costs the sentence, never the digest.
      const reason = verdict.reason.trim();
      const clean = denylistHits(reason, new Set(args.handles.entries().keys())).length === 0;
      item.verdict = { verdict: verdict.verdict, reason: clean ? reason : "", ev: verdict.ev };
    }
    out.push(item);
  }
  return out;
}

export function expiringWithin(
  suppressions: readonly Suppression[],
  now: IsoDateTime,
  days: number,
): ExpiringSuppression[] {
  const nowMs = Date.parse(now);
  return suppressions
    .map((s) => ({ s, left: Date.parse(s.expires) - nowMs }))
    .filter(({ left }) => left > 0 && left <= days * DAY_MS)
    .map(({ s, left }) => ({ id: s.id, rule_id: s.rule_id, owner: s.owner, days_left: Math.ceil(left / DAY_MS) }))
    .sort((a, b) => a.days_left - b.days_left);
}

function madeHere(f: Finding, made: ReadonlySet<string> | undefined): boolean {
  return made === undefined || made.has(f.fingerprint);
}

export function boardInputOf(
  findings: readonly Finding[],
  byEid: ReadonlyMap<string, EvidenceRecord>,
  handles: HandleTable,
  suppressions: readonly Suppression[],
  now: IsoDateTime,
  made?: ReadonlySet<string>,
  held?: HeldHandles,
): BoardInput {
  // Every open CRIT/HIGH, and V-041's LOW and MEDIUM: removal work reaches a person below digest.min_severity (D4, D5).
  const open = findings.filter((f) => isOpen(f) && boardListed(f));
  return {
    open: open.map((finding) => {
      const entry: BoardInput["open"][number] = { finding, what: whatSegments(finding, made, held) };
      const owner = madeHere(finding, made) ? ownerHandleOf(finding, byEid, handles) : undefined;
      if (owner !== undefined) entry.owner_handle = owner;
      return entry;
    }),
    expiring_30d: expiringWithin(suppressions, now, 30),
  };
}

const IAC_UA: ReadonlySet<EventRecord["ua_class"]> = new Set(["terraform", "gitops"]);
const SUGGESTION_SHARE = 0.9;
const MAX_SUGGESTED = 4;
const ROLE_ARN = /^arn:[a-z-]+:iam::[0-9]{12}:role\/\S+$/;

const CloudFormationTrust = z.looseObject({
  Statement: z.array(
    z.looseObject({
      Effect: z.string(),
      Principal: z.looseObject({ Service: z.array(z.string()).optional() }).optional(),
    }),
  ),
});

// Whether only CloudFormation can assume the role. A stack made without a role of its own calls with the session of
// whoever made it, so a call CloudFormation passed on says nothing about the role by itself.
function cloudFormationOnly(role: EvidenceRecord): boolean {
  const trust = CloudFormationTrust.safeParse(role.material.AssumeRolePolicyDocument);
  if (!trust.success) return false;
  const allowed = trust.data.Statement.filter((s) => s.Effect === "Allow");
  return (
    allowed.length > 0 &&
    allowed.every(
      ({ Principal: p }) =>
        p !== undefined &&
        Object.keys(p).length === 1 &&
        p.Service?.length === 1 &&
        p.Service[0] === CLOUDFORMATION_PRINCIPAL,
    )
  );
}

// baseline: the roles behind >= 90 % of the window's write events whose sessions are IaC-shaped or CloudFormation's, as
// string handles over the role's own ARN. The deployer list is matched against the role (normalise/events.ts
// isDeployer), so a session ARN on it would never match, and a session ARN omits the role's path: the text is that of
// the role record this run read whose ARN hash is the session's issuer, and a role with no such record is not named.
// A person's Identity Center session and AWS's own roles are never a deployer.
export function suggestedDeployers(
  events: readonly EventRecord[],
  handles: HandleTable,
  evidence: readonly EvidenceRecord[],
): string[] {
  const writes = events.filter((e) => !e.read_only);
  if (writes.length === 0) return [];
  const roles = new Map<unknown, EvidenceRecord>();
  for (const r of evidence) if (r.kind === "iam.role") roles.set(r.material.Arn_h, r);
  const counts = new Map<string, number>();
  for (const e of writes) {
    const { type, session_issuer_h, sso, slr, wd_own } = e.principal;
    if (type !== "AssumedRole" || session_issuer_h === undefined) continue;
    if (sso === true || slr === true || wd_own === true) continue;
    const role = roles.get(session_issuer_h);
    if (role === undefined) continue;
    if (!IAC_UA.has(e.ua_class) && !(e.invoked_by === CLOUDFORMATION_PRINCIPAL && cloudFormationOnly(role))) continue;
    counts.set(role.resource.handle, (counts.get(role.resource.handle) ?? 0) + 1);
  }
  const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
  const out: string[] = [];
  let covered = 0;
  for (const [handle, n] of ranked) {
    if (out.length >= MAX_SUGGESTED) break;
    const text = handles.expand(handle)?.text;
    if (text === undefined || !ROLE_ARN.test(text)) continue;
    out.push(handles.string(text));
    covered += n;
    if (covered / writes.length >= SUGGESTION_SHARE) break;
  }
  return out;
}

export function analysisInputOf(model: StageResult | null): AnalysisInput | undefined {
  const a = model?.analysis;
  if (a === undefined) return undefined;
  const groups = a.groups
    .filter((g) => g.claims.length > 0)
    .map((g) => ({ gid: g.gid, hypothesis: g.hypothesis, claims: g.claims }));
  const out: AnalysisInput = {
    verified: a.verified,
    groups,
    advisory: {
      severity_adjust: a.advisory.severity_adjust.map((s) => ({ fid: s.fid, to: s.to })),
      ...(a.advisory.first_action === undefined ? {} : { first_action: a.advisory.first_action }),
    },
  };
  if (a.summary !== undefined) out.summary = a.summary;
  return out;
}

export function llmNoteOf(model: StageResult | null): LlmNote {
  if (model === null) return { status: "not_enabled", calls: 0, usd: 0 };
  const note: LlmNote = {
    status: model.status,
    calls: model.calls.length,
    usd: model.usd_total,
  };
  if (model.code !== undefined) note.code = model.code;
  // The router's words ride along only on a refusal the operator can fix, and only in the static charset.
  if (llmConfigCode({ llm: note }) !== undefined) {
    const raw = model.violations.find((v) => v.gate === "G1" && v.code === model.code)?.detail;
    const detail = raw === undefined ? null : staticText(raw);
    if (detail !== null && detail !== model.code) note.detail = detail;
  }
  const claims = model.finding_claims;
  if (claims.asked > 0) {
    note.checked = {
      asked: claims.asked,
      supported: claims.supported,
      contradicted: claims.contradicted,
      unsupported: claims.unsupported,
    };
  }
  if (model.violations.length > 0) note.violations = model.violations.length;
  const provider = model.calls[0]?.provider_name;
  if (provider !== undefined) note.provider_name = provider;
  return note;
}

export interface DigestArgs {
  now: IsoDateTime;
  // The fingerprints this run's rules made (whatSegments); absent: all were.
  made?: ReadonlySet<string>;
  // A change check's held records; absent: none.
  held?: HeldHandles;
  run: {
    run_id: string;
    started: IsoDateTime;
    state: DigestInput["run"]["state"];
    instance_id: string;
    // The composition's degrade notes (`Composition.notes`): what made a DEGRADED run DEGRADED.
    degraded_by?: readonly Token[];
    // A FAILED run's failing step (render/types.ts RunFailure): the digest input refuses a FAILED run without one.
    failure?: RunFailure;
  };
  // `repost`: re-post the previous run's NEW set (unconfirmed delivery or repost_next, Acceptance); `unconfirmed`: the
  // header label, for the unconfirmed-delivery case only.
  baseline: {
    run_id: string | null;
    repost: boolean;
    unconfirmed: boolean;
    bootstrap: boolean;
    repostFingerprints: ReadonlySet<string>;
  };
  coverage: Coverage;
  chain: { prev: string; cur: string };
  findings: readonly Finding[];
  // config digest.companion_profiles, as a predicate (rules/profile.ts handedOffTo).
  handedOff?: (f: Finding) => boolean;
  // the signed pauses in force during this run or since the previous run started (run/schedule.ts pausesSince).
  paused?: readonly { readonly by: string | null; readonly until_ms: number; readonly ended: boolean }[];
  lifecycle: LifecycleCounts | null;
  // The scopes each RESOLVED finding depended on, as the lifecycle computed them (see DigestInput).
  vulnCells?: DigestInput["vuln_cells"];
  resolvedScopes?: Record<string, string[]>;
  suppressions: readonly Suppression[];
  // Shadow mode and the precision ledger, one row per rule (policy/shadow.ts ruleStatusRows), when the run decided them.
  ruleStatus?: readonly RuleStatusRow[];
  policyDelta: PolicyDeltaSummary | null;
  model: StageResult | null;
  installedScanner?: true | undefined;
  signedInvestigations?: boolean;
  evidence: readonly EvidenceRecord[];
  events: readonly EventRecord[];
  warmDays: number;
  handles: HandleTable;
  accounts: readonly { id: string; alias?: string }[];
  failedAccounts: readonly string[];
  settings: DigestInput["settings"];
  footer: DigestInput["footer"];
  canaries: readonly string[];
  detector_packs: DigestInput["detector_packs"];
  packs: DigestInput["packs"];
}

// What a first run of one rule found, by severity (BASELINE row, per rule).
export function firstRunSummary(findings: readonly Finding[], bootstrap: boolean): FirstRunRule[] {
  if (bootstrap) return [];
  const by = new Map<string, FirstRunRule>();
  for (const f of findings) {
    if (f.state !== "BASELINE" || isOwnFinding(f)) continue;
    const row = by.get(f.rule_id) ?? {
      rule_id: f.rule_id,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    row.total += 1;
    row[f.severity.assigned] += 1;
    by.set(f.rule_id, row);
  }
  return [...by.values()].sort((a, b) => (a.rule_id < b.rule_id ? -1 : 1));
}

export function buildDigestInput(args: DigestArgs): DigestInput {
  const byEid = new Map(args.evidence.map((r) => [r.eid, r]));
  const findings = args.findings;
  const counted = findings.filter(
    (f) => !(f.state === "UNOBSERVED" && madeHere(f, args.made) && hasBlockedNodePortPath(f)),
  );
  const counts = ledgerCounts(counted, args.lifecycle);
  const firstRun = firstRunSummary(findings, args.baseline.bootstrap);
  const firstRunIds = new Set(firstRun.map((r) => r.rule_id));
  const estate = findings.filter((f) => !isOwnFinding(f));
  const openCrit = estate.filter((f) => isOpen(f) && f.severity.assigned === "critical");
  const oldest = openCrit.reduce((m, f) => Math.max(m, f.age_days), -1);
  const handedOff = args.handedOff ?? (() => false);
  const items = digestItems({
    findings,
    byEid,
    handles: args.handles,
    ...(args.made === undefined ? {} : { made: args.made }),
    ...(args.held === undefined ? {} : { held: args.held }),
    ranking: args.model?.analysis?.ranking ?? null,
    verdicts: args.model?.verdicts ?? null,
    repost: args.baseline.repost ? args.baseline.repostFingerprints : new Set(),
    firstRun: firstRunIds,
    handedOff,
  });
  const repost = args.baseline.repost ? args.baseline.repostFingerprints : new Set<string>();
  const handedOffCount = findings.filter(
    (f) => (ITEM_STATES.has(f.state) || (f.state === "PERSISTING" && repost.has(f.fingerprint))) && handedOff(f),
  ).length;
  const minRank = { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[args.settings.min_severity];
  const below = (state: Finding["state"]) =>
    estate.filter(
      (f) =>
        f.state === state &&
        !(firstRunIds.has(f.rule_id) && f.state === "BASELINE") &&
        { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[f.severity.assigned] < minRank,
    ).length;
  // Four kinds of UNOBSERVED, told apart once here: what the parent counts as unchecked, what waits on a config change,
  // what a policy refused, and what this build does not measure.
  const causeOf = (f: Finding) => projectedUnobservedCause(f, args.coverage, args.made);
  const unchecked = estate.filter((f) => causeOf(f) === "failure");
  const notMeasured = findings.filter((f) => causeOf(f) === "build");
  const notReadByPolicy = findings.filter((f) => causeOf(f) === "policy");
  const awaitingConfig = findings.filter((f) => causeOf(f) === "config").length;
  const unobservedOf = (sev: Sev) => unchecked.filter((f) => f.severity.assigned === sev).length;
  const accounts: DigestInput["accounts"] = {};
  for (const a of args.accounts) {
    accounts[a.id] = {
      handle: args.handles.account(a.id),
      ...(a.alias === undefined ? {} : { alias: safeEvidenceText(a.alias) }),
    };
  }
  // Account handles render through `accounts` (alias or acct-X), never through the side table; their text is the
  // account number, which must not reach the renderer at all.
  const handles: DigestInput["handles"] = {};
  for (const [h, entry] of args.handles.entries()) if (entry.kind !== "account") handles[h] = entry.text;
  const pd = args.policyDelta;
  const suppChanged = pd !== null && pd.suppressions.added + pd.suppressions.removed + pd.suppressions.changed > 0;
  const allowChanged = pd !== null && pd.allowlists.added + pd.allowlists.removed + pd.allowlists.changed > 0;
  const activeSuppressions = args.suppressions.filter((s) => Date.parse(s.expires) > Date.parse(args.now)).length;
  const unobserved = unchecked.length;
  const input: DigestInput = {
    now: args.now,
    run: {
      run_id: args.run.run_id,
      started: args.run.started,
      state: args.run.state,
      instance_id: args.run.instance_id,
      baseline_run_id: args.baseline.run_id,
      reposted_unconfirmed: args.baseline.unconfirmed,
      degraded_by: [...(args.run.degraded_by ?? [])],
      ...(args.run.failure === undefined ? {} : { failure: args.run.failure }),
    },
    coverage: args.coverage,
    chain: args.chain,
    counts,
    estate_counts: estateCounts(counted),
    board_total: estate.filter((f) => f.state !== "RESOLVED").length,
    ...(oldest >= 0 ? { oldest_open_crit_days: oldest } : {}),
    below_threshold: { new: below("NEW") + below("BASELINE"), changed: below("CHANGED") },
    items,
    resolved: findings.filter((f) => f.state === "RESOLVED"),
    ...(args.vulnCells ? { vuln_cells: args.vulnCells } : {}),
    resolved_scopes: args.resolvedScopes ?? {},
    // An UNOBSERVED CRITICAL stays on the standing line, tagged: a denied read never zeroes it. One this build cannot
    // decide is not a standing critical anyone can act on; it is on the weekly board instead.
    standing_crit: findings.filter(
      (f) =>
        f.severity.assigned === "critical" &&
        (f.state === "PERSISTING" || f.state === "OPEN" || (f.state === "UNOBSERVED" && causeOf(f) !== "build")),
    ),
    unobserved_open: { critical: unobservedOf("critical"), high: unobservedOf("high") },
    not_measured: notMeasured,
    not_read_by_policy: notReadByPolicy,
    awaiting_config: awaitingConfig,
    first_run: firstRun,
    suppressions: {
      active: activeSuppressions,
      expiring: expiringWithin(args.suppressions, args.now, 7),
      changed: suppChanged,
    },
    ...(args.ruleStatus === undefined ? {} : { rule_status: [...args.ruleStatus] }),
    ...(handedOffCount > 0 ? { handed_off: handedOffCount } : {}),
    ...(args.paused === undefined || args.paused.length === 0
      ? {}
      : {
          paused: args.paused.slice(0, 8).map((p) => ({
            by: p.by,
            until: new Date(p.until_ms).toISOString() as IsoDateTime,
            ended: p.ended,
          })),
        }),
    policy:
      args.baseline.bootstrap || pd === null
        ? null
        : {
            config_changed: pd.config_changed || allowChanged,
            allowlists: [],
            suppressions: pd.suppressions,
          },
    llm: args.installedScanner
      ? {
          status: "not_enabled",
          code: args.signedInvestigations ? SIGNED_INVESTIGATION_CODE : AI_CHECKS_UNAVAILABLE_CODE,
          calls: 0,
          usd: 0,
        }
      : llmNoteOf(args.model),
    footer: args.footer,
    handles,
    accounts,
    settings: args.settings,
    canaries: [...args.canaries],
    detector_packs: [...args.detector_packs],
    packs: [...args.packs],
  };
  const analysis = analysisInputOf(args.model);
  if (analysis !== undefined) input.analysis = analysis;
  if (args.baseline.bootstrap) {
    const sev = sevCounts(findings);
    input.baseline = {
      evidence_records: args.evidence.length,
      standing: { critical: sev.critical, high: sev.high, medium: sev.medium },
      learning: args.warmDays < AGGREGATE_WINDOW_DAYS,
      suggested_deployers: suggestedDeployers(args.events, args.handles, args.evidence),
    };
  }
  if (isBoardDayOf(args.now, args.settings)) {
    input.board = boardInputOf(findings, byEid, args.handles, args.suppressions, args.now, args.made, args.held);
  }
  if (unobserved > 0) {
    input.unobserved = { findings: unobserved, accounts: args.failedAccounts.map((id) => args.handles.account(id)) };
  }
  // The side table may have grown while owner and deployer handles were minted above.
  for (const [h, entry] of args.handles.entries()) if (entry.kind !== "account") input.handles[h] = entry.text;
  return input;
}

// The failure layout for a run whose rendered digest the never-post gate refused: the run is DEGRADED (it still
// persists and posts), the layout names the step and code, no findings render.
export function failureInput(input: DigestInput, code: Token): DigestInput {
  const { analysis: _analysis, board: _board, unobserved: _unobserved, baseline: _baseline, ...rest } = input;
  return {
    ...rest,
    run: { ...input.run, state: worstState(input.run.state, "DEGRADED"), failure: { step: "render", code } },
    items: [],
    resolved: [],
    standing_crit: [],
    not_measured: [],
    not_read_by_policy: [],
    awaiting_config: 0,
    policy: null,
  };
}

// ---- the board ----
//
// The same run, rendered for the reader who has already switched into the analyst role: the estate's names in full
// beside the handles, every finding on the board, the parent's own sentences quoted so the two surfaces never disagree.

export type DashboardFinding = DashboardInput["findings"][number];
export type DashboardRunSummary = DashboardHistory["runs"][number];

export interface DashboardLinkArgs {
  region: string;
  state_bucket: string;
  instance_id: string;
  // a `log` run's board and bundles live under profiles/log/ inside the instance prefix.
  profile?: RunProfile;
  run_id: string;
  analyst_role_name: string;
  // The console origin, when the install serves one: the board's runbooks link is a page of it.
  console_url?: string | undefined;
}

// The console opens an object through its own per-object page; the bundle link in the footer has this shape already
// (layouts.ts boardUrl) and the board's two objects take the same one.
export function consoleObjectUrl(region: string, bucket: string, key: string): string {
  return `https://${region}.console.aws.amazon.com/s3/object/${bucket}?prefix=${key}`;
}

// The switch-role page pre-filled with the hub account (the twelve digits of the state bucket's name) and the analyst
// role: the whole gate, since the bucket policy admits that role and nothing else a person holds.
export function switchRoleUrl(bucket: string, roleName: string): string {
  const account = hubAccountOf(bucket) ?? bucket;
  return `https://signin.aws.amazon.com/switchrole?account=${account}&roleName=${roleName}&displayName=${roleName}`;
}

// Every link the page and the footer carry, from config alone: never from a string the estate can name.
export function dashboardLinks(a: DashboardLinkArgs): DashboardInput["links"] {
  const prefix = statePrefix({ instance_id: a.instance_id, profile: a.profile ?? "full" });
  return {
    bundle_url: consoleObjectUrl(a.region, a.state_bucket, `${prefix}/findings/${a.run_id}.json.gz`),
    board_url: consoleObjectUrl(a.region, a.state_bucket, `${prefix}/dashboard/index.html`),
    run_page_url: consoleObjectUrl(a.region, a.state_bucket, `${prefix}/dashboard/runs/${a.run_id}.html`),
    switch_role_url: switchRoleUrl(a.state_bucket, a.analyst_role_name),
    ...(a.console_url === undefined ? {} : { runbooks_url: `${a.console_url}/runbooks` }),
  };
}

function ctxOf(input: DigestInput): Ctx {
  return { table: input.handles, accounts: input.accounts, packs: input.packs, detector_packs: input.detector_packs };
}

// The layout the parent was composed on: the content layout under a board day, as buildThread reads it.
function parentLayout(input: DigestInput) {
  const chosen = chooseLayout(input);
  return chosen === "board" ? chooseContentLayout(input) : chosen;
}

// The parent's lines are mrkdwn: entities escaped for Slack and a bold heading marked with asterisks.
export function nameAccounts(line: string, named: ReadonlyMap<string, string>): string {
  return line.replace(/\bacct-[A-Z]+\b/g, (h) => named.get(h) ?? h);
}

function plainLine(line: string): string {
  const unescaped = line.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const m = /^\*(.+)\*$/.exec(unescaped);
  return m?.[1] ?? unescaped;
}

// Today's row of the trend: the counts the ledger records and the finding-claims tally, from the digest input so the
// board and the parent count the same things.
export function runSummaryOf(input: DigestInput): DashboardRunSummary {
  const c = input.counts;
  const checked = input.llm.checked;
  return {
    run_id: input.run.run_id,
    started: input.run.started,
    state: input.run.state,
    layout: chooseLayout(input),
    counts: {
      new: c.new,
      changed: c.changed,
      reopened: c.reopened,
      resolved: c.resolved,
      open_critical: c.open_critical,
      open_high: c.open_high,
      unobserved: c.unobserved,
      suppressed: c.suppressed,
      shadow: c.shadow,
      ...(input.estate_counts === undefined ? {} : { estate: { ...input.estate_counts } }),
    },
    model: {
      asked: checked?.asked ?? 0,
      verified: checked?.supported ?? 0,
      disputed: checked?.contradicted ?? 0,
      unsettled: checked?.unsupported ?? 0,
      calls: input.llm.calls,
      usd: input.llm.usd,
    },
    // `listed()` caps the collector notes, so the line is bounded; the slice is the schema's ceiling, not a cut
    // any real line reaches.
    coverage_line: coverageLine(input, ctxOf(input), false).slice(0, 600),
  };
}

// normalise/untrusted.ts quarantineString without its 128-code-point cut: the side table already holds the quarantined
// text, so this only guards a hidden character that arrived some other way.
const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029\uFFF9-\uFFFB]/gu;
function fullName(entry: SideTableEntry | undefined): string | undefined {
  if (entry === undefined || entry.kind === "account") return undefined;
  const text = entry.text
    .normalize("NFKC")
    .replace(/[\t\n\r\v\f]/g, " ")
    .replace(HIDDEN, "")
    .replace(/ {2,}/g, " ")
    .replace(/‹/g, "<")
    .replace(/›/g, ">")
    .trim();
  return text.length === 0 ? undefined : text;
}

type AccountRef = { id: string; alias?: string };

function accountWords(id: string, accounts: readonly AccountRef[]): string {
  const alias = accounts.find((a) => a.id === id)?.alias;
  return alias === undefined ? id : `${alias} (${id})`;
}

// The what-line with every name in full: `‹name›(user-7)` where the Slack digest prints `‹na…›(user-7)`, the bare
// handle where the side table holds nothing for it.
function segmentText(seg: WhatSegment, handles: HandleTable, accounts: readonly AccountRef[]): string {
  if (seg.kind === "text") return seg.text;
  if (seg.kind === "n") return String(seg.n);
  if (seg.kind === "ref") return seg.ref;
  const entry = handles.expand(seg.handle);
  if (entry?.kind === "account") return accountWords(entry.text, accounts);
  const name = fullName(entry);
  if (name === undefined) return NAME_UNREAD;
  const safeName = safeEvidenceText(name);
  return seg.handle.startsWith("STR#") ? `‹${safeName}›` : `‹${safeName}›(${seg.handle})`;
}

function observedSentence(
  f: Finding,
  handles: HandleTable,
  accounts: readonly AccountRef[],
  made?: ReadonlySet<string>,
  held?: HeldHandles,
): string {
  if (f.rule_id === "V-002" && projectScope(f).region === null) {
    const regions = detectorAbsentRegions(f);
    if (regions.length > 0) return `No GuardDuty detector in ${regions.join(", ")}.`;
  }
  const facts = projectedScalars(f);
  // This check names no bucket: the number is what it has to say.
  if (facts.check === "bucket_detail_unread" && typeof facts.buckets === "number") {
    const n = facts.buckets;
    return `${n.toLocaleString("en-US")} S3 ${n === 1 ? "bucket was" : "buckets were"} not checked for public access.`;
  }
  const observation = whatSegments(f, made, held)
    .map((seg) => segmentText(seg, handles, accounts))
    .join(" ")
    .replace(/ ([,;:.)])/g, "$1");
  if (f.rule_id === "V-019" && facts.check === "GD_SEVERE") {
    if (facts.native_backlog === true) return `${observation} GuardDuty backlog.`;
    if (facts.native_activity_unknown === false) return `${observation} ${GUARD_DUTY_WORDS.recent_activity}.`;
  }
  return observation;
}

export interface DashboardArgs {
  // The digest input the parent was rendered from: the sentences, counts and coverage come from it unchanged.
  digest: DigestInput;
  findings: readonly Finding[];
  coverage: Coverage;
  handles: HandleTable;
  // The fingerprints this run's rules made. A finding outside it is carried from an earlier board with that run's
  // display handles, which this table may hold for something else: it is drawn naming nothing. Absent: all were made.
  made?: ReadonlySet<string>;
  // A change check's held records; absent: none.
  held?: HeldHandles;
  verdicts: ReadonlyMap<string, FindingVerdict> | null;
  suppressions: readonly Suppression[];
  accounts: readonly AccountRef[];
  // When the pages were built; `run.finished` on the page, since the manifest's is written one step later.
  finished: IsoDateTime;
  evidence?: ReadonlyMap<string, EvidenceRecord>;
  events?: readonly EventRecord[];
  scan?: EvidenceScan;
  findingBase?: string;
  links: DashboardInput["links"];
  // history.json as read before the render (null on the first run); today's summary is appended here.
  history: DashboardHistory | null;
  // Runs this one set aside (SnapshotManifest.set_aside): shown stopped on today's page, as persist writes them.
  set_aside?: readonly RunId[];
  // policy.agent.standing_rules, quoted at the top of every finding's agent brief.
  standing_rules?: readonly string[];
  // "ecs" when Warden runs as ECS tasks: the coverage lines then say what its own runtime does not have there.
  hosting?: "ecs";
}

/** GuardDuty's type for its alert, by AWS's own name. The whole one comes first: the short fact can be "unknown". */
export function guardDutyTypeOf(f: Finding): string | null {
  if (f.rule_id !== "V-019") return null;
  const short = projectedScalars(f).gd_type;
  for (const type of [projectGuardDutyGroup(f).type, typeof short === "string" ? guardDutyTypeName(short) : undefined])
    if (type !== undefined && GUARD_DUTY_FINDING_TYPE.test(type)) return safeEvidenceText(type).slice(0, 112);
  return null;
}

export function dashboardFinding(
  f: Finding,
  args: Pick<
    DashboardArgs,
    | "handles"
    | "verdicts"
    | "suppressions"
    | "accounts"
    | "coverage"
    | "standing_rules"
    | "made"
    | "held"
    | "evidence"
    | "scan"
    | "findingBase"
  >,
): DashboardFinding {
  const made = madeHere(f, args.made);
  const handles = args.handles;
  const held = args.held ?? NO_HELD;
  const historicalPath = isNodePortFinding(f) && f.state === "UNOBSERVED" && !made;
  const seen = observedSentence(f, handles, args.accounts, args.made, held);
  const observed = historicalPath ? `Previous scan: ${seen}`.slice(0, 2000) : seen;
  const title = historicalPath ? "Direct NodePort path not re-checked" : observationTitle(f.rule_id, f.title);
  const copy = historicalPath ? copyFor({ ...f, title: "Direct NodePort reachability unknown" }) : copyFor(f);
  const facts = projectedScalars(f);
  const refs = projectRefs(f);
  const cited = projectBoardCitations(f);
  const records = cited.flatMap(({ ref }) => {
    const row = args.evidence?.get(ref);
    return row === undefined ? [] : [row];
  });
  const region = f.region;
  const alias = args.accounts.find((a) => a.id === f.account)?.alias;
  const shown = nameable(f, held.shown(f, made));
  const named = shownFirst(shown, 20).map((r) => {
    const own = r.own;
    const name = own === null ? undefined : fullName(handles.expand(own));
    return { type: r.type, handle: r.handle, ...(name === undefined ? {} : { name: safeResourceName(name, r.type) }) };
  });
  const nativeType = guardDutyTypeOf(f);
  const out: DashboardFinding = {
    fid: f.finding_id,
    rule_id: f.rule_id,
    // The console reads GuardDuty's type back from here (console/words/row.ts alertType).
    title: nativeType === null ? title : `${title.slice(0, 73)} · ${nativeType}`,
    severity: f.severity.assigned,
    state: f.state,
    age_days: f.age_days,
    first_seen: f.first_seen,
    last_seen: f.last_seen,
    account: { id: f.account, ...(alias === undefined ? {} : { alias: safeEvidenceText(alias) }) },
    ...(region === undefined ? {} : { region: markerReason(region) === undefined ? region : "Region withheld" }),
    ...(f.cluster === undefined ? {} : { cluster: f.cluster }),
    resources: named,
    observed,
    what: historicalPath ? "The last recorded NodePort result is shown below." : copy.what,
    why: copy.why,
    fix: copy.fix,
    // The whole brief (render/agent-prompt.ts), names in full: its rules of engagement are what make them safe to
    // paste, and it never leaves the board and the console.
    agent: buildAgentPrompt({
      finding: f,
      copy,
      evidence: projectEvidence(f, {
        records,
        ...(args.scan === undefined ? {} : { scan: args.scan }),
        findingUrl: `${args.findingBase ?? ""}/${f.finding_id}`,
      }),
      resources: named,
      resources_total: shown.length,
      standing_rules: args.standing_rules ?? [],
    }),
    runbook: copy.runbook,
    evidence: boardRefs(refs),
    ...(cited.length === 0 ? {} : { cited }),
    evidence_cited: refs.length,
    ...(typeof facts.evidence_joined === "number" ? { evidence_joined: facts.evidence_joined } : {}),
    resources_total: shown.length,
    ...(typeof facts.last_burst_at === "string" ? { last_burst_at: facts.last_burst_at } : {}),
  };
  const verdict = args.verdicts?.get(f.finding_id);
  if (verdict !== undefined) {
    // As digestItems keeps it: the verdict is the engine's, the words are the model's and a reason the gate
    // would refuse costs the sentence.
    const reason = verdict.reason.trim();
    const clean = denylistHits(reason, new Set(args.handles.entries().keys())).length === 0;
    out.verdict = { verdict: verdict.verdict, reason: clean ? reason.slice(0, 400) : "", ev: verdict.ev };
  }
  const cause = projectedUnobservedCause(f, args.coverage, args.made);
  if (cause !== undefined) out.cause = cause;
  const parked = parkedOf(f);
  if (parked !== undefined) out.parked = parked;
  if (f.suppression !== undefined) {
    const id = f.suppression.id;
    const entry = args.suppressions.find((s) => s.id === id);
    const decided = id.startsWith("D-");
    const owner = entry?.owner ?? (decided ? CONSOLE_OWNER : "");
    // A console decision's note is the operator's one-line reason and belongs on the board; a git entry's note is
    // reviewer-facing and is never rendered.
    out.suppression = {
      id,
      expires: f.suppression.expires,
      owner,
      ...(decided && entry !== undefined ? { note: entry.note.slice(0, 200) } : {}),
    };
  }
  return out;
}

function receiptRank(r: CollectorReceipt): number {
  return r.status === "OK" && receiptReadGaps(r).length === 0 ? 1 : 0;
}

const DASHBOARD_FINDINGS_CAP = 5000;
const BOARD_SEV: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const BOARD_STATE: Readonly<Record<string, number>> = {
  REOPENED: 0,
  NEW: 0,
  BASELINE: 0,
  CHANGED: 1,
  PERSISTING: 2,
  OPEN: 2,
  LEARNING: 3,
  UNOBSERVED: 3,
  SUPPRESSED: 4,
  RESOLVED: 5,
};

// Worst first, so the input cap drops the least actionable findings, never a critical behind them.
function boardOrder(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const sev = (BOARD_SEV[a.severity.assigned] ?? 9) - (BOARD_SEV[b.severity.assigned] ?? 9);
    if (sev !== 0) return sev;
    const state = (BOARD_STATE[a.state] ?? 9) - (BOARD_STATE[b.state] ?? 9);
    if (state !== 0) return state;
    return b.age_days - a.age_days;
  });
}

/** The board's coverage lines: the digest's, and on ECS what Warden's own runtime lacks there; at most 40 in all. */
export function declaredLinesOf(measured: readonly string[], hosting: "ecs" | undefined): string[] {
  const own = hosting === "ecs" ? [ECS_NOT_THERE_HEADING, ...ECS_NOT_THERE_LINES] : [];
  return [...measured.slice(0, 40 - own.length), ...own];
}

function packInputsOf(
  evidence: ReadonlyMap<string, EvidenceRecord> | undefined,
  coverage: Coverage,
): NonNullable<DashboardInput["pack_inputs"]> {
  let sawKmsKey = coverage.receipts.some((r) => r.collector === "kms" && r.status === "OK");
  let signingKeys = 0;
  for (const record of evidence?.values() ?? []) {
    if (record.kind !== "kms.key") continue;
    sawKmsKey = true;
    const m = record.material as Record<string, unknown> | null;
    if (m !== null && typeof m === "object" && m.KeyManager === "CUSTOMER" && m.KeyUsage === SIGNING_USAGE) {
      signingKeys += 1;
    }
  }
  return sawKmsKey ? [{ pack: "crypto-signing", kind: "kms.key", observed: signingKeys }] : [];
}

export function buildDashboardInput(args: DashboardArgs): DashboardInput {
  const input = args.digest;
  const ctx = ctxOf(input);
  const layout = parentLayout(input);
  const c = coverageCounts(args.coverage, ctx);
  const modelLine = llmLine(input);
  // The gaps first, so a cut at the ceiling never drops one.
  const optionalGaps = args.coverage.receipts.flatMap((r) =>
    nodePortReadGaps(r).map(({ api, reason }) => ({
      collector: `NodePort ${r.collector}`,
      account: r.account,
      ...(r.region === undefined ? {} : { region: r.region }),
      status: "PARTIAL",
      reason,
      detail: api.split(":")[1] ?? api,
    })),
  );
  const readObservations = args.coverage.receipts.flatMap((receipt) =>
    (receipt.read_observations ?? []).map((observation) => ({
      collector: receipt.collector,
      account: receipt.account,
      ...(receipt.region === undefined ? {} : { region: receipt.region }),
      ...(receipt.cluster === undefined ? {} : { cluster: safeEvidenceText(receipt.cluster) }),
      status: observation.status,
      detail:
        observation.status === "stale"
          ? `${observation.subject}: ${observation.previous_run_id} at ${observation.observed_at}`
          : observation.subject,
      ...(observation.status === "absent" ? {} : { reason: observation.cause.slice(0, 48) }),
    })),
  );
  const receipts = [...args.coverage.receipts]
    .sort((a, b) => receiptRank(a) - receiptRank(b))
    .slice(0, 2000)
    .map((r) => ({
      collector: r.collector,
      account: r.account,
      ...(r.region === undefined ? {} : { region: r.region }),
      ...(r.cluster === undefined ? {} : { cluster: safeEvidenceText(r.cluster) }),
      status: r.status === "OK" && receiptRank(r) === 0 ? "PARTIAL" : r.status,
      ...(r.reason === undefined ? {} : { reason: r.reason }),
      ...detailOf(r),
    }));
  const summary = runSummaryOf(input);
  const named = new Map(
    args.accounts.map((a) => [args.handles.account(a.id), a.alias === undefined ? a.id : safeEvidenceText(a.alias)]),
  );
  // An alias is longer than a handle; the board's contract caps a line where the parent's does.
  const boardLine = (line: string): string => nameAccounts(plainLine(line), named).slice(0, 400);
  const packInputs = packInputsOf(args.evidence, args.coverage);
  const knownGoodCandidates = knownGoodCandidatesOf(
    boardOrder(args.findings),
    args.evidence,
    args.events,
    args.coverage,
  );
  return {
    generated_at: args.finished,
    run: {
      run_id: input.run.run_id,
      instance_id: input.run.instance_id,
      started: input.run.started,
      finished: args.finished,
      state: input.run.state,
      layout: chooseLayout(input),
      degraded_by: input.run.degraded_by.slice(0, 32),
    },
    trust_line: plainLine(trustFor(input, ctx, layout, "board")),
    ...(layout === "failed" ? {} : { consequence_line: boardLine(consequenceOf(input, ctx)) }),
    config_lines: [
      ...(input.run.degraded_by.includes("BASELINE_UNREAD") ? ["The baseline was not compared in this run."] : []),
      ...configLines(input, ctx).map(boardLine),
    ].slice(0, 40),
    declared_lines: declaredLinesOf(notMeasuredLines(input, ctx).map(boardLine), args.hosting),
    ...(modelLine === undefined ? {} : { model_line: plainLine(modelLine) }),
    coverage: {
      accounts: c.accounts,
      regions: c.regions,
      clusters: c.clusters,
      clusters_from_aws: c.clustersFromAws,
      // Every cluster in the estate, named, with how it was read: the console's answer to "which clusters, read how,
      // when last, and what is dark".
      cluster_rows: args.coverage.clusters.slice(0, 200).map((x) => ({
        account: x.account,
        region: x.region,
        name: safeEvidenceText(x.name),
        observation: clusterObservation(x),
        observed_from_aws: x.observed_from_aws === true,
        ...(x.inside_attempted_at === undefined ? {} : { inside_attempted_at: x.inside_attempted_at }),
        ...(x.inside_read_at === undefined ? {} : { inside_read_at: x.inside_read_at }),
        ...(x.inside_reason === undefined ? {} : { inside_reason: x.inside_reason }),
      })),
      ...(args.coverage.organization === undefined ? {} : { organization: args.coverage.organization }),
      collectors: c.collectors,
      controls: { ...args.coverage.controls },
      attack_replay: {
        scenario: REPLAY_COVERAGE.scenario,
        detected: REPLAY_COVERAGE.detected,
        total: REPLAY_COVERAGE.total,
        gaps: [...REPLAY_COVERAGE.gaps],
      },
      receipts: [...readObservations, ...optionalGaps, ...receipts].slice(0, 2000),
    },
    accounts: args.accounts
      .slice(0, 200)
      .map((a) => ({ id: a.id, ...(a.alias === undefined ? {} : { alias: safeEvidenceText(a.alias) }) })),
    findings: boardOrder(args.findings)
      .slice(0, DASHBOARD_FINDINGS_CAP)
      .map((f) =>
        dashboardFinding(f, {
          ...args,
          scan: { ...input.run, finished: args.finished, coverage: args.coverage },
          ...(args.links.runbooks_url === undefined
            ? {}
            : { findingBase: args.links.runbooks_url.replace(/\/runbooks$/, "") }),
        }),
      ),
    detector_packs: input.detector_packs,
    ...(args.findings.length > DASHBOARD_FINDINGS_CAP
      ? { findings_truncated: args.findings.length - DASHBOARD_FINDINGS_CAP }
      : {}),
    suppressions_expiring: expiringWithin(args.suppressions, input.now, 30).slice(0, 100),
    ...(input.rule_status === undefined ? {} : { rules: input.rule_status.slice(0, 128) }),
    links: { ...args.links, bundle_url: boardUrl(input) },
    footer: {
      image_digest: input.footer.image_digest,
      rulepack_version: input.footer.rulepack_version,
      policy_git_sha: input.footer.policy_git_sha,
      policy_hash: input.footer.policy_hash,
    },
    // The same roll persist writes (state/persist.ts appendHistory), so the page and history.json never disagree.
    history: appendHistory(args.history, summary, args.set_aside),
    ...(packInputs.length === 0 ? {} : { pack_inputs: packInputs }),
    ...(knownGoodCandidates.length === 0 ? {} : { known_good_candidates: knownGoodCandidates }),
  };
}
