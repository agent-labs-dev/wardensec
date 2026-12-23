import { markerReason } from "../../fieldpolicy/finding-value.js";
import type { InstallInventory } from "../../footprint/record.js";
import { REGION_REPAIR_COMMAND } from "../../install/regional-audit.js";
import { LANE_BACKLOG_S } from "../../lane/obs.js";
import { type AccountReads, accountDenials } from "../../model/account-reads.js";
import type { RunId } from "../../model/primitives.js";
import { SIGNED_LANE_SPEND_UNAVAILABLE } from "../../model/scanner-words.js";
import { type AlertDelivery, PAGER_TEST_RUNBOOK } from "../../notify/alert-delivery.js";
import { onlyLateSteps, stepNote } from "../../obs/words.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { fmtInt } from "../../render/layouts.js";
import { loadCatalog } from "../../rules/catalog.js";
import { projectAccount, projectScope, safeResourceName } from "../../rules/evidence-view.js";
import { ulidTime } from "../../state/manifest.js";
import { readerDelayFailure } from "../display-reads.js";
import { fixedWords, homeCosts, money, monthWords, spendWords } from "../home/costs.js";
import { button, discloseSentences, type HealthLabel, type HealthState, pageHeader } from "../html.js";
import { UNREAD_WORDS } from "../live-read.js";
import { confirmedPager, pagerContext, pagerEvidence } from "../model/alert-delivery.js";
import {
  type Actor,
  type AgentActivity,
  type Case,
  estate,
  type Handled,
  type LiveSnapshot,
  type NeedsYou,
  type PlanView,
  type Sentence,
  sentenceHtml,
  sentenceText,
} from "../model/cases.js";
import { completenessOf } from "../model/completeness.js";
import { type LiveAudit, laneStatusOf } from "../model/live-audit.js";
import {
  type AgentsStatus,
  AI_AGENTS_DEFINITION,
  agentsStatusOf,
  missingRecordState,
  RECORD_WORDS,
  recordSentence,
  recordWord,
  scanFinishedWords,
} from "../model/live-state.js";
import { openProblems } from "../model/problems.js";
import { needsShown, sortNeeds } from "../model/read-model.js";
import { type HourlyRead, observedFindingsOf, runOpenOf, scanCountsOf } from "../model/scan-counts.js";
import {
  conciseScanRead,
  eventHistoryReadOf,
  type RouteRead,
  scanName,
  scanReadCounts,
  scanReadOf,
} from "../model/scan-read.js";
import { type SinglesTaken, singlesDay } from "../model/singles.js";
import { type SingleHeld, singlesFrom } from "../model/singles-held.js";
import {
  type Band,
  type ComputedNow,
  caseOrder,
  clockOnWords,
  clockWords,
  computeNow,
  leftForYou,
  pagingLines,
  rankCases,
  signable,
  spanWords,
  urgentSeverity,
  type WatchFacts,
  worstSeverity,
} from "../now.js";
import { INSTALLED_AI_HEADING } from "../scanner-ai.js";
import { commandWords, defendSetupHtml, OPERATOR_SESSION } from "../terminal-command.js";
import { modelPreview } from "../words/agents.js";
import { BLIND_WORDS } from "../words/blind.js";
import { BLOCKS_WORDS, type BlockEnds, blockEnds } from "../words/blocks.js";
import { COMPLETENESS_WORDS } from "../words/completeness.js";
import {
  type ContainState,
  caseHeadline,
  DETECT_TO_PLAN_PROMISE_S,
  durationWords,
  NOW_ATTACK_WORDS,
  ROLLING_FIGURES,
  ROLLING_WORDS,
  rolling,
  SIGN_TO_NOW_PROMISE_S,
} from "../words/contain.js";
import { DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { resourceNameWords } from "../words/finding.js";
import { auditHeaderSpans } from "../words/live-audit.js";
import { NOW_FEED_WORDS } from "../words/now-scan.js";
import { attackLicence } from "../words/plain.js";
import { RANK_WORDS } from "../words/posture.js";
import { NOW_SCOPE_WORDS } from "../words/proactive.js";
import { REACH_WORDS, reachSplit } from "../words/reach.js";
import { HOME_GAP_WORDS } from "../words/run-gaps.js";
import { SIGN_PATH_WORDS } from "../words/sign-path.js";
import { START_WORDS } from "../words/start.js";
import {
  ACCOUNT_STATUS_WORDS,
  CASE_STATUS_WORDS,
  RUN_STATE_WORDS,
  runStateWord,
  STATUS_WORDS,
} from "../words/status.js";
import { joined, unreadSentences } from "../words/unread.js";
import { dateTimeWords, isoDateTimeWords } from "../words/when.js";
import { accountReadDiagnoses } from "./account-read-diagnoses.js";
import { agentsDetailHtml, modelTable } from "./agents.js";
import { singlesTile } from "./case.js";
import {
  attackAgeHtml,
  attackSince,
  caseContained,
  caseLicence,
  containedOfWords,
  haltedWords,
  lastChanged,
} from "./case-words.js";
import { durationWords as actionDurationWords } from "./defend-review.js";
import { findingPath, isOpen, refWords } from "./findings.js";
import { checkAnchorHref } from "./health-links.js";
import { homePackSection, type ScannedFindings } from "./insights.js";
import { featureSection, quietHealthHtml, quietScopeCells, effectiveWatchState as watchState } from "./now-features.js";
import { planSignPath } from "./plan.js";
import { type PostureFacts, postureFactsBand, postureSection, rankedStories, riskAISection } from "./posture.js";
import { ownFinding, providerApartHtml, wardenStories } from "./provenance-html.js";
import { becauseHtml, confidenceHtml, severityBadge, severityHtml } from "./severity.js";
import { whyHtml } from "./why.js";

export const LIVE_PAGES = ["now", "cases", "posture", "footprint", "agents"] as const;
export type LivePage = (typeof LIVE_PAGES)[number];

const CONTAINED = new Set<Actor["state"]>(["held", "isolated", "disabled", "contained"]);
const CASE_ID = /^[0-9a-f]{64}$/;
const MAX_BANDS = 3;
const MAX_TASKS = 3;
const MAX_RELATED = 3;
const FEED_ON_NOW = 6;

function ms(iso: string | null): number | null {
  if (iso === null) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
}

export { clockWords, spanWords };

function atWords(iso: string | null, seconds = false): string {
  const t = ms(iso);
  return t === null ? "unknown" : clockWords(t, seconds);
}

function agoHtml(iso: string | null, now: number, hb?: "event" | "read"): string {
  const t = ms(iso);
  const mark = hb === undefined ? "" : ` data-hb="${hb}"`;
  if (t === null) return `<b${mark}>never</b>`;
  return `<b data-ago="${escHtml(new Date(t).toISOString())}"${mark}>${escHtml(spanWords(now - t))} ago</b>`;
}

function forHtml(iso: string, now: number): string {
  const t = ms(iso);
  if (t === null) return "";
  return `<b class="tick" data-for="${escHtml(new Date(t).toISOString())}">${escHtml(spanWords(now - t))}</b>`;
}

function untilHtml(iso: string, now: number): string {
  const t = ms(iso);
  if (t === null) return "";
  const left = t - now;
  return `<b data-until="${escHtml(new Date(t).toISOString())}">${left > 0 ? `in ${escHtml(spanWords(left))}` : "lapsed"}</b>`;
}

function liftHtml(e: BlockEnds, now: number): string {
  return `${escHtml(BLOCKS_WORDS.lead(e))} ${untilHtml(new Date(e.first_ms).toISOString(), now)}${escHtml(BLOCKS_WORDS.tail(e, now))}`;
}

function leftHtml(iso: string, now: number): string {
  const t = ms(iso);
  if (t === null) return "";
  return `<b data-left="${escHtml(new Date(t).toISOString())}">${escHtml(spanWords(Math.max(0, t - now)))}</b>`;
}

function timeHtml(iso: string): string {
  const t = ms(iso);
  return t === null
    ? ""
    : `<time datetime="${escHtml(new Date(t).toISOString())}">${escHtml(clockWords(t, true).slice(0, 8))}</time>`;
}

export const usd = money;

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

const S = (s: Sentence | null): string => (s === null ? "" : sentenceHtml(s));

export function segments(on: number, total: number, label: string, cls = ""): string {
  if (total <= 0) return "";
  const cap = Math.min(total, 40);
  const lit = Math.round((Math.min(on, total) / total) * cap);
  const segs = Array.from({ length: cap }, (_, i) => `<i class="${i < lit ? "on" : "off"}"></i>`).join("");
  return `<span class="segs${cls === "" ? "" : ` ${cls}`}" role="img" aria-label="${escHtml(label)}">${segs}</span>`;
}

/** The header's clock alone, for a page that has no state of its own to put beside it: every page shows the time. */
export function headClock(now: number): string {
  return `<span class="livehead livehead-wait" data-livehead><time class="clock" data-clock>${escHtml(clockWords(now, true))}</time></span>`;
}

export function liveHead(
  snapshot: LiveSnapshot | null,
  now: number,
  unread = false,
  waiting: ComputedNow["waiting"] = undefined,
  finished: string | null = null,
  audit?: LiveAudit,
  health: HealthLabel | null = null,
  healthCheck?: string,
  scanUnknown = false,
  resolvedWatchState?: string,
): string {
  const clock = `<time class="clock" data-clock>${escHtml(clockWords(now, true))}</time>`;
  const ownHref =
    health !== null && health !== STATUS_WORDS.ok ? checkAnchorHref(healthCheck, "/install#health") : "/install#health";
  const st = resolvedWatchState ?? watchState(snapshot, now);
  const separator = '<span class="sep" aria-hidden="true"></span>';
  const healthFirst = snapshot === null && waiting === "due" && !unread;
  const own = quietHealthHtml(st, health, ownHref, STATUS_WORDS.ok, STATUS_WORDS.unknown, healthFirst ? "" : separator);
  if (snapshot === null && waiting === "running" && !unread)
    return `<span class="livehead${own === "" ? " livehead-wait" : ""}" data-livehead><span>${escHtml(START_WORDS.word)}</span>${own}${clock}</span>`;
  if (healthFirst)
    return `<span class="livehead${own === "" ? " livehead-wait" : ""}" data-livehead>${own}${clock}</span>`;
  if (snapshot === null && unread)
    return `<span class="livehead" data-livehead><span class="beat stale" aria-hidden="true"></span><span>${escHtml(RECORD_WORDS.unread_word)}</span>${own}${clock}</span>`;
  // A finished scan whose record of cases has not arrived: the header names the scan, never "not running".
  if (snapshot === null && finished !== null) {
    return `<span class="livehead" data-livehead><span class="beat quiet" aria-hidden="true"></span><span>Full scan finished ${escHtml(finished)}</span>${own}${clock}</span>`;
  }
  if (snapshot === null) {
    return `<span class="livehead" data-livehead><span class="beat off" aria-hidden="true"></span><span>${escHtml(scanUnknown ? "Scan status unknown" : RECORD_WORDS.no_scan_word)}</span>${own}${clock}</span>`;
  }
  if (audit !== undefined) {
    const state = laneStatusOf({ audit, laneStalled: false }).state;
    const beat = state === "ok" ? "" : state === "behind" ? " stale" : state === "unknown" ? " quiet" : " off";
    const parts = auditHeaderSpans(audit)
      .map((part) => `<span>${part}</span>`)
      .join(separator);
    return `<span class="livehead" data-livehead><span class="beat${beat}" aria-hidden="true"></span>${parts}${own}${clock}</span>`;
  }
  const last = ms(snapshot.now?.last_event_at ?? null);
  const quiet = last === null || now - last > 10 * 60_000;
  // One clock in the header: the newest AWS event. The full scan and the change check are the rail's status block; the
  // demo label is the page head's (html.ts).
  return `<span class="livehead" data-livehead><span class="beat${quiet ? " quiet" : ""}" data-beat aria-hidden="true"></span><span>Last AWS event ${agoHtml(snapshot.now?.last_event_at ?? null, now, "event")}</span>${own}${clock}</span>`;
}

const KIND_WORDS: Readonly<Record<Actor["kind"], [string, string]>> = {
  principal: ["user or role", "users and roles"],
  session: ["session", "sessions"],
  access_key: ["key", "keys"],
  source_ip: ["address", "addresses"],
  asn: ["network", "networks"],
  user_agent: ["tool fingerprint", "tool fingerprints"],
  workload: ["server or function", "servers and functions"],
};

export function whoWords(actors: readonly Actor[]): string {
  const parts: string[] = [];
  const origin = actors.filter((a) => a.role_in_case === "origin");
  for (const a of origin) parts.push(`1 leaked ${KIND_WORDS[a.kind][0]}`);
  const made = actors.filter((a) => a.role_in_case === "child" || a.role_in_case === "member");
  const created = made.filter((a) => a.kind === "principal" && a.role_in_case === "child").length;
  if (created > 0) parts.push(`${plural(created, ...KIND_WORDS.principal)} it created`);
  for (const kind of ["principal", "access_key", "session", "workload"] as const) {
    const n = made.filter((a) => a.kind === kind && (kind !== "principal" || a.role_in_case !== "child")).length;
    if (n > 0) parts.push(plural(n, ...KIND_WORDS[kind]));
  }
  const infra = actors.filter((a) => a.role_in_case === "infrastructure");
  for (const kind of ["asn", "user_agent"] as const) {
    const n = infra.filter((a) => a.kind === kind).length;
    if (n > 0) parts.push(plural(n, ...KIND_WORDS[kind]));
  }
  return parts.length === 0 ? "no actor named yet" : parts.join(", ");
}

function lineage(c: Case): Actor[] {
  return c.actors.filter((a) => a.role_in_case !== "infrastructure");
}

/** Case order (now.ts caseOrder): reach, severity, a named actor, growth and depth, newest activity, longest open. */
export const bandOrder = rankCases;

function caseHref(c: Case, anchor = ""): string {
  // A case id is sha256 hex by schema; checked again here because it becomes a URL.
  return CASE_ID.test(c.case_id) ? `/c/${c.case_id}${anchor}` : "/cases";
}

function planOf(s: LiveSnapshot, id: string | null): PlanView | null {
  return id === null ? null : (s.plans.find((p) => p.plan_id === id) ?? null);
}

interface ResponseLine {
  words: string;
  steps: string;
  // `href` absent: the case's response section.
  button: { label: string; href?: string } | null;
  // Words that stand where the button would, while there is nothing to act on yet.
  progress?: string;
}

function responseLine(s: LiveSnapshot, c: Case, now: number): ResponseLine {
  const contain = planOf(s, c.response.contain_plan_id);
  const lifts = blockEnds(s, c);
  const secure = planOf(s, c.response.secure_plan_id);
  const running = [secure, contain].find((p) => p !== null && p.execution.state === "running") ?? null;
  const progress = (p: PlanView): string => {
    const done = p.execution.steps.filter((x) => x.status === "done").length;
    const failed = p.execution.steps.filter((x) => x.status === "failed").length;
    const total = p.plan.steps.length;
    return segments(done, total, `${done} of ${total} steps done${failed > 0 ? `, ${failed} failed` : ""}`, "steps");
  };
  switch (c.response.state) {
    case "preparing":
      // The plan is drafted by fixed code, and nothing runs before a signature.
      return {
        words: "Drafting the response plan.",
        steps: "",
        button: null,
        progress: NOW_ATTACK_WORDS.drafting,
      };
    case "nothing_to_suggest":
      return {
        words: S(c.response.not_suggested),
        steps: "",
        button: { label: "Open the case", href: caseHref(c) },
      };
    case "ready": {
      if (contain === null || contain.execution.state !== "drafted") {
        return {
          words: "This case has no response draft ready for approval.",
          steps: "",
          button: { label: "Open the response" },
        };
      }
      const n = contain.plan.steps.length;
      // "Sign in 14 min" read as a login prompt.
      const left = ` · ${leftHtml(contain.plan.expires_at, now)} to sign`;
      // A fence step holds no actor of its own, so the step count is one more than the things to contain: say why.
      const fence = contain.plan.steps.filter(
        (x) => x.act === "aws.iam.user.fence" || x.act === "aws.iam.role.fence",
      ).length;
      const extra = fence === 0 ? "" : ` (${fence} ${fence === 1 ? "cuts" : "cut"} off sessions already issued)`;
      return {
        words: `${escHtml(plural(n, "step", "steps"))}${escHtml(extra)}${left}`,
        steps: "",
        button: {
          label: SIGN_PATH_WORDS.review_and_sign,
          href: planSignPath(contain.plan_id),
        },
      };
    }
    case "running": {
      const p = running ?? contain;
      if (p === null) return { words: "Running.", steps: "", button: null };
      const done = p.execution.steps.filter((x) => x.status === "done").length;
      const at = p.execution.steps.find((x) => x.status === "running");
      const by = p.execution.signed_by === null ? "" : ` by ${escHtml(p.execution.signed_by)}`;
      const signed =
        p.execution.signed_at === null ? "Signed" : `Signed${by} at ${escHtml(atWords(p.execution.signed_at, true))}`;
      const step =
        at === undefined ? `${done} of ${p.plan.steps.length} done` : `step ${at.n} of ${p.plan.steps.length} running`;
      const halt = haltedWords(p);
      if (halt !== null) {
        // A stop or an undo left the plan short of holding everyone: say what ran and that the case is open.
        return {
          words: `${signed}; ${escHtml(halt)}. Some targets are still active.`,
          steps: progress(p),
          button: { label: "Open the response" },
        };
      }
      return {
        words: `${signed}; ${escHtml(step)}.`,
        steps: progress(p),
        button: { label: "Watch it run" },
      };
    }
    case "contained":
      return {
        words: lifts === null ? "" : liftHtml(lifts, now),
        steps: contain === null ? "" : progress(contain),
        button: { label: "Open the response" },
      };
    case "secure_ready": {
      if (secure === null || secure.execution.state !== "drafted") {
        return {
          words: "This case has no response draft ready for approval.",
          steps: "",
          button: { label: "Open the response" },
        };
      }
      const n = secure.plan.steps.length;
      return {
        words: `The fix for how they got in is ready: ${escHtml(plural(n, "step", "steps"))}.`,
        steps: "",
        button: {
          label: SIGN_PATH_WORDS.review_and_sign,
          href: planSignPath(secure.plan_id),
        },
      };
    }
    case "secured":
      return {
        words: "The way in was closed.",
        steps: secure === null ? "" : progress(secure),
        button: { label: "Open the case" },
      };
    case "failed":
      return {
        words: "A step failed. The case page says which, and what to do.",
        steps: contain === null ? "" : progress(contain),
        button: { label: "See what failed" },
      };
  }
}

const BLOCKS_WHY = "Each block is time-boxed: renew it, or sign the fix that closes the way in.";

const CERT_WORDS: Readonly<Record<string, string>> = {
  seen: "A read was seen.",
  allowed: "Can read; no read seen yet.",
  possible: "A path exists; not confirmed.",
};

function certWords(c: Case, j: Case["blast_radius"]["jewels"][number]): string {
  if (j.certainty === "allowed" && j.class === "data" && !c.object_reads_checked) return NOW_ATTACK_WORDS.reach_unseen;
  return CERT_WORDS[j.certainty] ?? CERT_WORDS.possible ?? "";
}

function reachHtml(c: Case): string {
  if (c.blast_radius.jewels.length === 0) {
    return c.blast_radius.complete ? "Nothing sensitive." : REACH_WORDS.empty_partial;
  }
  const split = reachSplit(c.blast_radius.jewels);
  const jewels = split.confirmed.slice(0, 3);
  const items = jewels.map(
    (j) =>
      `<li>${S(j.how)} <span class="cert cert-${j.certainty === "seen" ? "seen" : j.certainty === "allowed" ? "allowed" : "possible"}">${escHtml(certWords(c, j))}</span></li>`,
  );
  const more = split.confirmed.length > 3 ? `<li>and ${split.confirmed.length - 3} more on the case page</li>` : "";
  const estimate =
    split.kinds.length === 0 ? "" : `<li class="reach-estimate">${escHtml(REACH_WORDS.estimate(split.kinds))}</li>`;
  return `<ul class="reach">${items.join("")}${more}${estimate}</ul>`;
}

const REACH_NAMED = 3;

function reachDetails(c: Case): string {
  const all = c.blast_radius.jewels;
  if (all.length === 0) return reachHtml(c);
  const observed = all.filter((j) => j.certainty !== "possible");
  const names = observed.slice(0, REACH_NAMED).map((j) => S([j.jewel]));
  const more = observed.length > names.length ? ` and ${observed.length - names.length} more` : "";
  const summary = names.length === 0 ? "Possible paths only" : names.join(", ") + more;
  const unread = !c.object_reads_checked && observed.some((j) => j.certainty === "allowed" && j.class === "data");
  const limits = [
    unread ? "Object reads were not visible." : "",
    !c.blast_radius.complete
      ? "Reach check incomplete."
      : all.length > observed.length
        ? "Other paths unconfirmed."
        : "",
  ].filter(Boolean);
  return `<details class="fold"><summary>${summary}</summary>${reachHtml(c)}</details>${limits.length === 0 ? "" : `<p class="muted">${escHtml(limits.join(" "))}</p>`}`;
}

export function swarmStrip(c: Case): string {
  const sw = c.swarm;
  if (sw === null || sw.nodes.length === 0) return "";
  const kinds = new Map(c.actors.map((a) => [a.actor_id, a.kind]));
  const gens = new Map<number, typeof sw.nodes>();
  for (const n of sw.nodes) gens.set(n.generation, [...(gens.get(n.generation) ?? []), n]);
  const cols = [...gens.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([g, nodes]) => {
      const marks = nodes
        .map((n) => {
          const held = CONTAINED.has(n.state);
          const kind = KIND_WORDS[kinds.get(n.actor_id) ?? "principal"][0];
          return `<i class="node ${held ? "held" : "acting"}" data-key="${escHtml(n.actor_id)}" role="img" aria-label="${escHtml(`${kind}, ${held ? "contained" : "active"}`)}"></i>`;
        })
        .join("");
      return `<li><span class="gen label">${g === 0 ? "key" : `wave ${g}`}</span><span class="nodes">${marks}</span></li>`;
    })
    .join("");
  const growing = sw.still_growing ? `<span class="growing label">still growing</span>` : "";
  return `<div class="swarm"><ol>${cols}</ol>${growing}</div>`;
}

/** A quiet active case still needs a human: it says how long nothing was seen, and stays Ember. */
function quietLine(c: Case, now: number): string {
  if (c.phase !== "quiet") return "";
  const last = lineage(c).reduce((t, a) => Math.max(t, ms(a.last_seen) ?? 0), 0);
  if (last === 0) return "";
  return `<p class="band-quiet">${escHtml(NOW_ATTACK_WORDS.quiet(spanWords(now - last)))}</p>`;
}

function relatedList(related: readonly Case[]): string {
  if (related.length === 0) return "";
  const rows = related
    .slice(0, MAX_RELATED)
    .map(
      (r) =>
        `<li data-key="${escHtml(r.case_id)}">${severityBadge(r.severity.word)} <a href="${caseHref(r)}">${S(caseHeadline(r))}</a></li>`,
    )
    .join("");
  const more =
    related.length > MAX_RELATED
      ? `<p class="more"><a href="/cases">${related.length - MAX_RELATED} more on Cases</a></p>`
      : "";
  return `<div class="band-related"><p class="cap">${related.length + 1} related cases: they share an actor</p><ul>${rows}</ul>${more}</div>`;
}

/** Each attack has its own action and any manual work that belongs to that case. */
function attackBand(
  s: LiveSnapshot,
  band: Band,
  alone: boolean,
  lead: boolean,
  now: number,
  inForce: readonly SingleHeld[],
  tasks: readonly NeedsYou[],
  limits: string,
): string {
  const c = band.lead;
  const singles = singlesFrom(inForce, c.findings);
  const k = caseContained(c, singles);
  const r = responseLine(s, c, now);
  const compact = c.phase === "quiet" || c.response.state === "nothing_to_suggest";
  const act =
    r.button === null
      ? r.progress === undefined
        ? ""
        : `<p class="band-progress" role="status">${escHtml(r.progress)}</p>`
      : `<a class="button sign"${lead ? " data-primary" : ""} href="${escHtml(r.button.href ?? caseHref(c, "#response"))}">${escHtml(r.button.label)}</a>`;
  // Every case card keeps a decision control in its opening: with nothing to sign yet, opening the case is that control.
  const open =
    r.button?.label === "Open the case" || (compact && r.button !== null)
      ? ""
      : button(caseHref(c), "Open the case", r.button === null ? "secondary" : "quiet");
  const coach =
    lead && r.button?.label === SIGN_PATH_WORDS.review_and_sign
      ? `<p class="coach" data-coach hidden>${escHtml(NOW_ATTACK_WORDS.coach)}</p>`
      : "";
  const top = alone
    ? ""
    : `<p class="band-top"><span class="band-word">${escHtml(NOW_ATTACK_WORDS.eyebrow)}</span><span>${attackAgeHtml(c, now, forHtml)}</span></p><h2 class="band-head">${S(caseHeadline(c))}</h2>`;
  const tile = singlesTile(singles, now);
  const holds = tile === "" ? "" : `<p class="muted">${escHtml(tile)}</p>`;
  const count = `${k.held} of ${k.total} contained`;
  const reachCount = c.blast_radius.jewels.filter((j) => j.certainty !== "possible").length;
  const detail = compact
    ? `<details class="fold"><summary>${escHtml(NOW_ATTACK_WORDS.reach_summary(reachCount, c.blast_radius.complete))}</summary>`
    : "";
  // The case leads its card: its action comes before what the read could not see, and the manual work shown is
  // bounded so a long case never pushes the next case's action out of sight.
  const shownTasks = tasks.slice(0, MAX_TASKS);
  const moreTasks =
    tasks.length > MAX_TASKS
      ? `<p class="more"><a href="${caseHref(c)}">${escHtml(`${plural(tasks.length - MAX_TASKS, "more manual step", "more manual steps")} on the case page`)}</a></p>`
      : "";
  return `<article class="band" data-key="${escHtml(c.case_id)}">
${top}
<div class="band-act">${act}${open}${coach}</div>
${c.response.state === "nothing_to_suggest" ? `<p>${NOW_ATTACK_WORDS.no_case_response}</p>` : ""}${compact ? "" : limits}
${compact ? quietLine(c, now) : ""}${detail}<dl class="band-grid">
<div><dt>What they can reach</dt><dd>${compact ? reachHtml(c) : reachDetails(c)}</dd></div>
<div><dt>Contained</dt><dd>${segments(k.held, k.total, `${count}: ${containedOfWords(k)}`)}<span class="segs-n"${k.total > 0 ? ' aria-hidden="true"' : ""}>${k.held} of ${k.total}</span>${holds}</dd></div>
<div><dt>Response</dt><dd>${severityBadge(c.severity.word)} ${compact ? "" : `<details class="fold"><summary>${NOW_ATTACK_WORDS.details}</summary>`}${r.words}${r.steps}<p>${becauseHtml(c.severity)}. ${confidenceHtml(c.severity.confidence)}</p>${compact ? "" : "</details>"}</dd></div>
</dl>
${shownTasks.length === 0 ? "" : `<ol class="items">${shownTasks.map((task) => needRow(task, now, s, true, true)).join("")}</ol>${moreTasks}`}
${relatedList(band.related)}${compact ? `</details>${limits}` : ""}
</article>`;
}

function containedCard(s: LiveSnapshot, c: Case, now: number): string {
  const n = leftForYou(s, [c]);
  const rotate = n === 0 ? "nothing left for you" : `${plural(n, "thing", "things")} left for you`;
  const lifts = blockEnds(s, c);
  const lead = lifts === null ? "" : liftHtml(lifts, now);
  const holds = lead === "" ? "" : ` ${lead.charAt(0).toUpperCase()}${lead.slice(1)}. ${escHtml(BLOCKS_WHY)}`;
  return `<article class="case-card contained" data-key="${escHtml(c.case_id)}"><p class="band-top"><span class="band-word">Contained</span><span>${escHtml(rotate)}</span></p><h2 class="card-head">${S(caseHeadline(c))}</h2><p>${severityHtml(c.severity, { inline: true })}</p><p class="muted">Everything made in this case is blocked.${holds}</p><p>${button(caseHref(c, "#exposed"), "See what is left for you")}</p></article>`;
}

function suspectedCard(c: Case): string {
  return `<article class="case-card suspected" data-key="${escHtml(c.case_id)}"><p class="band-top"><span class="band-word">${CASE_STATUS_WORDS.suspected}</span><span>since ${escHtml(atWords(c.opened_at))}</span></p><h2 class="card-head">${S(caseHeadline(c))}</h2><p>${severityHtml(c.severity, { inline: true })}</p><div class="reach-line"><span class="cap">Can reach</span>${reachHtml(c)}</div><p><a class="button" href="${caseHref(c)}">Look at it</a></p></article>`;
}

/**
 * The line under a quiet headline when the scope names nothing unseen, so "watching" never reads as "safe". "Every
 * source is reporting" is said only when the newest full scan finished complete and its own receipts hold no unread
 * read; otherwise the line names what that scan left unread, so a clean change check read since never hides it. What
 * the newest run itself cannot see is said once, in the scope line above it (scopeWords).
 */
function reportingWords(board: DashboardInput | null, accountReads?: AccountReads | null): string {
  if (board === null) return escHtml(NOW_SCOPE_WORDS.no_full_scan);
  const missed = unreadSentences(board.coverage.receipts);
  // What the receipts do not name (the organization's list of accounts, groups of cluster objects, planned scopes):
  // the completeness model's, named once, each with its link.
  const extra = completenessOf(board, { accountReads: accountReads ?? null }).extra;
  if (board.run.state === "COMPLETE" && missed.length === 0 && extra.length === 0)
    return escHtml(NOW_SCOPE_WORDS.all_reporting);
  const at = atWords(board.run.started);
  const runs = `<a href="/runs/${encodeURIComponent(board.run.run_id)}">${escHtml(NOW_SCOPE_WORDS.on_runs)}</a>`;
  const runRead = scanReadOf(board, accountReads);
  if (runRead.gaps.length > 3) return `${escHtml(conciseScanRead(runRead))}. ${runs}`;
  const also = extra
    .map((g) => {
      const what = g.what.replace(/\.$/, "");
      return `${escHtml(`${what.charAt(0).toLowerCase()}${what.slice(1)}`)} <a href="${escHtml(g.href)}">${escHtml(COMPLETENESS_WORDS.link)}</a>`;
    })
    .join("; ");
  if (missed.length === 0 && extra.length > 0) return `${escHtml(NOW_SCOPE_WORDS.full_missed(at))} ${also}.`;
  if (missed.length === 0 && board.run.state === "DEGRADED" && onlyLateSteps(board.run.degraded_by)) {
    const steps = [...new Set(board.run.degraded_by.map((n) => stepNote(n)?.name ?? ""))];
    return `${escHtml(NOW_SCOPE_WORDS.full_late(at, steps))} ${runs}`;
  }
  if (missed.length === 0) return `${escHtml(NOW_SCOPE_WORDS.full_partial(at))} ${runs}`;
  const items = missed.map((x) => S(joined(x)).replace(/\.$/, "")).join("; ");
  return `${escHtml(NOW_SCOPE_WORDS.full_missed(at))} ${items}${also === "" ? "" : `; ${also}`}. ${runs}`;
}

const RUN_ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

/**
 * What was read and when, in the cadence's own names: the full scan from the scheduled run that the rail and
 * "What Warden is doing now" also name (one source), then the change check the live record was read at. With
 * no scheduled run to read, the live record's own read is all there is to name.
 */
function scopeWords(
  s: LiveSnapshot,
  now: number,
  fullScanAt: string | null = null,
  board: DashboardInput | null = null,
  newestCheck: string | null = null,
  accountReads?: AccountReads | null,
): string {
  const sc = s.now.scope;
  const readAt = s.now.last_full_read_at;
  const full = fullScanAt === null ? null : ms(fullScanAt);
  // The full scan's read in the words every page says it in, when its board is the one read; else the live scope.
  const scanned = board !== null && full !== null && board.run.finished === fullScanAt;
  // A scan is named by its start, as Runs lists it; the time it finished is said as its end.
  const read =
    full === null
      ? `Last read ${escHtml(atWords(readAt))} (${agoHtml(readAt, now)})`
      : scanned
        ? `Full scan of ${escHtml(atWords(board.run.started))} (ended ${agoHtml(fullScanAt, now)})`
        : `Full scan ended ${escHtml(atWords(fullScanAt))} (${agoHtml(fullScanAt, now)})`;
  const later = full !== null && readAt !== null && (ms(readAt) ?? 0) > full;
  const check = later ? `; last change check ${escHtml(atWords(readAt))} (${agoHtml(readAt, now)})` : "";
  // The snapshot that scan wrote names the same gaps the read model lists: said once, by the model.
  const sameRead = scanned && s.version.split(".")[0] === board.run.run_id;
  const readCounts = scanned ? scanReadOf(board, accountReads) : null;
  const across =
    readCounts !== null
      ? ` ${escHtml(readCounts.gaps.length > 3 ? conciseScanRead(readCounts) : scanReadCounts(readCounts))}${check}.`
      : ` across ${escHtml(plural(sc.accounts, "account", "accounts"))}, ${escHtml(plural(sc.regions, "region", "regions"))} and ${escHtml(plural(sc.clusters, "cluster", "clusters"))}${check}.`;
  // A newer check's gaps are that check's, named by its start as Runs lists it; when a newer change check has started
  // since, the line says the record is the older check's.
  const writer = s.version.split(".")[0] ?? "";
  const writerAt = RUN_ULID.test(writer) ? ulidTime(writer as RunId).toISOString() : null;
  const newer =
    writerAt !== null && newestCheck !== null && (ms(newestCheck) ?? 0) - (ms(writerAt) ?? 0) >= 60_000
      ? newestCheck
      : null;
  const who =
    !scanned || writerAt === null
      ? "Warden cannot see"
      : escHtml(NOW_SCOPE_WORDS.check_unseen(atWords(writerAt), newer === null ? null : atWords(newer)));
  const blind =
    sc.not_visible.length === 0 || sameRead
      ? ""
      : ` ${who}: ${sc.not_visible.map((x) => S(joined(x)).replace(/\.$/, "")).join("; ")}.`;
  return `${read}${across}${blind}`;
}

/** A paging alarm in alarm, by its own name, beside what was read: an alarm is never the state. */
function pagingHtml(n: Pick<ComputedNow, "paging">): string {
  if (n.paging.length === 0) return "";
  return `<ul class="blind-lines muted" data-paging>${n.paging.map((p) => `<li>${defendSetupHtml(S(p))}</li>`).join("")}</ul>`;
}

function changeCheckHtml(n: ComputedNow): string {
  return n.changeCheck === undefined ? "" : `<p class="muted" data-change-check>${S(n.changeCheck)}</p>`;
}

/**
 * A capped read under an open case: its lines and what it means, beside what was read, never in the alert band. There
 * is nothing to turn back on, so it carries no Fix label; it asks for a signature only when one of its cases holds a
 * response a person can sign.
 */
function attentionHtml(s: LiveSnapshot, n: ComputedNow): string {
  if (n.attention.length === 0) return "";
  const lines = n.attention.map((b) => `<li>${S(b.sentence)}</li>`).join("");
  const ids = new Set(n.attention.map((b) => b.case_id));
  const sign = signable(s.cases.filter((c) => ids.has(c.case_id)));
  const words = sign ? `${BLIND_WORDS.capped} ${BLIND_WORDS.signCapped}` : BLIND_WORDS.capped;
  return `<ul class="blind-lines muted">${lines}</ul><p class="muted" data-capped>${escHtml(words)}</p>`;
}

/**
 * The agents' state in the one head and sentence every page uses (model/live-state.ts), with what "AI agents" means in
 * the link's title, as Now is where they are first named.
 */
export function agentsStatusLine(st: AgentsStatus, spend = ""): string {
  return `<p class="agent-line"><a href="/agents" title="${escHtml(AI_AGENTS_DEFINITION)}">${escHtml(st.head)}</a>${spend}. <span class="muted">${escHtml(st.line)}</span></p>`;
}

function agentLine(s: LiveSnapshot): string {
  const a = s.agent;
  const status = agentsStatusOf(true, { kind: "line", line: a });
  const st = status.head.startsWith("AI agents: on")
    ? { ...status, head: status.head + modelPreview(s.label) }
    : status;
  const signed = s.footprint.price_source === SIGNED_LANE_SPEND_UNAVAILABLE;
  if (signed || ["no_model", "rules_only", "off"].includes(st.kind)) return agentsStatusLine(st);
  return agentsStatusLine(
    st,
    ` — ${escHtml(money(a.today_usd))} of the ${escHtml(money(a.ceiling_day_usd))} daily cap spent today`,
  );
}

/** The Ember band of Not watching or Blinded: the word, since when, the headline, every dark source, cause and fix. */
/** Not watching because the first scan has not run: one calm band that waits, not an alarm and not a fix to make. */
function waitingBand(n: ComputedNow, schedule: string | null): string {
  // The page's own sentences, cut to the demo's shape: the first is the headline, the rest its lede, and the cause's
  // first sentence describes the run so far.
  const head = sentenceText(n.headline);
  const cut = head.indexOf(". ");
  const timing = cut < 0 ? head : head.slice(0, cut + 1);
  const first = n.waiting === "running" ? "Your first scan is running." : "Waiting for your first scan.";
  const lede = cut < 0 ? "" : head.slice(cut + 2);
  const cause = n.cause === null ? "" : (sentenceText(n.cause).split(". ")[0] ?? "").replace(/\.$/, "");
  const facts = [cause, schedule ?? ""].filter((line) => line !== "").join(" · ");
  const word = n.waiting === "running" ? START_WORDS.word : "Waiting for the first scan";
  return `<div class="now-wait"><p class="band-top"><span class="band-word">${escHtml(word)}</span></p><h1 class="band-head">${first}</h1><p class="band-lede">${escHtml(timing)}</p>${lede === "" ? "" : `<p class="band-lede">${escHtml(lede)}</p>`}${facts === "" ? "" : `<p class="band-facts">${escHtml(facts)}</p>`}<div class="band-act">${button("/install", "Open System", "primary")}<a class="quiet-link" href="/runs">Runs</a></div></div>`;
}

function alertBand(n: ComputedNow, now: number): string {
  const st = n.state;
  const word = st === "not_watching" ? ACCOUNT_STATUS_WORDS.not_watching : ACCOUNT_STATUS_WORDS.blinded;
  // The duration counts from the very instant the line names: on another day, the day is named too.
  const t = ms(n.since);
  const at = t === null ? "unknown" : clockOnWords(t, now);
  const since = n.since === null ? "" : `<span>since ${escHtml(at)}, for ${forHtml(n.since, now)}</span>`;
  // The headline is the one dark source when there is one; with more, each is its own line under it.
  const lines =
    n.blind.length > 1 || (st === "not_watching" && n.blind.length > 0)
      ? `<ul class="blind-lines">${n.blind.map((b) => `<li>${S(b.sentence)}</li>`).join("")}</ul>`
      : "";
  return `<div class="now-ember alert"${st === "blinded" ? attackLicence("blinded") : ""} role="alert"><p class="band-top"><span class="band-word">${word}</span>${since}</p><h1 class="band-head">${S(n.headline)}${st === "not_watching" ? ' <a href="/runs">Check for missing runs</a>' : ""}</h1>${lines}${n.cause === null ? "" : `<p>${S(n.cause)}</p>`}${n.fix === null ? "" : `<p class="fix"><span class="cap">Fix</span> ${S(n.fix)}</p>`}${st === "not_watching" ? "<p>Nothing below claims quiet.</p>" : ""}</div>`;
}

export function snapshotWatch(s: LiveSnapshot, now: number): WatchFacts {
  return { at: now, tickMs: Number.POSITIVE_INFINITY, lastCompleteAt: s.now.last_full_read_at };
}

function attackReadLimit(n: ComputedNow, s: LiveSnapshot, now: number): string {
  if (n.state === "not_watching") {
    const since = ms(n.since);
    const when = since === null ? "" : ` Last read at ${escHtml(clockOnWords(since, now))}.`;
    return `<p class="band-quiet"><strong>${escHtml(ACCOUNT_STATUS_WORDS.not_watching)}.</strong>${when} New activity is unknown. <a href="/runs">Check Runs</a></p>`;
  }
  if (n.state === "blinded") {
    const unseen = n.blind[0]?.sentence ?? n.headline;
    return `<p class="band-quiet"><strong>${escHtml(ACCOUNT_STATUS_WORDS.blinded)}</strong>. ${S(unseen)}</p>`;
  }
  const unseen = s.now.scope.not_visible[0];
  if (unseen === undefined && n.attention.length === 0) return "";
  // The same words as the scope line under a quiet day: what Warden cannot see, said plainly.
  return unseen === undefined
    ? `<p class="band-quiet">Coverage gap: ${S(n.attention[0]?.sentence ?? null)}</p>`
    : `<p class="band-quiet">Warden cannot see: ${S(joined(unseen)).replace(/\.$/, "")}.</p>`;
}

export function stateSection(
  s: LiveSnapshot,
  now: number,
  watch?: WatchFacts,
  fullScanAt: string | null = null,
  computed?: ComputedNow,
  board: DashboardInput | null = null,
  newestCheck: string | null = null,
  held: readonly SingleHeld[] = [],
  accountReads?: AccountReads | null,
  verdict: { quiet: boolean; sentence: string } | null = null,
  coverage = "",
  tasks: readonly NeedsYou[] = [],
): string {
  const n = computed ?? computeNow(s, watch ?? snapshotWatch(s, now));
  const st = n.state;
  const lead = n.bands[0]?.lead;
  const top =
    lead !== undefined
      ? ""
      : n.waiting !== undefined
        ? waitingBand(n, null)
        : st === "not_watching" || st === "blinded"
          ? alertBand(n, now)
          : "";
  let bands = "";
  if (lead !== undefined) {
    const shown = n.bands.slice(0, MAX_BANDS);
    const hidden = n.bands.slice(MAX_BANDS).reduce((k, b) => k + 1 + b.related.length, 0);
    const title = `<p class="band-eyebrow"><span class="band-word">${escHtml(NOW_ATTACK_WORDS.eyebrow)}</span><span class="chip-live">${attackAgeHtml(lead, now, forHtml)}</span></p>${pageHeader(S(caseHeadline(lead)))}`;
    const more = hidden > 0 ? `<p class="band-more"><a href="/cases">${hidden} more on Cases</a></p>` : "";
    const limits = attackReadLimit(n, s, now);
    bands = `<div class="now-ember attack"${attackLicence("active_attack")}>${title}${shown
      .map((b, i) =>
        attackBand(
          s,
          b,
          i === 0,
          i === 0,
          now,
          held,
          tasks.filter((task) => task.case_id === b.lead.case_id),
          i === 0 ? limits : "",
        ),
      )
      .join("")}${more}</div>`;
  }
  const blindDetail =
    lead === undefined || st !== "blinded"
      ? ""
      : `${n.since === null ? "" : `<p>Blinded since ${escHtml(clockOnWords(ms(n.since) ?? now, now))}, for ${forHtml(n.since, now)}.</p>`}${n.cause === null ? "" : `<p>${S(n.cause)}</p>`}${n.fix === null ? "" : `<p>${S(n.fix)}</p>`}${
          n.blind.length < 2
            ? ""
            : `<ul>${n.blind
                .slice(1)
                .map((b) => `<li>${S(b.sentence)}</li>`)
                .join("")}</ul>`
        }`;
  const scope = `<p class="scope muted" data-tour="watch">${scopeWords(s, now, fullScanAt, board, newestCheck, accountReads)}</p>${accountReadDiagnoses(board, accountReads)}${attentionHtml(s, n)}${blindDetail}`;
  const paging = `${lead !== undefined && st === "not_watching" ? "" : changeCheckHtml(n)}${pagingHtml(n)}`;
  let calm = "";
  if (top === "" && bands === "") {
    // Suspected and Watching: no Ember. When it was read and what cannot be seen stay in sight, unfolded, so quiet never reads as
    // "safe". A read capped under an open case is a source not reported in full, so the line under it never says
    // every source is reporting.
    const every =
      s.now.scope.not_visible.length === 0 && n.attention.length === 0
        ? `<p>${reportingWords(board, accountReads)}</p>`
        : "";
    // A High or Critical suspected case is told in the attention tint, never in the calm one of a quiet day.
    const look = st === "suspected" && urgentSeverity(worstSeverity(n.suspected));
    const said = verdict ?? homeVerdict(needsShown(s).length, criticalOf(s, board), watchNeedsAttention(n));
    calm = `<div class="watching${look ? " look" : ""}">${pageHeader(st === "watching" ? escHtml(said.sentence) : S(n.headline))}${coverage}${paging}${accountReadDiagnoses(board, accountReads)}${attentionHtml(s, n)}${st === "watching" ? quietScopeCells(s, now, fullScanAt, board, newestCheck, accountReads) : `<p class="scope muted" data-tour="watch">${scopeWords(s, now, fullScanAt, board, newestCheck, accountReads)}</p>`}${every}</div>`;
  }
  if (n.active === 0 && n.suspected.length > 0) {
    calm += `<div class="cards">${n.suspected.map((c) => suspectedCard(c)).join("")}</div>`;
  }
  const done =
    n.contained.length === 0
      ? ""
      : `<div class="cards">${n.contained.map((c) => containedCard(s, c, now)).join("")}</div>`;
  // Blinded and Not watching: what cannot be seen is the headline's reason, so it stays in sight. Under attack it is
  // detail.
  const tail =
    calm !== ""
      ? ""
      : lead !== undefined
        ? `${paging}<details class="scope-more" id="watch-scope" data-tour="watch"><summary>Coverage</summary>${scope}${coverage}</details>`
        : `${scope}${paging}`;
  const attacks = n.bands.flatMap((b) => [b.lead, ...b.related]).map((c) => c.case_id);
  return `<section class="now-state state-${st}" data-sect="state" id="state" data-attacks="${escHtml(attacks.join(" "))}">${top}${bands}${calm}${done}${calm === "" && lead === undefined ? coverage : ""}${tail}</section>`;
}

/** A board's run that finished: its findings are there to read, whatever the live record says. */
export function scanFinished(board: DashboardInput | null): board is DashboardInput {
  return board !== null && board.run.state !== "FAILED" && Number.isFinite(Date.parse(board.run.finished));
}

// The count alone: the first row of Top risks under it is where to start. A gap or an open provider finding named
// under it keeps a count of none from reading as quiet: the statement says so in the same sentence.
function scanDoneSection(board: DashboardInput, first: boolean, lines = "", gaps = false): string {
  const { count } = criticalOf(null, board);
  const description = count === 1 ? "1 critical problem" : `${count} critical problems`;
  const scan = first ? "Your first scan" : "Your last scan";
  const statementHtml =
    count === 0 && board.findings_truncated
      ? escHtml(`${scan} has results to review.`)
      : count === 0 && gaps
        ? escHtml(`${scan} found no critical problem, but did not settle everything: see below.`)
        : count > 0
          ? `${escHtml(scan)} found ${board.findings_truncated ? "at least " : ""}<a href="/findings?sev=critical">${escHtml(description)}.</a>`
          : escHtml(`${scan} found ${description}.`);
  return `<section class="now-state state-watching" data-sect="state" id="state">${pageHeader(statementHtml)}${providerApartHtml(board)}${lines}</section>`;
}

/**
 * What `/` says while no live source is wired (production today): the words, and nothing that claims quiet. With a
 * source wired that could not be read, the words say exactly that: a failed read is never "not running".
 */
export function notRunningSection(
  unread = false,
  notWatching: ComputedNow | null = null,
  now = 0,
  schedule: string | null = null,
  finished: string | null = null,
  agents: AgentsStatus | null = null,
  boardUnread = false,
): string {
  // Not watching outranks every other word (A3.1): the scheduled run's facts alone can say it, source or none.
  const waiting = notWatching?.waiting !== undefined;
  const lead = notWatching === null ? "" : waiting ? waitingBand(notWatching, schedule) : alertBand(notWatching, now);
  if (unread) {
    return `<section class="now-state state-unread" data-sect="state" id="state">${lead}<div class="now-off">${lead === "" ? pageHeader(escHtml(RECORD_WORDS.unread_word)) : `<p class="off-head">${escHtml(RECORD_WORDS.unread_word)}</p>`}<p class="off-line">${escHtml(RECORD_WORDS.unread)}</p></div></section>`;
  }
  // The calm band already says nothing has run: the agent has nothing more to add until a scan has.
  if (waiting) return `<section class="now-state state-waiting" data-sect="state" id="state">${lead}</section>`;
  if (boardUnread && finished === null) {
    return `<section class="now-state state-off" data-sect="state" id="state">${lead}</section>`;
  }
  // A finished scan whose record of cases has not arrived (LIVE-DIAGNOSIS fault 1): said as that, with the agents' state.
  const st = missingRecordState(false, finished);
  const said = recordSentence(st) ?? "";
  return `<section class="now-state state-off" data-sect="state" id="state">${lead}<div class="now-off">${lead === "" ? pageHeader(escHtml(recordWord(st))) : `<p class="off-head">${escHtml(recordWord(st))}</p>`}<p class="off-line">${escHtml(said)} <a href="/findings">Open Findings</a></p>${agents === null ? "" : agentsStatusLine(agents)}</div></section>`;
}

const URGENCY_ORDER = { now: 0, today: 1, this_week: 2 } as const;
const URGENCY_WORDS = { now: "Now", today: "Today", this_week: "This week" } as const;
const NEED_WORDS: Readonly<Record<NeedsYou["kind"], string>> = {
  sign_plan: SIGN_PATH_WORDS.review_and_sign,
  keeper_task: "Open manual steps",
  contested: "Review contested action",
  expiring_hold: "Review renewal",
  look_at_case: "Investigate case",
  enable_feature: "Open feature settings",
};

function rowLicence(s: LiveSnapshot, caseId: string | null): string {
  const c = caseId === null ? undefined : s.cases.find((x) => x.case_id === caseId);
  return c === undefined ? "" : caseLicence(c);
}

/** A sentence's reasons behind Why?, or nothing when it has none. */
function needRow(
  n: NeedsYou,
  now: number,
  s?: LiveSnapshot,
  showUrgency = true,
  prominent = false,
  linked = false,
): string {
  const c = s === undefined || n.case_id === null ? undefined : s.cases.find((x) => x.case_id === n.case_id);
  // While the plan is drafted a row about the plan or the case says so; a growing wait beside "ready soon" reads as a
  // broken promise. A step a person does outside AWS waits for no plan, so it keeps its own wait.
  const aboutPlan = n.kind === "sign_plan" || n.kind === "look_at_case";
  // The wait counts from when the row first needed a person (a case's row: from its opening). A check that touches the
  // case later moves its last update, said apart, never the wait.
  const changed = c === undefined ? null : lastChanged(c);
  const updated = changed === null ? null : ms(changed);
  const waitFrom = ms(n.since);
  const apart =
    changed !== null && updated !== null && waitFrom !== null && updated - waitFrom >= 60_000
      ? `; last update ${agoHtml(changed, now)}`
      : "";
  const attack = n.kind === "look_at_case" && c !== undefined && attackSince(c) !== null;
  const since =
    aboutPlan && c?.response.state === "preparing"
      ? escHtml(NOW_ATTACK_WORDS.need_drafting)
      : attack
        ? `${escHtml(NOW_ATTACK_WORDS.eyebrow)} ${attackAgeHtml(c, now, forHtml)}`
        : waitFrom === null || now - waitFrom < 60_000
          ? "Just added"
          : `Waiting ${forHtml(n.since, now)}${apart}`;
  const act = needTarget(n, s);
  const lic = s === undefined ? "" : rowLicence(s, n.case_id);
  if (linked) {
    const label =
      n.kind === "sign_plan"
        ? "Plan awaiting signature"
        : n.kind === "keeper_task"
          ? "Manual step on the case"
          : "Open case";
    return `<li class="item need urgency-${n.urgency}" data-key="${escHtml(n.id)}"${lic}><a class="act" href="${escHtml(act)}">${label}</a></li>`;
  }
  return `<li class="item need urgency-${n.urgency}" ${prominent ? "data-manual" : "data-key"}="${escHtml(n.id)}"${lic}>${showUrgency ? `<span class="when cap">${URGENCY_WORDS[n.urgency]}</span>` : ""}<div class="what"><p>${S(n.sentence)}</p><p class="muted"><span class="since">${since}</span></p></div><a class="act${prominent ? " button" : ""}" href="${escHtml(act)}">${NEED_WORDS[n.kind]}</a></li>`;
}

function needTarget(n: NeedsYou, s?: LiveSnapshot): string {
  if (n.kind !== "sign_plan" || s === undefined) return n.href;
  const c = s.cases.find((item) => item.case_id === n.case_id);
  if (c === undefined || n.href !== caseHref(c, "#response")) return n.href;
  const id = c.response.state === "secure_ready" ? c.response.secure_plan_id : c.response.contain_plan_id;
  const p = planOf(s, id ?? null);
  return p?.execution.state === "drafted" ? planSignPath(p.plan_id) : n.href;
}

export function liveNeedRows(s: LiveSnapshot, now: number): string {
  return sortNeeds(s.needs_you)
    .map((n) => needRow(n, now, s))
    .join("");
}

const WHEN_SPAN = /<span class="when cap">(Now|Today|This week)<\/span>/;

/** Shared urgency-grouped Needs list (Now -> Today -> This week) consumed by both Home and /needs. */
export function renderGroupedNeeds(
  s: LiveSnapshot | null,
  now: number,
  setup: readonly string[] = [],
  foldDeferred = false,
  linked: ReadonlySet<string> = new Set(),
): { readonly html: string; readonly count: number } {
  const rows = sortNeeds(s?.needs_you ?? []);
  const order = Object.keys(URGENCY_ORDER) as NeedsYou["urgency"][];
  const notices = setup.map((row): [NeedsYou["urgency"], string] => [
    order.find((u) => URGENCY_WORDS[u] === WHEN_SPAN.exec(row)?.[1]) ?? "today",
    row.replace(WHEN_SPAN, ""),
  ]);
  const bucket = (u: NeedsYou["urgency"]) => {
    const own = rows
      .filter((n) => n.urgency === u)
      .map((n) => needRow(n, now, s ?? undefined, false, false, linked.has(n.id)));
    const added = notices.filter(([v]) => v === u).map(([, row]) => row);
    const items = u === "now" ? [...own, ...added] : [...added, ...own];
    return {
      n: items.length,
      html: items.length
        ? `<p class="cap">${URGENCY_WORDS[u]}</p><ol class="items shared-urgency">${items.join("")}</ol>`
        : "",
    };
  };
  const parts = order.map(bucket);
  const later = parts.slice(1).filter((p) => p.n > 0);
  const laterN = later.reduce((a, b) => a + b.n, 0);
  const html =
    foldDeferred && (parts[0]?.n ?? 0) > 0 && laterN > 0
      ? `${parts[0]?.html ?? ""}<details class="fold"><summary>Today and later (${laterN})</summary>${later.map((p) => p.html).join("")}</details>`
      : parts.map((p) => p.html).join("");
  return { html, count: rows.length + setup.length };
}

export function needsSection(
  s: LiveSnapshot | null,
  now: number,
  setup: readonly string[] = [],
  extra = "",
  linked?: ReadonlySet<string>,
): string {
  const { html: grouped, count } = renderGroupedNeeds(s, now, setup, true, linked);
  const unread = s === null ? '<p class="empty-line">Live cases have not been read.</p>' : "";
  return `<section class="now-sect needs" data-sect="needs" id="needs"${count === 0 && extra === "" && unread === "" ? " hidden" : ""}><h2>Needs you <span class="cnt" data-count="needs_you">${count}</span></h2>${grouped}${unread}${extra}<p class="more"><a href="/needs">All items needing you</a></p></section>`;
}

const HANDLED_WORDS: Readonly<Record<Handled["kind"], string>> = {
  investigating: "Investigating",
  hold_running: "Blocking",
  follow_armed: STATUS_WORDS.following,
  triage_cleared: "Triaged",
  proposal_drafted: "Drafted",
  plan_executed: "Executed",
  hunting: "Hunting",
};

// Handled reports work as facts ("matches 22 of 30 days of history"), never a verdict of safety (4.1 item 4; Principle
// 1).
const QUIET_CLAIM = /\b(safe|safely|benign|harmless|all clear|nothing to worry|legitimate|clean)\b/i;
const WITHHELD =
  "Its basis is not shown: it claimed safety, which Warden never claims. The case or the agent page has the record.";

function handledRow(h: Handled, now: number, lic = "", preview = false): string {
  const until = h.until === null ? "" : ` <span class="since">ends ${untilHtml(h.until, now)}</span>`;
  const claims = QUIET_CLAIM.test(sentenceText(h.basis)) || QUIET_CLAIM.test(sentenceText(h.sentence));
  const what = claims ? `${escHtml(HANDLED_WORDS[h.kind])}: one item.` : S(h.sentence);
  const basis = claims ? escHtml(WITHHELD) : S(h.basis);
  return `<li class="item handled kind-${h.kind}" data-key="${escHtml(h.id)}"${lic}><span class="when cap">${HANDLED_WORDS[h.kind]}</span><div class="what"><p>${what}${until}${preview ? " Preview, not in this release." : ""}</p>${basis === "" ? "" : whyHtml(`<p>${basis}</p>`)}</div></li>`;
}

// Work done by fixed code is "Fixed rules", never "automatic": no model chooses it and nothing acts without a signature.
export const JOB_WORDS: Readonly<Record<AgentActivity["job"], string>> = {
  code: "Fixed rules",
  triage: "Triage",
  investigate: "Investigating",
  hunt: "Hunting",
  harden: "Hardening",
  chat: "Chat",
  defend: "Response",
};
export const BY_CODE_TITLE = "Fixed code; no model chooses this";

export function activityRow(a: AgentActivity, s?: LiveSnapshot): string {
  // The agent role ("lead", "refuter") is detail: it rides in the label's title, not its text.
  const role =
    a.job === "code"
      ? ` title="${escHtml(BY_CODE_TITLE)}"`
      : a.role === null || a.role === a.job
        ? ""
        : ` title="${escHtml(`agent role: ${a.role}`)}"`;
  const lic = s === undefined ? "" : rowLicence(s, a.case_id);
  return `<li class="feed-item job-${a.job}" data-key="${escHtml(a.id)}"${lic}>${timeHtml(a.at)}<span class="job cap"${role}>${escHtml(JOB_WORDS[a.job])}${s?.label && a.job !== "code" && a.job !== "defend" ? " (preview, not in this release)" : ""}</span><div class="what"><p>${S(a.what)}</p><p class="muted">${S(a.why)}</p></div></li>`;
}

export function handledSection(s: LiveSnapshot, now: number, singles: SinglesTaken | null = null): string {
  // A single action an approver signed and Warden carried out counts as one handled row, beside the agents' work.
  const day = singles === null ? null : singlesDay(singles, now);
  const carried =
    day === null || day.n === 0
      ? ""
      : `<li class="item handled kind-plan_executed" data-key="h/singles"><span class="when cap">${HANDLED_WORDS.plan_executed}</span><div class="what"><p>${escHtml(DEFEND_PAGE_WORDS.handled_singles(day.n, day.complete))}</p></div></li>`;
  const partial =
    day !== null && !day.complete ? `<p class="muted">${escHtml(DEFEND_PAGE_WORDS.handled_partial)}</p>` : "";
  const rows = `${carried}${s.handled.map((h) => handledRow(h, now, rowLicence(s, h.case_id), !!s.label)).join("")}`;
  const working =
    rows === "" ? `<p class="empty-line">Nothing running right now.</p>` : `<ol class="items">${rows}</ol>`;
  // Each single action carried out counts once, as its row counts them.
  const count = s.handled.length + (carried === "" ? 0 : (day?.n ?? 0));
  return `<section class="now-sect handled" data-sect="handled" id="handled"><h2>Handled by Warden <span class="cnt" data-count="handled">${day !== null && !day.complete ? "at least " : ""}${count}</span></h2>${partial}${working}</section>`;
}

// The full scan is named by when it started, as Runs lists it, never when it finished.
function lastRunWords(board: DashboardInput | null): string {
  if (board === null) return "no full scan on record";
  const when = scanName(board);
  if (board.run.state === "DEGRADED" && onlyLateSteps(board.run.degraded_by))
    return `${when}, ${RUN_STATE_WORDS.COMPLETE}; a step ran past its time`;
  return `${when}, ${runStateWord(board.run.state) ?? "ended in a state this console does not know"}`;
}

/** The agents' jobs since the start of the snapshot's UTC day, by job, busiest first. */
export function jobsToday(s: LiveSnapshot): { job: AgentActivity["job"]; n: number }[] {
  const day = s.at.slice(0, 10);
  const by = new Map<AgentActivity["job"], number>();
  for (const a of s.activity) if (a.at.slice(0, 10) === day) by.set(a.job, (by.get(a.job) ?? 0) + 1);
  return [...by.entries()].map(([job, n]) => ({ job, n })).sort((a, b) => b.n - a.n || a.job.localeCompare(b.job));
}

/**
 * What Warden is doing now, on Runs: the full scan by its name, when the last AWS event arrived, the agents' jobs today
 * and their log. A rules-only installation shows the scan and the events alone.
 */
export function doingSection(s: LiveSnapshot, board: DashboardInput | null, now: number, installed = false): string {
  const ev = s.now.last_event_at;
  const evT = ev === null ? Number.NaN : Date.parse(ev);
  // The client writes "N ago" into the element itself, so nothing follows it.
  const lane = Number.isFinite(evT)
    ? `last one <b data-ago="${escHtml(new Date(evT).toISOString())}">${escHtml(spanWords(now - evT))} ago</b>`
    : "none received yet";
  const jobs = jobsToday(s);
  const jobWords =
    jobs.length === 0 ? "none yet today" : jobs.map((j) => `${JOB_WORDS[j.job].toLowerCase()} ${j.n}`).join(", ");
  const jobsRow = installed ? "" : `<div><dt>Agent jobs today</dt><dd>${escHtml(jobWords)}</dd></div>`;
  const facts = `<dl class="doing"><div><dt>Full scan</dt><dd><a href="/runs">${escHtml(lastRunWords(board))}</a></dd></div><div><dt>AWS events</dt><dd>${lane}</dd></div>${jobsRow}</dl>`;
  const feed = installed ? "" : feedSection(s);
  const log = feed.slice(feed.indexOf("</h2>") + "</h2>".length, feed.lastIndexOf("</section>"));
  return `<section class="now-sect feed-sect" data-sect="feed" id="feed"><h2>What Warden is doing now</h2>${facts}${log}</section>`;
}

export function feedSection(s: LiveSnapshot, feed = FEED_ON_NOW): string {
  const acts = s.activity
    .slice(0, feed)
    .map((a) => activityRow(a, s))
    .join("");
  const log =
    acts === ""
      ? `<p class="empty-line">No agent activity yet today.</p>`
      : `<ol class="feed" aria-live="polite">${acts}</ol>`;
  const all =
    s.activity.length > feed
      ? `<p class="more"><a href="/agents">Everything the agent did (${s.activity.length})</a></p>`
      : "";
  return `<section class="now-sect feed-sect" data-sect="feed" id="feed"><h2>What the agent is doing <span class="beat-word">Live</span>${modelPreview(s.label)}</h2>${log}${all}</section>`;
}

interface RuleGroup {
  rule: string;
  title: string;
  worst: string;
  n: number;
  // Open findings per severity, so a group that holds more than one says how many of each.
  by: Record<string, number>;
}

const SEV_RANK: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const RULE = /^V-[0-9]{3}[a-z]?$/;

// What the rule as a whole checks, in its plain label (check-copy.ts, keyed by the catalogue title), read once: a group
// holds every check of its rule, so one check's title would name only some of its rows.
let ruleNames: ReadonlyMap<string, string> | null = null;
function ruleName(rule: string, fallback: string): string {
  if (ruleNames === null) {
    try {
      ruleNames = new Map(
        loadCatalog().rules.flatMap((r) => {
          const label = CHECK_COPY[`${r.id}::${r.title}`]?.label;
          return label === undefined ? [] : [[r.id, `${label[0]?.toUpperCase() ?? ""}${label.slice(1)}`] as const];
        }),
      );
    } catch {
      ruleNames = new Map();
    }
  }
  return ruleNames.get(rule) ?? fallback;
}

export function ruleGroups(board: DashboardInput): RuleGroup[] {
  const by = new Map<string, RuleGroup>();
  for (const f of board.findings) {
    if (!isOpen(f)) continue;
    const g = by.get(f.rule_id);
    if (g === undefined) {
      by.set(f.rule_id, {
        rule: f.rule_id,
        title: ruleName(f.rule_id, f.title),
        worst: f.severity,
        n: 1,
        by: { [f.severity]: 1 },
      });
    } else {
      g.n += 1;
      g.by[f.severity] = (g.by[f.severity] ?? 0) + 1;
      if ((SEV_RANK[f.severity] ?? 5) < (SEV_RANK[g.worst] ?? 5)) g.worst = f.severity;
    }
  }
  return [...by.values()].sort((a, b) => (SEV_RANK[a.worst] ?? 5) - (SEV_RANK[b.worst] ?? 5) || b.n - a.n);
}

/** A group's per-severity breakdown, worst first, summing to the row total. */
function groupCount(g: RuleGroup): string {
  const lbl: Record<string, string> = { critical: "Crit", high: "High", medium: "Med", low: "Low", info: "Info" };
  return Object.keys(g.by)
    .sort((a, b) => (SEV_RANK[a] ?? 5) - (SEV_RANK[b] ?? 5))
    .map((s) => `${fmtInt(g.by[s] ?? 0)} ${lbl[s] ?? s}`)
    .join(" · ");
}

function trendSvg(board: DashboardInput): string {
  const runs = board.history.runs.slice(-30);
  if (runs.length < 2) return "";
  const open = runs.map((r) => runOpenOf(r, board));
  const v = open.map((o) => o.critical + o.high);
  const max = Math.max(1, ...v);
  const w = 6;
  const bars = runs
    .map((_r, i) => {
      const o = open[i] ?? { critical: 0, high: 0 };
      const h = Math.max(1, Math.round(((o.critical + o.high) / max) * 28));
      const crit = Math.round((o.critical / max) * 28);
      return `<rect class="bar-high" x="${i * w}" y="${30 - h}" width="${w - 2}" height="${h - crit}"/>${crit > 0 ? `<rect class="bar-critical" x="${i * w}" y="${30 - crit}" width="${w - 2}" height="${crit}"/>` : ""}`;
    })
    .join("");
  const first = v[0] ?? 0;
  const last = v[v.length - 1] ?? 0;
  const dir = last > first ? `up from ${first}` : last < first ? `down from ${first}` : "unchanged";
  return `<figure class="trend"><svg class="chart" viewBox="0 0 ${runs.length * w} 30" width="${runs.length * w}" height="30" role="img" aria-label="${escHtml(`Critical and high open over the last ${runs.length} runs: ${last}, ${dir}`)}">${bars}</svg><figcaption>${escHtml(`${last} critical and high open, ${dir} over ${runs.length} runs`)}</figcaption></figure>`;
}

export function boardGroups(board: DashboardInput | null, notice: string, limit = 5): string {
  if (board === null) return `<p class="empty-line">No full scan has written its results yet.</p>`;
  const counted = scanCountsOf(board);
  const crit = counted.wardenBy.critical;
  const high = counted.wardenBy.high;
  const groups = ruleGroups(board).slice(0, limit);
  const rows = groups
    .map((g) => {
      const href = RULE.test(g.rule) ? `/findings?rule=${g.rule}` : "/findings";
      return `<li class="group-row">${severityBadge(g.worst)}<a href="${href}">${escHtml(g.title)}</a><span class="cnt">${escHtml(groupCount(g))}</span></li>`;
    })
    .join("");
  const by = counted.wardenBy;
  return `<div class="board-groups">${notice}<p class="counts"><b>${counted.open - counted.provider}</b> open from the full scan of ${escHtml(atWords(board.run.started))}: <b>${crit}</b> critical, <b>${high}</b> high, <b>${by.medium}</b> medium, <b>${by.low}</b> low, <b>${by.info}</b> info, grouped by rule.</p>${providerApartHtml(board)}<ol class="groups">${rows}</ol><p class="more"><a href="/findings">Show every row</a></p>${trendSvg(board)}</div>`;
}

interface ProblemTie {
  resourceText: string;
  resourceHtml: string;
  accountText: string;
  accountHtml: string;
  scopeText: string;
  scopeHtml: string;
  fid: string;
}

function problemTieOf(
  finding: DashboardInput["findings"][number],
  repeats: readonly DashboardInput["findings"][number][],
): ProblemTie {
  const first = finding.resources[0];
  const rawName = first?.name?.trim() ?? "";
  const safeName = rawName !== "" && markerReason(rawName) === undefined ? safeResourceName(rawName, first?.type) : "";
  const resourceText = safeName !== "" && safeName === rawName ? resourceNameWords(safeName) : "";
  const resourceHtml = resourceText === "" ? "" : S([estate(resourceText)]);
  const acct = projectAccount(finding);
  const accountText = acct.alias === undefined ? acct.id : `${acct.alias} ${acct.id}`;
  const accountHtml = accountCell(acct);
  const scopeText =
    repeats.length > 0
      ? [
          ...new Set(
            [finding, ...repeats]
              .map((f) => projectScope(f).region)
              .filter((r): r is string => r !== null && r.length > 0),
          ),
        ]
          .sort()
          .join(", ")
      : (() => {
          const { region, cluster } = projectScope(finding);
          const parts = [region === "global" ? "account-wide" : region, cluster].filter(
            (part): part is string => part !== null && part.length > 0,
          );
          return parts.length === 0 ? "account-wide" : parts.join(" / ");
        })();
  return {
    resourceText,
    resourceHtml,
    accountText,
    accountHtml,
    scopeText,
    scopeHtml: escHtml(scopeText),
    fid: finding.fid,
  };
}

function problemTieHtml(self: ProblemTie, peers: readonly ProblemTie[]): string {
  const distinct = (pick: (p: ProblemTie) => string) => new Set(peers.map(pick)).size > 1;
  const keyOf = (p: ProblemTie) => {
    const parts: string[] = [];
    if (distinct((x) => x.resourceText) && p.resourceText !== "") parts.push(p.resourceText);
    if (distinct((x) => x.accountText)) parts.push(p.accountText);
    if (distinct((x) => x.scopeText)) parts.push(p.scopeText);
    return parts.join(" · ");
  };
  const parts: string[] = [];
  if (distinct((x) => x.resourceText) && self.resourceHtml !== "") parts.push(self.resourceHtml);
  if (distinct((x) => x.accountText)) parts.push(self.accountHtml);
  if (distinct((x) => x.scopeText)) parts.push(self.scopeHtml);
  const mine = keyOf(self);
  if (parts.length === 0 || peers.filter((p) => keyOf(p) === mine).length > 1) {
    parts.push(escHtml(refWords(self.fid)));
  }
  return parts.join(" · ");
}

interface RiskItem {
  severity: string;
  html: string;
  text: string;
  problem?: ProblemTie;
  // What tells this line from another that reads the same: the ranked resource and rank, or what separates the finding.
  tie: (peers: readonly RiskItem[]) => string;
}

/** The risks Home lists, in its order: the agent's ranked stories when there are any, else the open problems. */
function riskItems(s: Pick<LiveSnapshot, "posture"> | null, board: DashboardInput | null): RiskItem[] {
  const stories = s === null ? [] : wardenStories(rankedStories(s), board);
  if (stories.length > 0) {
    return stories.map((story) => ({
      severity: story.severity.word,
      html: `<a href="/posture#${escHtml(story.story_id.replace("/", "-"))}">${S(story.sentence)}</a>`,
      text: sentenceText(story.sentence),
      tie: () => {
        const resource = story.why.find((part) => typeof part !== "string");
        return `${resource === undefined ? "" : `${S([resource])} · `}${escHtml(RANK_WORDS.home_rank(story.rank))}`;
      },
    }));
  }
  return openProblems((board?.findings ?? []).filter(ownFinding)).flatMap(([finding, ...repeats]) => {
    if (finding === undefined) return [];
    const href = findingPath(finding.fid) ?? "/findings";
    const scope = repeats.length === 0 ? "" : ` · ${repeats.length + 1} regions`;
    const problem = problemTieOf(finding, repeats);
    return [
      {
        severity: finding.severity,
        html: `<a href="${escHtml(href)}">${escHtml(finding.title)}</a>${scope}`,
        text: finding.title,
        problem,
        tie: (peers) =>
          problemTieHtml(
            problem,
            peers.flatMap((peer) => (peer.problem === undefined ? [] : [peer.problem])),
          ),
      },
    ];
  });
}

/** How many critical problems are open, and the first, as Top risks lists them. */
export function criticalOf(s: Pick<LiveSnapshot, "posture"> | null, board: DashboardInput | null) {
  const critical = riskItems(s, board).filter((r) => r.severity === "critical");
  return { count: critical.length, first: critical[0]?.text ?? null };
}

/**
 * Home's one sentence on a day with no attack: quiet only when nothing needs the person and no critical problem is
 * open. The rail's chip on Home follows the same verdict (routes/now.ts railQuiet), so the two never disagree.
 */
export function homeVerdict(
  needs: number,
  critical: { count: number; first: string | null },
  watchAttention = false,
): { quiet: boolean; sentence: string } {
  if (needs > 0) return { quiet: false, sentence: needs === 1 ? "1 thing needs you." : `${needs} things need you.` };
  if (critical.count > 0) {
    const what = critical.count === 1 ? "1 critical problem." : `${critical.count} critical problems.`;
    const first = critical.first === null ? "" : ` Start with: ${critical.first.replace(/[.!?]+$/, "")}.`;
    return { quiet: false, sentence: `${what}${first}` };
  }
  return watchAttention
    ? { quiet: false, sentence: "Watch needs attention." }
    : { quiet: true, sentence: "All quiet." };
}

export function topRisks(
  s: Pick<LiveSnapshot, "posture"> | null,
  board: DashboardInput | null = null,
  active = false,
): string {
  const allItems = riskItems(s, board);
  const items = allItems.slice(0, Math.max(3, Math.min(10, allItems.filter((r) => r.severity === "critical").length)));
  const ranked = s !== null && rankedStories(s).some((story) => story.severity.word !== "info");
  const rows = items.map((r) => {
    const peers = items.filter((other) => other.text === r.text);
    const tied = peers.length > 1;
    return `<li>${severityBadge(r.severity as Parameters<typeof severityBadge>[0])}<span>${r.html}${tied ? ` <span class="muted">· ${r.tie(peers)}</span>` : ""}</span></li>`;
  });
  const list = rows.length === 0 ? "" : `<ol class="home-risks">${rows.join("")}</ol>`;
  // The list and the open count on Findings count different things: said beside the list, not left to be compared.
  const scope =
    rows.length === 0 ? "" : `<p class="muted">${escHtml(ranked ? RANK_WORDS.home_ranked : RANK_WORDS.home_board)}</p>`;
  const links = `${list}${scope}<p class="more"><a href="/posture">All risks</a></p>`;
  const content = active
    ? `<details class="fold"${attackLicence("active_attack")}><summary>${NOW_ATTACK_WORDS.over} · Top risks</summary>${links}</details>`
    : `<h2>Top risks</h2>${links}`;
  return `<section class="now-sect" data-sect="proactive" id="proactive"${rows.length === 0 && !active ? " hidden" : ""}>${content}</section>`;
}

export { featureRow, featureSection, featureTable } from "./now-features.js";

export interface LivePageInput {
  readonly checkLine?: string;
  readonly checkGrade?: Exclude<HealthState, typeof STATUS_WORDS.ok> | null;
  readonly pagerOnly?: boolean;
  readonly defendAttention?: boolean;
  page: LivePage;
  /** When the newest change check started, as Runs lists it; absent when none was read. */
  newestCheck?: string;
  /** The single actions an approver signed that took effect, from Defend's record; null or absent when not read. */
  singles?: SinglesTaken | null;
  /** The single actions in force, from Defend's own read. */
  held?: readonly SingleHeld[];
  contested?: readonly string[];
  snapshot: LiveSnapshot | null;
  board: DashboardInput | null;
  boardUnread?: true;
  adoptedPacks?: readonly string[] | null;
  changeBoard?: DashboardInput;
  boardNotice: string;
  hourly?: HourlyRead | null;
  facts?: PostureFacts;
  accountReads?: AccountReads | null;
  /** An open GuardDuty finding of high or critical severity in the board's own full scan. */
  openSevereGuardDuty?: boolean;
  findings?: ScannedFindings;
  readerCycle?: { oldest_age_s: number; ended: string } | null;
  /** Each Region's live-event forwarding, as its records say; absent where the page does not read them. */
  routes?: RouteRead;
  /** Accounts whose role assumption was denied in the last recorded full scan. */
  deniedAccounts?: readonly [number, number];
  now: Date;
  // A source is wired but its snapshot could not be read (live-read.ts): the words say so, never "not running".
  unread?: boolean;
  // While the first scan is awaited: when the next scheduled scan starts, in the words freshness.ts gives it.
  schedule?: string;
  // What the console knows about the watch itself (now.ts): the tick, the last complete read, the dead-man alarm.
  // Absent, the snapshot's own last full read is judged with no tick (a test, or a caller with no config).
  watch?: WatchFacts;
  // With no snapshot: Not watching from the scheduled run's facts alone, or null while the run reads on time.
  notWatching?: ComputedNow | null;
  inventory?: InstallInventory["totals"] | null;
  setupOpen?: boolean;
  // With no snapshot, before the first full scan has run: what the companion pages say in place of the no-record words
  // (first-scan.ts firstScanWaitWords). Now's band says it itself.
  waitWords?: string;
  // With no snapshot: the agents' state from the newest full scan's agents record (model/live-state.ts).
  agents?: AgentsStatus | null;
  installedAi?: string;
  delivery?: AlertDelivery;
  /** The advisory fetch brings no current list (model/advisory-fetch.ts): known-flaw matching is off. */
  feedFailing?: boolean;
  /** Health's verdict as the rail's pill reads it; null or absent before any verdict. */
  health?: HealthState | null;
  /** The first check that verdict counts, so Home's notice opens that check's own row. */
  healthCheck?: string;
}

function nowOf(input: LivePageInput): number {
  const at = input.snapshot === null ? null : ms(input.snapshot.at);
  return at ?? input.now.getTime();
}

const HEALTH_NOTICE: Readonly<Record<HealthState, string>> = {
  [STATUS_WORDS.ok]: "",
  [STATUS_WORDS.look]: "A Health check needs a look.",
  [STATUS_WORDS.failing]: "A Health check is failing.",
  [STATUS_WORDS.unknown]: "Warden cannot tell its own health. The health read failed. Check Install.",
};

/**
 * What needs a person on Home beyond the live record's rows: setup, accounts a scan was refused, alerts not delivered,
 * the advisory download failing, Health. Each is one line under Needs you, never in a fold.
 */
function homeNotice(
  id: string,
  words: string,
  href: string,
  action: string,
  timing: "Now" | "Today" = "Today",
  dated = "",
  attributes = "",
): string {
  const urgency = timing === "Now" ? "now" : "today";
  return `<li class="item need urgency-${urgency}" data-key="${id}"${attributes}><span class="when cap">${timing}</span><div class="what"><p>${escHtml(words)}</p>${dated}</div><a class="act" href="${escHtml(href)}">${escHtml(action)}</a></li>`;
}

function homePager(d: AlertDelivery): string {
  const evidence = pagerEvidence(d);
  const dated =
    evidence === null
      ? ""
      : `<p class="muted">${escHtml(evidence.label)}: <time datetime="${escHtml(evidence.at)}">${escHtml(isoDateTimeWords(evidence.at))}</time></p>`;
  const scanAt = d.current?.pager === "unread" ? d.scan?.at : undefined;
  const earlier =
    scanAt === undefined || scanAt === evidence?.at
      ? ""
      : `<p class="muted">Pager reading from the last full scan: <time datetime="${escHtml(scanAt)}">${escHtml(isoDateTimeWords(scanAt))}</time></p>`;
  const test = d.kind === "test_needed";
  return homeNotice(
    "pager",
    d.status,
    test ? PAGER_TEST_RUNBOOK : "/settings#alerts",
    test ? "Read Pager test steps" : "Open alert settings",
    "Today",
    `<p>${escHtml(d.kind === "none" ? d.todo : d.sentence)}</p>${dated}${earlier}${d.nextScan === undefined ? "" : `<p class="muted">Next scheduled scan starts ${escHtml(d.nextScan)}.</p>`}`,
    ` data-delivery="${d.kind}"`,
  );
}

export type NoticeFacts = Pick<
  LivePageInput,
  | "checkLine"
  | "checkGrade"
  | "pagerOnly"
  | "deniedAccounts"
  | "delivery"
  | "feedFailing"
  | "health"
  | "healthCheck"
  | "setupOpen"
  | "contested"
>;

/** Home's notices; the Needs you page lists the same ones, so its full list never has fewer than Home's. */
export function homeNotices(input: NoticeFacts): string[] {
  const accounts = input.deniedAccounts;
  const unread = input.health === STATUS_WORDS.unknown;
  const healthLink = healthHref(input.pagerOnly ? undefined : input.healthCheck);
  const health =
    input.pagerOnly && unread
      ? HEALTH_NOTICE[STATUS_WORDS.unknown]
      : input.checkLine || (input.health == null ? "" : HEALTH_NOTICE[input.health]);
  return [
    ...(input.setupOpen === true ? [homeNotice("setup", "Setup is still open.", "/install", "Continue setup")] : []),
    ...(accounts === undefined
      ? []
      : [
          homeNotice(
            "account-coverage",
            `The last full scan was denied access to ${accounts[0]} of ${accounts[1]} accounts.`,
            "/settings#w-accounts",
            "Review account coverage",
            "Today",
            "",
            " data-account-coverage",
          ),
        ]),
    ...(input.delivery === undefined || confirmedPager(input.delivery) ? [] : [homePager(input.delivery)]),
    ...(input.feedFailing === true
      ? [homeNotice("advisory-feed", NOW_FEED_WORDS.failing, "/settings#w-knowledge", "Review advisory source", "Now")]
      : []),
    ...(health === "" || (input.pagerOnly && !unread)
      ? []
      : [homeNotice("health", health, healthLink, "Review Health checks", "Now")]),
    ...(input.contested ?? []).map(
      (row) =>
        `<li class="item need urgency-today"><span class="when cap">Today</span><div class="what">${row}</div></li>`,
    ),
  ];
}

/** The row on Install of the first check Health counts; its Needs list when no check is named. */
export function healthHref(check: string | undefined): string {
  return checkAnchorHref(check, "/install#needs");
}

function watchNeedsAttention(n: ComputedNow): boolean {
  return n.paging.length > 0 || n.changeCheck !== undefined || n.attention.length > 0;
}

/** A short list of Regions: the first three, then how many more. */
function regionList(regions: readonly string[]): string {
  return regions.length <= 3
    ? regions.join(", ")
    : `${regions.slice(0, 3).join(", ")} ${HOME_GAP_WORDS.more(regions.length - 3)}`;
}

function homeScanCoverage(input: LivePageInput): string {
  const board = input.board;
  const routes = input.routes;
  const routeParts: string[] = [];
  if (routes?.kind === "unread") {
    routeParts.push(escHtml(HOME_GAP_WORDS.route_unread));
  } else if (routes?.kind === "read") {
    if (routes.since !== null && routes.failed.length > 0) {
      routeParts.push(
        escHtml(HOME_GAP_WORDS.route_failed(regionList(routes.failed), dateTimeWords(Date.parse(routes.since)))),
      );
    }
    if (routes.absent && routes.absent.length > 0) {
      routeParts.push(
        commandWords(
          HOME_GAP_WORDS.route_absent(regionList(routes.absent), REGION_REPAIR_COMMAND),
          REGION_REPAIR_COMMAND,
          OPERATOR_SESSION,
        ),
      );
    }
    if (routes.unread && routes.unread.length > 0) {
      routeParts.push(escHtml(HOME_GAP_WORDS.route_region_unread(regionList(routes.unread))));
    }
  }
  const parts = [...routeParts];
  const cycle = input.readerCycle;
  if (cycle === null) parts.push(escHtml(readerDelayFailure(HOME_GAP_WORDS.lane_unread)));
  else if (cycle !== undefined) {
    const ended = Date.parse(cycle.ended);
    const age = input.now.getTime() - ended;
    const overdue = age > LANE_BACKLOG_S * 1000;
    if (age >= 0 && (overdue || cycle.oldest_age_s > LANE_BACKLOG_S))
      parts.push(
        `<a href="/install#health-detail">${escHtml(HOME_GAP_WORDS.lane_lag(cycle.oldest_age_s, dateTimeWords(ended), overdue))}</a>.`,
      );
  }
  if (scanFinished(board)) {
    const events = eventHistoryReadOf(board);
    const run = `/runs/${encodeURIComponent(board.run.run_id)}`;
    const scan = HOME_GAP_WORDS.full_scan(scanName(board));
    if (events.unread > 0) {
      parts.unshift(
        `${escHtml(HOME_GAP_WORDS.events(events.unread, events.places, regionList(events.regions)))} ${escHtml(scan)}. <a href="${run}">${escHtml(HOME_GAP_WORDS.events_next)}</a>.`,
      );
    }
    if (input.openSevereGuardDuty === true) {
      parts.push(`<a href="/findings?rule=V-019">${escHtml(HOME_GAP_WORDS.guard_duty(scanName(board)))}</a>.`);
    }
  }
  return parts.length === 0 ? "" : `<p class="notice">${parts.join(" ")}</p>`;
}

function homeWatchingVerdict(input: LivePageInput, s: LiveSnapshot, n: ComputedNow, notices: readonly string[]) {
  const board = input.board;
  const denied =
    board !== null &&
    board.run.state !== "FAILED" &&
    accountDenials(input.accountReads?.rows, board.coverage.receipts).size > 0;
  return homeVerdict(
    needsShown(s).length + notices.length,
    criticalOf(s, input.board === null ? null : observedFindingsOf(input.board, input.hourly ?? null).board),
    watchNeedsAttention(n) ||
      input.boardNotice !== "" ||
      denied ||
      input.defendAttention === true ||
      homeScanCoverage(input) !== "",
  );
}

/**
 * Whether Home says quiet, for the rail's chip on the same page. Only a live record in the watching state, past the
 * first scan, can be quiet; the sentence is homeVerdict's.
 */
export function homeRailQuiet(input: LivePageInput): boolean {
  const s = input.snapshot;
  if (s === null || input.health === STATUS_WORDS.unknown) return false;
  const n = computeNow(s, input.watch ?? snapshotWatch(s, nowOf(input)));
  if (n.state !== "watching") return false;
  if (scanFinished(input.board) && scanCountsOf(input.board).first) return false;
  return homeWatchingVerdict(input, s, n, homeNotices(input)).quiet;
}

function changeCheckCoverageHtml(board: DashboardInput): string {
  const { tried, made } = scanReadOf(board);
  if (tried === 0) return "";
  const started = dateTimeWords(Date.parse(board.run.started));
  const ended = dateTimeWords(Date.parse(board.run.finished));
  return `<p>${escHtml(HOME_GAP_WORDS.change_check(ended, started))} <a href="/runs/${encodeURIComponent(board.run.run_id)}">${escHtml(HOME_GAP_WORDS.change_reads(made, tried))}</a></p>`;
}

function scanHasGaps(input: LivePageInput, board: DashboardInput, watchAttention: boolean): boolean {
  return (
    homeScanCoverage(input) !== "" ||
    watchAttention ||
    input.deniedAccounts !== undefined ||
    accountDenials(input.accountReads?.rows, board.coverage.receipts).size > 0 ||
    board.run.state !== "COMPLETE" ||
    !completenessOf(board, { accountReads: input.accountReads ?? null }).whole
  );
}

export function liveSections(input: LivePageInput): string {
  const s = input.snapshot;
  const now = nowOf(input);
  const notices = homeNotices(input);
  const current =
    input.page === "now" && input.board !== null
      ? observedFindingsOf(input.board, input.hourly ?? null).board
      : input.board;
  if (input.page === "agents" && input.installedAi !== undefined) {
    const fallback = input.snapshot?.agents_view ? agentsDetailHtml(input.snapshot) : "";
    return `<section class="now-sect" data-sect="agents" id="agents"><h1>${escHtml(INSTALLED_AI_HEADING)}</h1>${input.installedAi}${fallback}</section>`;
  }
  const ai = input.installedAi ?? "";
  const change = input.changeBoard;
  const changeCoverage =
    change === undefined || (input.board !== null && change.run.finished <= input.board.run.finished)
      ? ""
      : changeCheckCoverageHtml(change);
  const packGap = input.page === "now" ? homePackSection(input.board, input.adoptedPacks) : "";
  if (s === null) {
    const words = escHtml(
      input.unread === true
        ? UNREAD_WORDS
        : (input.waitWords ?? recordSentence(missingRecordState(false, scanFinishedWords(input.board ?? null))) ?? ""),
    );
    switch (input.page) {
      case "now": {
        const board = input.board;
        const coverage = homeScanCoverage(input);
        const paging = input.watch === undefined ? "" : pagingHtml({ paging: pagingLines(input.watch) });
        const lead =
          input.unread !== true && input.notWatching == null && scanFinished(board)
            ? scanDoneSection(board, scanCountsOf(board).first, coverage, scanHasGaps(input, board, paging !== ""))
            : notRunningSection(
                input.unread,
                input.notWatching,
                now,
                input.schedule,
                scanFinishedWords(board),
                null,
                input.boardUnread,
              ) + coverage;
        const waiting = board === null && input.notWatching?.waiting !== undefined;
        return (
          lead +
          paging +
          needsSection(null, now, notices, input.boardNotice) +
          pagerContext(input) +
          (waiting ? "" : topRisks(null, current)) +
          packGap
        );
      }
      case "posture": {
        const record =
          input.boardUnread && !input.unread && !input.waitWords ? "" : `<p class="empty-line">${words}</p>`;
        return `<section class="now-sect" data-sect="vulns" id="vulns"><h1>Risks</h1>${postureFactsBand(input.facts)}${record}${ruleSummary(input, changeCoverage)}${input.installedAi ?? riskAISection()}</section>`;
      }
      case "agents":
        // Status first: what the agents are and what they are doing, then why the record below is not there yet.
        return `<section class="now-sect" data-sect="off" id="off"><h1>Agents</h1><p class="lede">${escHtml(AI_AGENTS_DEFINITION)}</p>${input.agents === undefined || input.agents === null ? "" : agentsStatusLine(input.agents)}<p class="empty-line muted">${words}</p></section>`;
      default:
        return `<section class="now-sect" data-sect="off" id="off"><h1>${PAGE_TITLES[input.page]}</h1><p class="empty-line">${words}</p></section>`;
    }
  }
  switch (input.page) {
    case "now": {
      const n = computeNow(s, input.watch ?? snapshotWatch(s, now));
      const leadCases = new Map(n.bands.slice(0, MAX_BANDS).map(({ lead }) => [lead.case_id, lead]));
      const rows = needsShown(s);
      const tasks = rows.filter(
        (row) => row.kind === "keeper_task" && row.case_id !== null && leadCases.has(row.case_id),
      );
      const linked = new Set<string>();
      for (const id of leadCases.keys()) {
        for (const task of tasks.filter((t) => t.case_id === id).slice(0, MAX_TASKS)) linked.add(task.id);
        for (const row of rows)
          if (row.case_id === id && (row.kind === "sign_plan" || row.kind === "look_at_case")) linked.add(row.id);
      }
      const first = scanFinished(input.board) && scanCountsOf(input.board).first;
      const state =
        first && n.state === "watching" && input.board !== null
          ? // A paging alarm and a late change check are named in every state, the first scan's included.
            scanDoneSection(
              input.board,
              true,
              `${homeScanCoverage(input)}${changeCheckHtml(n)}${pagingHtml(n)}`,
              scanHasGaps(input, input.board, watchNeedsAttention(n)),
            )
          : stateSection(
              s,
              now,
              input.watch,
              input.board?.run.finished ?? null,
              n,
              input.board,
              input.newestCheck ?? null,
              input.held ?? [],
              input.accountReads,
              homeWatchingVerdict(input, s, n, notices),
              homeScanCoverage(input),
              tasks,
            );
      const firstRanked =
        s.risk_ranking?.started_at === input.board?.run.started ? rankedStories(s)[0]?.finding_ids[0] : undefined;
      const rankedOnBoard = firstRanked !== undefined && input.board?.findings.some((f) => f.fid === firstRanked);
      return (
        state +
        needsSection({ ...s, needs_you: rows }, now, notices, input.boardNotice, linked) +
        pagerContext(input) +
        topRisks(first && !rankedOnBoard ? null : s, current, n.active > 0) +
        packGap
      );
    }
    case "cases":
      return casesSection(s, now, input.held ?? []);
    case "posture":
      return `<section class="now-sect" data-sect="posture" id="posture"><h1>Risks</h1>${postureSection(s, input.installedAi, input.facts, input.board)}${ruleSummary(input, changeCoverage)}</section>`;
    case "footprint":
      return `${footprintSection(s, false, input.inventory?.usd_month_fixed ?? null, input.installedAi !== undefined)}${ai}${featureSection(s, true, input.board, input.installedAi !== undefined, input.findings, undefined, input.adoptedPacks)}`;
    case "agents":
      return agentsSection(s, now, input.singles ?? null);
  }
}

/** Risks' rule summary, first under the title and in one order whether or not a live record was read. */
function ruleSummary(input: LivePageInput, changeCoverage: string): string {
  // The board warning already explains why the full scan is unavailable. Keep independent change checks.
  if (input.boardUnread) return changeCoverage;
  return `<h2>By rule, from the last full scan</h2>${boardGroups(input.board, input.boardNotice, 50)}${changeCoverage}`;
}

export const PAGE_TITLES: Readonly<Record<LivePage, string>> = {
  now: "Home",
  cases: "Cases",
  posture: "Risks",
  footprint: "Footprint",
  agents: "Agents",
};

const STATUS_ORDER: Readonly<Record<Case["status"], number>> = {
  active_attack: 0,
  suspected: 1,
  contained: 2,
  closed: 3,
};

export function casesSection(s: LiveSnapshot, now: number, held: readonly SingleHeld[] = []): string {
  const rows = [...s.cases]
    .sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status] || caseOrder(a, b))
    .map((c) => {
      const k = caseContained(c, singlesFrom(held, c.findings));
      const r = responseLine(s, c, now);
      return `<li class="case-row status-${c.status}" data-key="${escHtml(c.case_id)}"><p class="band-top"><span class="band-word">${CASE_STATUS_WORDS[c.status]}</span><span>opened ${escHtml(atWords(c.opened_at))}; last activity ${agoHtml(c.updated_at, now)}</span></p><h2 class="card-head"><a href="${caseHref(c)}">${S(caseHeadline(c))}</a></h2>${severityHtml(c.severity)}<dl class="band-grid"><div><dt>Contained</dt><dd>${k.held} of ${k.total}</dd></div><div><dt>Can reach</dt><dd>${reachHtml(c)}</dd></div><div><dt>Response</dt><dd>${r.words}${r.steps}</dd></div></dl></li>`;
    })
    .join("");
  const body =
    rows === ""
      ? `<p class="empty-line">No case is open. Cases appear here when the run or the live-event reader opens one.</p>`
      : `<ol class="cases">${rows}</ol>`;
  return `<section class="now-sect" data-sect="cases" id="cases"><h1>Cases</h1><p class="lede">Active cases first, then suspected, contained and closed. Each case is one origin and everything it made.</p>${body}</section>`;
}

const PLACE_WORDS = {
  hub: "Warden account",
  cluster: "Your cluster",
  member: "Each member account",
  edge: "Console endpoint",
  bedrock: "Bedrock models",
  defend: "Defend",
} as const;

export function footprintSection(
  s: LiveSnapshot,
  inside = false,
  inventory: number | null = null,
  installed = false,
): string {
  const f = s.footprint;
  const m = f.models;
  const signed = f.price_source === SIGNED_LANE_SPEND_UNAVAILABLE;
  const c = homeCosts({
    inventory: inventory === null ? null : { usd_month_fixed: inventory },
    footprint: f,
    installed: installed || signed,
  });
  const lines = [...f.lines]
    .map(
      (l) =>
        `<tr><td><b>${escHtml(l.item)}</b><p class="muted">${escHtml(l.why)}</p></td><td>${escHtml(PLACE_WORDS[l.place])}</td><td class="num">${l.usd_month === null ? "usage" : escHtml(money(l.usd_month))}</td><td class="muted">${escHtml(l.basis)}</td></tr>`,
    )
    .join("");
  const head = inside ? "<h3>Running costs</h3>" : "<h1>Footprint</h1>";
  const estimate = installed || signed || s.label ? (c.fixed?.usd ?? null) : c.total;
  const total =
    estimate === null
      ? `<p class="money"><span>No estimate yet</span></p>`
      : `<p class="money" data-tour="cost"><b>${escHtml(money(estimate))}</b><span> a month, estimated</span></p>`;
  const fixed = c.fixed === null ? "" : `<p class="muted">${escHtml(fixedWords(c.fixed))}</p>`;
  const month = c.month === null ? "" : `<p class="muted">${escHtml(monthWords(c.month))}${modelPreview(s.label)}</p>`;
  return `<section class="now-sect" data-sect="footprint" id="${inside ? "footprint-live" : "footprint"}">${head}<p class="lede">Everything Warden runs in your accounts, what it is for, and what it costs at list price.</p>
<div class="cost-head">${total}${fixed}${month}${installed || signed ? "" : `<p class="muted">${escHtml(spendWords(m))}${modelPreview(s.label)}</p>`}</div>
<div class="scroll"><table class="cost-lines full"><thead><tr><th>What</th><th>Where</th><th class="num">A month</th><th>Basis</th></tr></thead><tbody>${lines}</tbody></table></div>
${installed ? "" : discloseSentences(`${f.usage_note} ${f.price_source}.`, "Pricing assumptions", { className: "muted" })}</section>`;
}

export function agentsSection(s: LiveSnapshot, now: number, singles: SinglesTaken | null = null): string {
  const a = s.agent;
  const spend = Math.round((a.today_usd / Math.max(0.01, a.ceiling_day_usd)) * 100);
  return `<section class="now-sect" data-sect="agents" id="agents"><h1>Agents</h1><p class="lede">${escHtml(AI_AGENTS_DEFINITION)}${modelPreview(s.label)}</p>${agentLine(s)}${a.state === "on" ? `<p class="muted">${escHtml(a.why)}${modelPreview(s.label)}</p>` : ""}
${s.footprint.price_source === SIGNED_LANE_SPEND_UNAVAILABLE ? `<p class="muted">${escHtml(SIGNED_LANE_SPEND_UNAVAILABLE)}.</p>` : a.off === "no_model_granted" || a.state === "rules_only" ? "" : `<div class="spend"><p><span class="cap">Spend today${modelPreview(s.label)}</span> <b>${escHtml(money(a.today_usd))}</b> of ${escHtml(money(a.ceiling_day_usd))} <span class="muted">(${spend}%)</span></p>${segments(a.today_usd, a.ceiling_day_usd, `${spend}% of today's ceiling`, "spend")}</div>`}
${modelTable(s)}</section>${agentsDetailHtml(s)}${handledSection(s, now, singles)}${feedSection(s, 200)}`;
}

//
// On Now and on Defend: the last 30 days' median and 95th percentile, with the number of plans behind each, for
// Warden's detect-to-plan, sign-to-first-steps-in-effect and time to contain, and the share of plans contained in
// full. Drills are named apart and never counted.

const PROMISE_S: Readonly<Partial<Record<(typeof ROLLING_FIGURES)[number], number>>> = {
  detect_to_plan: DETECT_TO_PLAN_PROMISE_S,
  sign_to_now_tranche: SIGN_TO_NOW_PROMISE_S,
};

export function containRolling(
  state: ContainState,
  quietWhenEmpty = false,
  singles: { readonly n: number; readonly median_s: number | null; readonly complete: boolean } | null = null,
): string {
  const note = state.kind !== "none" && state.warning ? `<p class="warn">${escHtml(state.warning)}</p>` : "";
  const title = `<h2>${escHtml(ROLLING_WORDS.title)}</h2>${note}`;
  // The single actions that took effect in the same 30 days, said apart from the plans' figures.
  const one =
    singles === null || singles.n === 0
      ? ""
      : `<p data-singles>${escHtml(DEFEND_PAGE_WORDS.singles(singles.n, singles.median_s === null ? "" : actionDurationWords(singles.median_s), singles.complete))}</p>`;
  if (state.kind === "none")
    return `<section class="card" id="contain-rolling" data-contain="none">${title}<p class="muted">${escHtml(ROLLING_WORDS.not_wired)}</p>${one}</section>`;
  if (state.kind === "unread")
    return `<section class="card" id="contain-rolling" data-contain="unread">${title}<p class="warn">${escHtml(ROLLING_WORDS.unread)}</p>${one}</section>`;
  const r = rolling(state.records, state.now_ms);
  // Drills alone are no figure: the window says no plan ran and names the drills apart, never a table of blanks.
  if (r.full.of === 0) {
    // On Now, with no plan ever run, no drill, nothing refused and no single action, the card waits for a plan.
    if (!state.warning && quietWhenEmpty && r.drills === 0 && state.refused === 0 && one === "") return "";
    const only = r.drills > 0 ? `<p class="muted">${escHtml(ROLLING_WORDS.drills(r.drills))}</p>` : "";
    const bad = state.refused > 0 ? `<p class="warn">${escHtml(ROLLING_WORDS.refused(state.refused))}</p>` : "";
    return `<section class="card" id="contain-rolling" data-contain="empty">${title}<p>${escHtml(state.warning ? "No plan appeared in the records read." : ROLLING_WORDS.none)}</p>${one}${only}${bad}</section>`;
  }
  const cell = (v: number | null): string =>
    v === null ? `<span class="muted">${escHtml(ROLLING_WORDS.not_recorded)}</span>` : escHtml(durationWords(v));
  const rows = ROLLING_FIGURES.map((f) => {
    const x = r.figures[f];
    const promise = PROMISE_S[f];
    const over = promise !== undefined && x.p95 !== null && x.p95 > promise;
    const note =
      promise === undefined
        ? ""
        : `<span class="row-promise">${escHtml(ROLLING_WORDS.row_promise(promise, x.p95))}</span>`;
    return `<tr data-figure="${f}"><th scope="row">${escHtml(ROLLING_WORDS[f])}${note}</th><td>${cell(x.p50)}</td><td${over ? ' class="warn"' : ""}>${cell(x.p95)}</td><td>${escHtml(ROLLING_WORDS.cases(x.n))}</td></tr>`;
  }).join("");
  const over = ROLLING_FIGURES.flatMap((f) => {
    const { p95 } = r.figures[f];
    const p = PROMISE_S[f];
    return p !== undefined && p95 !== null && p95 > p ? [ROLLING_WORDS.over(ROLLING_WORDS[f], durationWords(p95))] : [];
  });
  const promises = `<p class="muted">${escHtml(ROLLING_WORDS.includes_sign)}</p>${over.map((w) => `<p class="warn" data-over-promise>${escHtml(w)}</p>`).join("")}`;
  const { p50: ttc50, n: ttcN } = r.figures.time_to_contain;
  const lead =
    ttc50 === null ? "" : `<p class="contain-lead">${escHtml(ROLLING_WORDS.lead(durationWords(ttc50), ttcN))}</p>`;
  const refused = state.refused > 0 ? `<p class="warn">${escHtml(ROLLING_WORDS.refused(state.refused))}</p>` : "";
  const drills = r.drills > 0 ? `<p class="muted">${escHtml(ROLLING_WORDS.drills(r.drills))}</p>` : "";
  return `<section class="card" id="contain-rolling" data-contain="ok">${title}${lead}${one}<table><thead><tr><th scope="col"><span class="sr-only">Metric</span></th><th scope="col">${escHtml(ROLLING_WORDS.p50)}</th><th scope="col">${escHtml(ROLLING_WORDS.p95)}</th><th scope="col"><span class="sr-only">Cases</span></th></tr></thead><tbody>${rows}</tbody></table><p>${escHtml(ROLLING_WORDS.full(r.full.contained, r.full.of))}</p>${promises}${drills}${refused}</section>`;
}
