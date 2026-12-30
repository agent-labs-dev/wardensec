import type { InstallInventory } from "../../footprint/record.js";
import { SIGNED_LANE_SPEND_UNAVAILABLE } from "../../model/scanner-words.js";
import { onlyLateSteps } from "../../obs/words.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { fmtInt } from "../../render/layouts.js";
import { loadCatalog } from "../../rules/catalog.js";
import { fixedWords, homeCosts, money, monthWords, spendWords } from "../home/costs.js";
import { button, discloseSentences, pageHeader } from "../html.js";
import { UNREAD_WORDS } from "../live-read.js";
import {
  type Actor,
  type AgentActivity,
  type Case,
  type Handled,
  type LiveSnapshot,
  type NeedsYou,
  type PlanView,
  type Sentence,
  sentenceHtml,
  sentenceText,
} from "../model/cases.js";
import {
  type AgentsStatus,
  AI_AGENTS_DEFINITION,
  agentsStatusOf,
  missingRecordState,
  recordSentence,
  scanFinishedWords,
} from "../model/live-state.js";
import { type CriticalRows, type NeedsNow, needsNow } from "../model/problems.js";
import { isPassThrough } from "../model/provenance.js";
import { sortNeeds } from "../model/read-model.js";
import {
  canonicalOpenFindings,
  changesUnread,
  type HourlyRead,
  runOpenOf,
  scanCountsOf,
} from "../model/scan-counts.js";
import { scanName, scanReadOf } from "../model/scan-read.js";
import { type SinglesTaken, singlesDay } from "../model/singles.js";
import { type SingleHeld, singlesFrom } from "../model/singles-held.js";
import type { ConsoleVerdict } from "../model/verdict.js";
import {
  type Band,
  type ComputedNow,
  caseOrder,
  clockOnWords,
  clockWords,
  computeNow,
  leftForYou,
  rankCases,
  signable,
  spanWords,
  urgentSeverity,
  type WatchFacts,
  worstSeverity,
} from "../now.js";
import { INSTALLED_AI_HEADING } from "../scanner-ai.js";
import { modelPreview } from "../words/agents.js";
import { BLIND_WORDS } from "../words/blind.js";
import { BLOCKS_WORDS, type BlockEnds, blockEnds } from "../words/blocks.js";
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
import { attackLicence } from "../words/plain.js";
import { REACH_WORDS, reachSplit } from "../words/reach.js";
import { rowSentence } from "../words/row.js";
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
import { joined } from "../words/unread.js";
import { dateTimeWords } from "../words/when.js";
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
import { findingPath, isOpen } from "./findings.js";
import type { ScannedFindings } from "./insights.js";
import { featureSection } from "./now-features.js";
import { problemTieHtml, problemTieOf } from "./now-ties.js";
import { planSignPath } from "./plan.js";
import { type PostureFacts, postureFactsBand, postureSection, riskAISection } from "./posture.js";
import { providerApartHtml } from "./provenance-html.js";
import { becauseHtml, confidenceHtml, severityBadge, severityHtml } from "./severity.js";
import { pauseLine, stateLine } from "./verdict-banner.js";
import { whyHtml } from "./why.js";

export const LIVE_PAGES = ["now", "cases", "posture", "footprint", "agents"] as const;
export type LivePage = (typeof LIVE_PAGES)[number];

const some = (n: number, one: string, many: string): string => `${fmtInt(n)} ${n === 1 ? one : many}`;

/** Every sentence Home says about the account. Warden's own state has its own words (words/verdict.ts). */
export const HOME_WORDS = Object.freeze({
  attack: "Under attack:",
  suspected: "Suspicious:",
  suspected_many: (n: number): string => `${n} suspicious cases are open.`,
  running: "Your first scan is running. Results come when it ends.",
  no_scan: "No full scan has finished yet.",
  unread: "Your findings did not load.",
  first: (own: string): string => `Your first scan found ${own}.`,
  open: (own: string, n: number): string =>
    `${own.charAt(0).toUpperCase()}${own.slice(1)} ${n === 1 ? "is" : "are"} open.`,
  critical: (n: number): string => some(n, "critical problem", "critical problems"),
  aws: (n: number, grade: "critical" | "high"): string =>
    `AWS reports ${some(n, `${grade} alert`, `${grade} alerts`)}.`,
  no_critical: "No critical problems.",
  no_critical_read: "No critical problems in what Warden could read.",
  none: "No problems found.",
  cases_unread: "Open cases did not load just now. An attack may be going on that this page does not show.",
  changes_unread: "Change checks since the last full scan did not load in full. A newer problem may be missing here.",
  cases_missing:
    "The last full scan stored no list of cases, so an attack may be missing on this page. The next full scan tries again.",
  later: (n: number): string => `${some(n, "high problem", "high problems")} can wait until this week.`,
  fix_first: "Fix these first",
  see_fix: "See the fix",
  from_aws: "From GuardDuty, not confirmed by Warden",
  see_all: (own: number, aws: number): string => {
    const alerts = aws === 0 ? "" : some(aws, "AWS alert", "AWS alerts");
    if (own === 0) return `See all ${alerts}`;
    return `See all ${some(own, "critical problem", "critical problems")}${alerts === "" ? "" : ` and ${alerts}`}`;
  },
  all_findings: (n: number): string => (n === 1 ? "The 1 finding" : `All ${fmtInt(n)} findings`),
  not_checked: "Not checked yet",
  needs: "Needs you",
  all_needs: (n: number): string => `All ${n} things that need you`,
});

/** How many critical rows Home lists before it hands over to Findings. */
export const FIX_ROWS = 10;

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

/** The page head: the clock alone. What Warden says of itself stands once, on Home, in the menu and on Health. */
export function headClock(now: number): string {
  return `<span class="livehead livehead-wait" data-livehead><time class="clock" data-clock>${escHtml(clockWords(now))}</time></span>`;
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
      : `<a class="button sign"${lead ? " data-primary" : ""}${r.button.label === SIGN_PATH_WORDS.review_and_sign ? " data-approver" : ""} href="${escHtml(r.button.href ?? caseHref(c, "#response"))}">${escHtml(r.button.label)}</a>`;
  // Every case card keeps a decision control in its opening: with nothing to sign yet, opening the case is that control.
  const open =
    r.button?.label === "Open the case" || (compact && r.button !== null)
      ? ""
      : button(caseHref(c), "Open the case", r.button === null ? "secondary" : "quiet");
  const coach =
    lead && r.button?.label === SIGN_PATH_WORDS.review_and_sign
      ? `<p class="coach" data-coach>${escHtml(NOW_ATTACK_WORDS.coach)}</p>`
      : "";
  const top = alone
    ? ""
    : `<p class="band-top"><span class="band-word">${escHtml(NOW_ATTACK_WORDS.eyebrow)}</span><span>${attackAgeHtml(c, now, forHtml)}</span></p><h2 class="band-head">${S(caseHeadline(c))}</h2>`;
  const tile = singlesTile(singles, now);
  const holds = tile === "" ? "" : `<p class="muted">${escHtml(tile)}</p>`;
  const count = `${k.held} of ${k.total} contained`;
  // One case alone keeps its first screen short: what the response does waits with the severity's own reasons.
  const responds = r.words !== "" || r.steps !== "";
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
<div><dt>Severity</dt><dd>${severityBadge(c.severity.word)} ${compact ? "" : `<details class="fold"><summary>${NOW_ATTACK_WORDS.details}</summary>`}<p>${becauseHtml(c.severity)}. ${confidenceHtml(c.severity.confidence)}</p>${responds && !compact ? `<p><b>Response</b></p>${r.words}${r.steps}` : ""}${compact ? "" : "</details>"}</dd>${responds && compact ? `<dt>Response</dt><dd>${r.words}${r.steps}</dd>` : ""}</div>
</dl>
${shownTasks.length === 0 ? "" : `<ol class="items todo">${shownTasks.map((task) => needRow(task, now, s, true)).join("")}</ol>${moreTasks}`}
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

function suspectedCard(c: Case, titled = false): string {
  return `<article class="case-card suspected" data-key="${escHtml(c.case_id)}"><p class="band-top"><span class="band-word">${CASE_STATUS_WORDS.suspected}</span><span>since ${escHtml(atWords(c.opened_at))}</span></p>${titled ? "" : `<h2 class="card-head">${S(caseHeadline(c))}</h2>`}<p>${severityHtml(c.severity, { inline: true })}</p><div class="reach-line"><span class="cap">Can reach</span>${reachHtml(c)}</div><p><a class="button" href="${caseHref(c)}">Look at it</a></p></article>`;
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

/** The page while the first scan has not begun: one calm band that waits, not an alarm and not a fix to make. */
function waitingBand(n: ComputedNow, schedule: string | null, line: string): string {
  // The page's own sentences, cut to the demo's shape: the first is the headline, the rest its lede, and the cause's
  // first sentence describes the run so far.
  const head = sentenceText(n.headline);
  const cut = head.indexOf(". ");
  const timing = cut < 0 ? head : head.slice(0, cut + 1);
  const lede = cut < 0 ? "" : head.slice(cut + 2);
  const cause = n.cause === null ? "" : (sentenceText(n.cause).split(". ")[0] ?? "").replace(/\.$/, "");
  const facts = [cause, schedule ?? ""].filter((said) => said !== "").join(" · ");
  return `<div class="now-wait"><h1 class="band-head">Waiting for your first scan.</h1>${line}<p class="band-lede">${escHtml(timing)}</p>${lede === "" ? "" : `<p class="band-lede">${escHtml(lede)}</p>`}${facts === "" ? "" : `<p class="band-facts">${escHtml(facts)}</p>`}<div class="band-act">${button("/runs", "Open Runs", "primary")}</div></div>`;
}

const fixHtml = (n: ComputedNow): string =>
  n.fix === null ? "" : `<p class="fix"><span class="cap">Fix</span> ${S(n.fix)}</p>`;

/** A Region or a trail that went dark is news about the account: since when, every dark source, the cause and the fix. */
function alertBand(n: ComputedNow, now: number): string {
  // The duration counts from the very instant the line names: on another day, the day is named too.
  const t = ms(n.since);
  const at = t === null ? "unknown" : clockOnWords(t, now);
  const since = n.since === null ? "" : `<span>since ${escHtml(at)}, for ${forHtml(n.since, now)}</span>`;
  // The headline is the one dark source when there is one; with more, each is its own line under it.
  const lines =
    n.blind.length > 1
      ? `<ul class="blind-lines">${n.blind.map((b) => `<li>${S(b.sentence)}</li>`).join("")}</ul>`
      : "";
  // The running time stays out of the alert: a screen reader would read the alarm again each second.
  return `<div class="now-ember alert"${attackLicence("blinded")}><p class="band-top"><span class="band-word">${ACCOUNT_STATUS_WORDS.blinded}</span>${since}</p><div role="alert"><h1 class="band-head">${S(n.headline)}</h1>${lines}${n.cause === null ? "" : `<p>${S(n.cause)}</p>`}${fixHtml(n)}</div></div>`;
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
    const [first, ...others] = n.blind;
    const since = ms(n.since);
    const when =
      since === null || n.since === null
        ? ""
        : ` since ${escHtml(clockOnWords(since, now))}, for ${forHtml(n.since, now)}`;
    const more = others.map((b) => `<li>${S(b.sentence)}</li>`).join("");
    const what = `<p class="band-quiet"><strong>${escHtml(ACCOUNT_STATUS_WORDS.blinded)}</strong>${when}. ${S(first?.sentence ?? n.headline)}${n.cause === null ? "" : ` ${S(n.cause)}`}</p>`;
    return `${what}${more === "" ? "" : `<ul class="blind-lines">${more}</ul>`}${fixHtml(n)}`;
  }
  const unseen = s.now.scope.not_visible[0];
  if (unseen === undefined && n.attention.length === 0) return "";
  // The same words as the scope line under a quiet day: what Warden cannot see, said plainly.
  return unseen === undefined
    ? `<p class="band-quiet">Coverage gap: ${S(n.attention[0]?.sentence ?? null)}</p>`
    : `<p class="band-quiet">Warden cannot see: ${S(joined(unseen)).replace(/\.$/, "")}.</p>`;
}

const lowerFirst = (s: Sentence): Sentence => {
  const [first, ...rest] = s;
  // "A leaked key" goes on after the colon in small letters; a name such as "AWS" or "GuardDuty" keeps its own.
  return typeof first === "string"
    ? [first.replace(/^[A-Z](?=[a-z]*(?![A-Za-z]))/, (x) => x.toLowerCase()), ...rest]
    : s;
};

/** The open attacks. The title names the worst, and its card is directly below, before everything else. */
function attackCards(
  s: LiveSnapshot,
  n: ComputedNow,
  now: number,
  held: readonly SingleHeld[],
  tasks: readonly NeedsYou[],
): string {
  const lead = n.bands[0]?.lead;
  if (lead === undefined) return "";
  const hidden = n.bands.slice(MAX_BANDS).reduce((k, b) => k + 1 + b.related.length, 0);
  const age = attackAgeHtml(lead, now, forHtml);
  const title = `<p class="band-eyebrow"><span class="chip-live">${age.charAt(0).toUpperCase()}${age.slice(1)}</span></p>${pageHeader(`${escHtml(HOME_WORDS.attack)} ${S(lowerFirst(caseHeadline(lead)))}`)}`;
  const more = hidden > 0 ? `<p class="band-more"><a href="/cases">${hidden} more on Cases</a></p>` : "";
  const limits = attackReadLimit(n, s, now);
  return `<div class="now-ember attack"${attackLicence("active_attack")}>${title}${n.bands
    .slice(0, MAX_BANDS)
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

/** A board's run that finished: its findings are there to read, whatever the live record says. */
export function scanFinished(board: DashboardInput | null): board is DashboardInput {
  return board !== null && board.run.state !== "FAILED" && Number.isFinite(Date.parse(board.run.finished));
}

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

/** One row of the live record that waits for a person: what it is, how long it waits, and the way in. */
function needRow(n: NeedsYou, now: number, s?: LiveSnapshot, prominent = false): string {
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
  // In its own case's card, a wait as old as the attack is the clock at the top of that card.
  const clocked = prominent && c !== undefined && waitFrom !== null && waitFrom === ms(attackSince(c)) && apart === "";
  const wait = clocked ? "" : `<p class="muted"><span class="since">${since}</span></p>`;
  const act = needTarget(n, s);
  const lic = s === undefined ? "" : rowLicence(s, n.case_id);
  return `<li class="item need urgency-${n.urgency}" ${prominent ? "data-manual" : "data-key"}="${escHtml(n.id)}"${lic}><div class="what"><p>${S(n.sentence)}</p>${wait}</div><a class="act${prominent ? " button" : ""}"${n.kind === "sign_plan" ? " data-approver" : ""} href="${escHtml(act)}">${NEED_WORDS[n.kind]}</a></li>`;
}

function needTarget(n: NeedsYou, s?: LiveSnapshot): string {
  if (n.kind !== "sign_plan" || s === undefined) return n.href;
  const c = s.cases.find((item) => item.case_id === n.case_id);
  if (c === undefined || n.href !== caseHref(c, "#response")) return n.href;
  const id = c.response.state === "secure_ready" ? c.response.secure_plan_id : c.response.contain_plan_id;
  const p = planOf(s, id ?? null);
  return p?.execution.state === "drafted" ? planSignPath(p.plan_id) : n.href;
}

/** The live record's rows, the most urgent first. */
export function liveNeedRows(s: LiveSnapshot | null, now: number): string[] {
  return s === null ? [] : sortNeeds(s.needs_you).map((n) => needRow(n, now, s));
}

/** What else waits for a person, beside the problems above it. Nothing is drawn when nothing waits. */
export function needsSection(
  s: LiveSnapshot | null,
  now: number,
  tasks: readonly string[] = [],
  total: number | null = null,
): string {
  const rows = [...liveNeedRows(s, now), ...tasks];
  if (rows.length === 0) return "";
  const all =
    total === null || total <= rows.length
      ? ""
      : `<p class="more"><a href="/needs">${escHtml(HOME_WORDS.all_needs(total))}</a></p>`;
  return `<section class="now-sect needs" data-sect="needs" id="needs"><h2>${escHtml(HOME_WORDS.needs)}</h2><ol class="items todo">${rows.join("")}</ol>${all}</section>`;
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

type Finding = DashboardInput["findings"][number];

/** The critical rows as sentences with their fix. Home and Needs you draw the same ones. The row has one link, whose
 *  name holds the sentence; the stylesheet stretches it over the whole row. */
export function fixRows(rows: readonly Finding[], accounts: number): string[] {
  const said = rows.map((f) => ({ f, words: rowSentence(f, accounts), tie: problemTieOf(f) }));
  return said.map(({ f, words, tie }) => {
    const text = sentenceText(words);
    const same = said.filter((other) => sentenceText(other.words) === text).map((other) => other.tie);
    const apart = same.length > 1 ? ` <span class="muted">· ${problemTieHtml(tie, same)}</span>` : "";
    const href = escHtml(findingPath(f.fid) ?? "/findings");
    const source = isPassThrough(f) ? `<p class="muted">${escHtml(HOME_WORDS.from_aws)}</p>` : "";
    return `<li class="item fix" data-key="${escHtml(f.fid)}" data-sev="${f.severity}"><div class="what"><p>${S(words)}${apart}</p>${source}</div><a class="act button" href="${href}" aria-label="${escHtml(`${HOME_WORDS.see_fix}: ${text}`)}">${escHtml(HOME_WORDS.see_fix)}</a></li>`;
  });
}

const accountsOf = (board: DashboardInput | null): number => Math.max(1, board?.coverage.accounts[1] ?? 1);

function fixSection({ own, aws }: CriticalRows, board: DashboardInput | null): string {
  const rows = [...own, ...aws];
  if (rows.length === 0) return "";
  // A row somebody handled needs no fix, and the page behind the link leaves it out too.
  const handled = board?.findings.some((f) => f.severity === "critical" && f.parked !== undefined) === true;
  const more =
    rows.length <= FIX_ROWS
      ? ""
      : `<p class="more"><a href="/findings?sev=critical${handled ? "&amp;handled=no" : ""}">${escHtml(HOME_WORDS.see_all(own.length, aws.length))}</a></p>`;
  return `<section class="now-sect fix-first" data-sect="fix-first" id="fix-first"><h2>${escHtml(HOME_WORDS.fix_first)} <span class="cnt">${rows.length}</span></h2><ol class="items todo">${fixRows(rows.slice(0, FIX_ROWS), accountsOf(board)).join("")}</ol>${more}</section>`;
}

// The states in which the last scan's word can be taken for the account as it is.
const SOUND: ReadonlySet<ConsoleVerdict["state"]> = new Set(["working", "alerts-reach-nobody"]);

/** Everything Warden should have checked was checked, so a zero is a zero. */
function readWhole(board: DashboardInput, { verdict, hourly }: LivePageInput): boolean {
  if (verdict?.changesUnread === true || changesUnread(board, hourly ?? null)) return false;
  const { tried, made, deniedAccounts } = scanReadOf(board);
  const known = verdict == null || (SOUND.has(verdict.state) && verdict.heldFrom === null && verdict.gaps.length === 0);
  return known && board.run.state === "COMPLETE" && made === tried && deniedAccounts === 0;
}

/** What is wrong in the account, in the numbers that the rows below and the page behind them repeat. */
function homeTitle(input: LivePageInput, { own, aws }: CriticalRows): string {
  const { board } = input;
  if (!scanFinished(board)) return input.boardUnread ? HOME_WORDS.unread : HOME_WORDS.no_scan;
  const atLeast = board.findings_truncated ? "at least " : "";
  const alerts = aws.length === 0 ? [] : [HOME_WORDS.aws(aws.length, "critical")];
  if (own.length > 0) {
    const what = `${atLeast}${HOME_WORDS.critical(own.length)}`;
    const first = scanCountsOf(board).first;
    return [first ? HOME_WORDS.first(what) : HOME_WORDS.open(what, own.length), ...alerts].join(" ");
  }
  if (aws.length > 0) return alerts.join(" ");
  const { open } = canonicalOpenFindings(board, input.hourly ?? null);
  const whole = readWhole(board, input);
  if (open.length === 0) return whole ? HOME_WORDS.none : HOME_WORDS.no_critical_read;
  const high = open.filter((f) => f.severity === "high" && f.parked === undefined);
  const awsHigh = high.filter(isPassThrough).length;
  return [
    whole ? HOME_WORDS.no_critical : HOME_WORDS.no_critical_read,
    ...(awsHigh === 0 ? [] : [HOME_WORDS.aws(awsHigh, "high")]),
    ...(high.length === awsHigh ? [] : [HOME_WORDS.later(high.length - awsHigh)]),
  ].join(" ");
}

export { featureRow, featureSection, featureTable } from "./now-features.js";

export interface LivePageInput {
  page: LivePage;
  /** Warden's own state, for Home's one line about it. */
  verdict?: ConsoleVerdict | null;
  /** What a person has to do now, and the rows for what the signed record holds of it (pages/needs.ts). */
  needs?: NeedsNow;
  tasks?: readonly string[];
  /** Said below the title when the findings, or some of them, could not be read. */
  boardWarning?: string;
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
  findings?: ScannedFindings;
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
  // With no snapshot, before the first full scan has run: what the companion pages say in place of the no-record words
  // (first-scan.ts firstScanWaitWords). Now's band says it itself.
  waitWords?: string;
  // With no snapshot: the agents' state from the newest full scan's agents record (model/live-state.ts).
  agents?: AgentsStatus | null;
  installedAi?: string;
}

function nowOf(input: LivePageInput): number {
  const at = input.snapshot === null ? null : ms(input.snapshot.at);
  return at ?? input.now.getTime();
}

function changeCheckCoverageHtml(board: DashboardInput): string {
  const { tried, made } = scanReadOf(board);
  if (tried === 0) return "";
  const started = dateTimeWords(Date.parse(board.run.started));
  const ended = dateTimeWords(Date.parse(board.run.finished));
  return `<p>${escHtml(HOME_GAP_WORDS.change_check(ended, started))} <a href="/runs/${encodeURIComponent(board.run.run_id)}">${escHtml(HOME_GAP_WORDS.change_reads(made, tried))}</a></p>`;
}

/** What Warden did not check. With one gap the state line has said all of it, so the list starts at two. */
function gapSection(verdict: ConsoleVerdict | null | undefined): string {
  const gaps = verdict?.gaps ?? [];
  if (gaps.length === 0 || (gaps.length === 1 && verdict?.state === "gaps")) return "";
  const rows = gaps
    .map((g) => `<li>${S(g.words)} <a href="${escHtml(g.href)}">${escHtml(g.actionLabel)}</a></li>`)
    .join("");
  return `<section class="now-sect not-checked" data-sect="not-checked" id="not-checked"><h2>${escHtml(HOME_WORDS.not_checked)}</h2><ul class="gap-list">${rows}</ul></section>`;
}

/** Home, top to bottom: what is wrong in the account, what to do about it, what was not checked, what else waits. */
function homeSections(input: LivePageInput): string {
  const { snapshot: s, board, verdict } = input;
  const now = nowOf(input);
  const n = s === null ? (input.notWatching ?? null) : computeNow(s, input.watch ?? snapshotWatch(s, now));
  const cases = n?.bands.flatMap((b) => [b.lead, ...b.related]) ?? [];
  const line = verdict == null ? "" : `${stateLine(verdict, cases.length > 0)}${pauseLine(verdict)}`;
  const section = (look: string, html: string) =>
    `<section class="now-state state-${look}" data-sect="state" id="state" data-attacks="${escHtml(cases.map((c) => c.case_id).join(" "))}">${html}</section>`;
  if (n?.waiting !== undefined && board === null && cases.length === 0) {
    const wait =
      n.waiting === "running"
        ? `${pageHeader(escHtml(HOME_WORDS.running))}${line}`
        : waitingBand(n, input.schedule ?? null, line);
    return section("waiting", `${wait}${input.boardWarning ?? ""}`);
  }
  const needs =
    input.needs ?? needsNow({ state: null, board, hourly: input.hourly ?? null, live: s, approver: null, nowMs: now });
  // A row about a case whose card stands above it says nothing new. Each card holds its own way in.
  const leads = new Set(n?.bands.slice(0, MAX_BANDS).map(({ lead }) => lead.case_id));
  const steps = needs.live.filter((r) => r.kind === "keeper_task" && r.case_id !== null && leads.has(r.case_id));
  const suspected = n === null || n.active > 0 ? [] : n.suspected;
  const carded = new Set([...leads, ...suspected.map((c) => c.case_id)]);
  const rest = needs.live.filter((r) => r.case_id === null || !carded.has(r.case_id));
  const [only, ...others] = urgentSeverity(worstSeverity(suspected)) ? suspected : [];
  const title =
    only === undefined
      ? escHtml(homeTitle(input, needs.critical))
      : others.length > 0
        ? escHtml(HOME_WORDS.suspected_many(suspected.length))
        : `${escHtml(HOME_WORDS.suspected)} ${S(lowerFirst(caseHeadline(only)))}`;
  const head =
    s !== null && n !== null && cases.length > 0
      ? attackCards(s, n, now, input.held ?? [], steps)
      : n?.state === "blinded"
        ? alertBand(n, now)
        : pageHeader(title);
  const cards =
    s === null || n === null
      ? ""
      : [
          ...suspected.map((c) => suspectedCard(c, only !== undefined && others.length === 0)),
          ...n.contained.map((c) => containedCard(s, c, now)),
        ].join("");
  const unseen =
    input.unread === true
      ? `<p class="warn" role="status"${attackLicence("blinded")}>${escHtml(HOME_WORDS.cases_unread)}</p>`
      : "";
  // A scan that ended without its record of cases leaves an attack unsaid. Home says that below its problems.
  const noList = s === null && board !== null && input.unread !== true && scanFinishedWords(board) !== null;
  const { open } = canonicalOpenFindings(board, input.hourly ?? null);
  const all =
    open.length === 0
      ? ""
      : `<p class="all-findings" data-sect="all-findings"><a class="button" href="/findings">${escHtml(HOME_WORDS.all_findings(open.length))}</a></p>`;
  return (
    section(
      n?.state ?? "off",
      `${head}${line}${unseen}${input.boardWarning ?? ""}${cards === "" ? "" : `<div class="cards">${cards}</div>`}${(input.contested ?? []).join("")}${s === null || n === null ? "" : attentionHtml(s, n)}`,
    ) +
    fixSection(needs.critical, board) +
    all +
    (noList
      ? `<p class="warn"${attackLicence("blinded")}>${escHtml(HOME_WORDS.cases_missing)} <a href="/runs">Open Runs</a></p>`
      : "") +
    gapSection(verdict) +
    needsSection(s === null ? null : { ...s, needs_you: rest }, now, input.tasks, needs.count)
  );
}

export function liveSections(input: LivePageInput): string {
  if (input.page === "now") return homeSections(input);
  const s = input.snapshot;
  const now = nowOf(input);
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
  if (s === null) {
    const words =
      input.unread !== true && input.waitWords !== undefined
        ? `${escHtml(input.waitWords)} <a href="/runs">${escHtml(START_WORDS.see_scan)}</a>`
        : escHtml(
            input.unread === true
              ? UNREAD_WORDS
              : (recordSentence(missingRecordState(false, scanFinishedWords(input.board ?? null))) ?? ""),
          );
    switch (input.page) {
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
      ? `<p class="empty-line">No open cases. New cases appear here when a scan or live-event check detects related activity.</p>`
      : `<ol class="cases">${rows}</ol>`;
  return `<section class="now-sect" data-sect="cases" id="cases"><h1>Cases</h1><p class="lede">Grouped by root cause, newest active cases first.</p>${body}</section>`;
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
        `<tr><td><b>${escHtml(l.item)}</b><p class="muted">${escHtml(l.why)}</p></td><td data-label="Where">${escHtml(PLACE_WORDS[l.place])}</td><td data-label="A month" class="num">${l.usd_month === null ? "usage" : escHtml(money(l.usd_month))}</td><td data-label="Basis" class="muted">${escHtml(l.basis)}</td></tr>`,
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
    return `<tr data-figure="${f}"><th scope="row">${escHtml(ROLLING_WORDS[f])}${note}</th><td data-label="Median">${cell(x.p50)}</td><td data-label="p95"${over ? ' class="warn"' : ""}>${cell(x.p95)}</td><td data-label="Cases">${escHtml(ROLLING_WORDS.cases(x.n))}</td></tr>`;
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
