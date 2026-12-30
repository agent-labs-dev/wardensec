import type { z } from "zod";
import { RUN_STATE_WORDS } from "../console/words/status.js";
import { candidateAccount } from "../model/known-good.js";
import { type SweepOptions, sweep } from "../redact/redact.js";
import {
  projectAccount,
  projectRefs,
  projectScope,
  projectSessions,
  safeResourceName,
} from "../rules/evidence-view.js";
import { identifierReason, identifierShape } from "../rules/identifier-shapes.js";
import type {
  DashboardFinding,
  DashboardInput,
  DashboardPages,
  DashboardRuleStatus,
  DashboardRunSummary,
} from "./dashboard-types.js";
import { isBoardNodePortAssessment, isNotRechecked, notRecheckedCount, STOPPED_RUN_STATE } from "./dashboard-types.js";
import { escHtml, pageHashPrefix } from "./escape.js";
import { fmtDateTime, fmtInt, fmtUsd } from "./layouts.js";

type Finding = z.infer<typeof DashboardFinding>;
type RunSummary = z.infer<typeof DashboardRunSummary>;

// The board: one static, self-contained HTML page per instance, rewritten every run, and one page per run, both written
// beside the bundle and readable only through the analyst role.

export const MAX_ROWS = 2000;
export const TREND_RUNS = 30;

export const SEV_ORDER: Readonly<Record<Finding["severity"], number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
// REOPENED first, then NEW before CHANGED: the digest's own order.
export const LOOK_ORDER: Readonly<Record<string, number>> = { REOPENED: 0, NEW: 1, CHANGED: 2 };

export const CAUSE_LINE: Readonly<Record<NonNullable<Finding["cause"]>, string>> = {
  failure: "a read in the finding's scope failed this run; nothing can be said about it until that read succeeds.",
  config: "the read waits on a config change; the fix line beside each group says which.",
  policy:
    "a policy of the environment or of this install refuses the read (a key policy, the regions list, kubernetes.enabled); no role change lifts it.",
  build:
    "this release of Warden does not make the read yet; the finding is kept, and it is a limit of the release, not a fact about your accounts.",
};
const CAUSES = ["failure", "config", "policy", "build"] as const;

const VERDICT_MARK: Readonly<Record<string, string>> = { supported: "✓", contradicted: "✗", unsupported: "–" };
// The verifier's words are the Slack digest's: verified / disputed / unsettled.
export const VERDICT_WORD: Readonly<Record<string, string>> = {
  supported: "verified",
  contradicted: "disputed",
  unsupported: "unsettled",
};
// A finding's lifecycle state in the reader's words; run states (COMPLETE, PARTIAL, …) print as they are.
export const STATE_WORD: Readonly<Record<string, string>> = {
  NEW: "new",
  CHANGED: "changed",
  REOPENED: "reopened",
  PERSISTING: "open",
  OPEN: "open",
  UNOBSERVED: "not re-checked",
  RESOLVED: "fixed",
  SUPPRESSED: "suppressed",
  BASELINE: "baseline",
  LEARNING: "learning",
  SHADOW: "would have fired",
  // A run a later run set aside: it stopped before the ledger recorded it (STOPPED_RUN_STATE).
  STOPPED: RUN_STATE_WORDS.STOPPED,
  // A run with a start marker and no manifest that may still be going (the console's run list and run page).
  UNFINISHED: RUN_STATE_WORDS.UNFINISHED,
};

const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const HTTPS = /^https:\/\/[A-Za-z0-9.-]+\//;

// The one escape function, and it now lives in ./escape.js so that the setup tree can write HTML without importing this
// module and the whole renderer behind it.
export { escHtml };

// Text the sweep must not touch, held out of the page while it runs: the links (computed from config, and the
// switch-role one carries the hub account number, which the phone detector reads as a phone) and the account ids the
// page prints by design.
const NUL = String.fromCharCode(0);
const SENTINEL = new RegExp(`${NUL}([0-9]+)${NUL}`, "g");

class Vault {
  private readonly held: string[] = [];
  keep(escaped: string): string {
    this.held.push(escaped);
    return `${NUL}${this.held.length - 1}${NUL}`;
  }
  restore(text: string): string {
    return text.replace(SENTINEL, (_, n: string) => this.held[Number(n)] ?? "");
  }
}

interface Page {
  vault: Vault;
  input: DashboardInput;
  budget: { rows: number };
}

function link(p: Page, url: string | undefined, label: string, cls = ""): string {
  if (url === undefined || !HTTPS.test(url)) return `<span class="nolink">${escHtml(label)}</span>`;
  const c = cls === "" ? "" : ` class="${cls}"`;
  return `<a${c} href="${p.vault.keep(escHtml(url))}">${escHtml(label)}</a>`;
}

// A sibling object's URL from today's: the same prefix, the other run's id.
function siblingUrl(today: string, runId: string, ext: string): string | undefined {
  if (!ULID.test(runId)) return undefined;
  const cut = today.lastIndexOf("/");
  return cut < 0 ? undefined : `${today.slice(0, cut + 1)}${runId}${ext}`;
}

export function sevPill(sev: Finding["severity"]): string {
  return `<span class="pill sev-${sev}">${sev.toUpperCase()}</span>`;
}

export function statePill(state: string): string {
  return `<span class="state st-${escHtml(state)}">${escHtml(STATE_WORD[state] ?? state)}</span>`;
}

export function accountCell(a: { id: string; alias?: string | undefined }): string {
  const id = `<span class="acct-id">${escHtml(a.id)}</span>`;
  return a.alias === undefined ? id : `${escHtml(a.alias)} ${id}`;
}

export function whereCell({ region, cluster }: ReturnType<typeof projectScope>): string {
  const parts = [region, cluster].filter((s): s is string => s !== null && s.length > 0);
  return parts.length === 0 ? '<span class="muted">account-wide</span>' : escHtml(parts.join(" / "));
}

export function resourceName(r: Finding["resources"][number], event?: string): string {
  const name = r.name === undefined || r.name.trim().length === 0 ? undefined : r.name;
  const label =
    name === undefined
      ? `<span class="muted">${escHtml(r.type)} ${escHtml(r.handle)}</span>`
      : `<span class="name">${escHtml(safeResourceName(name, r.type))}</span> <span class="muted">(${escHtml(r.handle)})</span>`;
  return event === undefined ? label : `${label} · <code>${escHtml(event)}</code>`;
}

function resourcesCell(f: Finding): string {
  if (f.resources.length === 0) return `<span class="muted">none named</span>`;
  const events = new Map(projectSessions(f).map(({ resource, event }) => [resource, event]));
  const shown = f.resources
    .slice(0, 2)
    .map((r) => resourceName(r, events.get(r.handle)))
    .join("<br>");
  const rest = f.resources.length - 2;
  return rest > 0 ? `${shown}<br><span class="muted">+${rest} more below</span>` : shown;
}

export function verdictCell(f: Finding): string {
  if (f.verdict === undefined) return `<span class="muted">–</span>`;
  const mark = VERDICT_MARK[f.verdict.verdict] ?? "–";
  return `<span class="verdict v-${f.verdict.verdict}">${mark} ${VERDICT_WORD[f.verdict.verdict] ?? f.verdict.verdict}</span>`;
}

function para(label: string, text: string | undefined): string {
  if (text === undefined || text.trim().length === 0) return "";
  return `<p><b>${escHtml(label)}</b> ${escHtml(text)}</p>`;
}

function ownerLocal(owner: string): string {
  const local = owner.split("@")[0] ?? "";
  return local.length > 0 ? local : "unknown";
}

function findingDetail(p: Page, f: Finding): string {
  const out: string[] = [];
  out.push(para("Observed:", f.observed));
  if (f.resources.length > 0) {
    // This page has always listed the first 20 resources and the first 12 evidence refs. A list that stops without
    // saying so reads as the whole join, which is the one thing a board must never do.
    const events = new Map(projectSessions(f).map(({ resource, event }) => [resource, event]));
    const more = (f.resources_total ?? f.resources.length) - f.resources.length;
    const rest = more > 0 ? ` <span class="muted">+${fmtInt(more)} more in the run bundle</span>` : "";
    out.push(
      `<p><b>Resources:</b>${rest}</p><ul>${f.resources
        .map((r) => `<li>${escHtml(r.type)} — ${resourceName(r, events.get(r.handle))}</li>`)
        .join("")}</ul>`,
    );
  }
  out.push(para("What this is.", f.what));
  out.push(para("Why it matters.", f.why));
  const runbook = f.runbook === undefined ? "" : ` (runbook ${f.runbook})`;
  out.push(para("How to fix.", f.fix === undefined ? undefined : `${f.fix}${runbook}`));
  if (f.fix === undefined && f.runbook !== undefined) out.push(para("Runbook.", f.runbook));
  if (f.verdict !== undefined) {
    out.push(
      `<p><b>Verifier:</b> ${verdictCell(f)} — ${escHtml(f.verdict.reason)} <span class="muted">(${escHtml(f.verdict.ev)})</span></p>`,
    );
  }
  if (f.cause !== undefined) out.push(`<p><b>Unobserved because</b> ${escHtml(CAUSE_LINE[f.cause])}</p>`);
  if (f.suppression !== undefined) {
    out.push(
      `<p><b>Suppressed:</b> ${escHtml(f.suppression.id)} until ${escHtml(f.suppression.expires)} · owner:${escHtml(ownerLocal(f.suppression.owner))}${f.suppression.note === undefined ? "" : ` — ${escHtml(f.suppression.note)}`}</p>`,
    );
  }
  out.push(
    `<p><b>Seen:</b> first ${escHtml(f.first_seen)} · last ${escHtml(f.last_seen)} · ${fmtInt(f.age_days)} d</p>`,
  );
  const refs = projectRefs(f);
  if (refs.length > 0) {
    // Two different shortfalls, stated apart: what this page shows of what the finding cites, and what the finding
    // cites of what actually matched it (rules/core/V-041.ts MAX_CITATIONS).
    const cited = f.evidence_cited ?? refs.length;
    const shown =
      cited > refs.length ? ` <span class="muted">(${fmtInt(refs.length)} of ${fmtInt(cited)} cited)</span>` : "";
    const joined = f.evidence_joined;
    const capped =
      joined !== undefined && joined > cited
        ? ` <span class="muted">— the finding cites ${fmtInt(cited)} of ${fmtInt(joined)} matching records; the rest are in the run bundle's snapshot</span>`
        : "";
    out.push(`<p><b>Evidence:</b> ${refs.map((e) => `<code>${escHtml(e)}</code>`).join(" ")}${shown}${capped}</p>`);
  }
  if (f.agent !== undefined && f.agent.trim().length > 0) {
    out.push(`<p><b>Fix it with an agent:</b></p><pre>${escHtml(f.agent)}</pre>`);
  }
  out.push(`<p><code>warden show ${escHtml(f.fid)}</code> · ${link(p, p.input.links.bundle_url, "run bundle")}</p>`);
  return out.join("\n");
}

function findingRow(p: Page, f: Finding, open: boolean): string {
  const details = `<details${open ? " open" : ""}><summary>${escHtml(f.title)} <span class="muted">${escHtml(f.fid)}</span></summary><div class="detail">${findingDetail(p, f)}</div></details>`;
  const assessment = isBoardNodePortAssessment(f);
  const state = assessment ? '<span class="state">Assessed</span>' : statePill(f.state);
  return `<tr class="sev-row-${f.severity}"><td>${assessment ? "—" : sevPill(f.severity)}</td><td>${state}</td><td class="num">${fmtInt(f.age_days)} d</td><td><code>${escHtml(f.rule_id)}</code></td><td class="title">${details}</td><td class="res">${resourcesCell(f)}</td><td>${accountCell(projectAccount(f))}</td><td>${whereCell(projectScope(f))}</td><td>${verdictCell(f)}</td></tr>`;
}

const HEAD_ROW =
  "<tr><th>Severity</th><th>State</th><th>Age</th><th>Rule</th><th>Finding</th><th>Resources</th><th>Account</th><th>Where</th><th>Verdict</th></tr>";

// Rows come out of one budget across the page, worst first: past MAX_ROWS the page says what it cut rather than growing
// without bound on an estate with thousands of open findings.
function findingTable(p: Page, rows: readonly Finding[], open = false): string {
  const shown = rows.slice(0, Math.max(0, p.budget.rows));
  p.budget.rows -= shown.length;
  const cut = rows.length - shown.length;
  const table = `<div class="scroll"><table>${HEAD_ROW}${shown.map((f) => findingRow(p, f, open)).join("\n")}</table></div>`;
  const past = p.input.findings_truncated ?? 0;
  const note =
    cut > 0
      ? `<p class="cut">${fmtInt(cut)} more ${cut === 1 ? "row is" : "rows are"} not on this page (the board caps at ${fmtInt(MAX_ROWS)} rows)${past > 0 ? ` and ${fmtInt(past)} more never reached the page (the input caps at 5,000)` : ""}; every finding is in the run bundle.</p>`
      : "";
  return `${table}${note}`;
}

export function bySeverityThenAge(a: Finding, b: Finding): number {
  return (
    SEV_ORDER[a.severity] - SEV_ORDER[b.severity] ||
    b.age_days - a.age_days ||
    a.rule_id.localeCompare(b.rule_id) ||
    a.fid.localeCompare(b.fid)
  );
}

export function needsLookOrder(a: Finding, b: Finding): number {
  return (
    (LOOK_ORDER[a.state] ?? 9) - (LOOK_ORDER[b.state] ?? 9) ||
    SEV_ORDER[a.severity] - SEV_ORDER[b.severity] ||
    a.rule_id.localeCompare(b.rule_id) ||
    a.fid.localeCompare(b.fid)
  );
}

function section(id: string, title: string, body: string): string {
  return `<section id="${id}"><h2>${escHtml(title)}</h2>\n${body}\n</section>`;
}

function none(text: string): string {
  return `<p class="none">${escHtml(text)}</p>`;
}

// Open on this page: not fixed, not silenced, not unread, and not a row that only counts (shadow, learning).
const NOT_OPEN: ReadonlySet<string> = new Set(["RESOLVED", "SUPPRESSED", "UNOBSERVED", "SHADOW", "LEARNING"]);
function openRow(f: Finding): boolean {
  return !NOT_OPEN.has(f.state);
}

function counts(findings: readonly Finding[]) {
  const n = (pred: (f: Finding) => boolean) => findings.filter(pred).length;
  const open = openRow;
  return {
    new: n((f) => f.state === "NEW" || f.state === "BASELINE"),
    changed: n((f) => f.state === "CHANGED"),
    reopened: n((f) => f.state === "REOPENED"),
    resolved: n((f) => f.state === "RESOLVED"),
    open_critical: n((f) => open(f) && f.severity === "critical"),
    open_high: n((f) => open(f) && f.severity === "high"),
    unobserved: notRecheckedCount(findings),
    suppressed: n((f) => f.state === "SUPPRESSED"),
  };
}

function todaySummary(input: DashboardInput): RunSummary | undefined {
  return input.history.runs.find((r) => r.run_id === input.run.run_id) ?? input.history.runs.at(-1);
}

function header(p: Page, kind: "index" | "run"): string {
  const { input } = p;
  const c = counts(input.findings);
  const degraded =
    input.run.degraded_by.length === 0
      ? ""
      : ` <span class="muted">(${escHtml(input.run.degraded_by.join(", "))})</span>`;
  const today = todaySummary(input);
  const tally =
    today === undefined
      ? ""
      : `<p class="muted">model: ${fmtInt(today.model.asked)} asked · ${fmtInt(today.model.verified)} verified · ${fmtInt(today.model.disputed)} disputed · ${fmtInt(today.model.unsettled)} unsettled · ${fmtInt(today.model.calls)} ${today.model.calls === 1 ? "call" : "calls"} ${fmtUsd(today.model.usd)}</p>`;
  // The Slack reply's own heading line arrives with its list; the page prints the label once.
  const lines = (label: string, raw: readonly string[]) => {
    const ls = raw.filter((l) => l.trim().toLowerCase() !== label.toLowerCase());
    return ls.length === 0
      ? ""
      : `<p><b>${escHtml(label)}</b></p><ul>${ls.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul>`;
  };
  const own =
    kind === "index"
      ? link(p, input.links.run_page_url, "this run's page")
      : link(p, input.links.board_url, "the board");
  const links = [
    link(p, input.links.bundle_url, "run bundle"),
    own,
    ...(input.links.runbooks_url === undefined ? [] : [link(p, input.links.runbooks_url, "runbooks")]),
    ...(input.links.switch_role_url === undefined ? [] : [link(p, input.links.switch_role_url, "switch role")]),
  ].join(" · ");
  const title =
    kind === "index"
      ? `Warden AI board — ${input.run.instance_id}`
      : `Run ${input.run.run_id} — ${input.run.instance_id}`;
  return `<header>
<h1>${escHtml(title)}</h1>
<p class="runline">${kind === "index" ? "last run" : "run"} <code>${escHtml(input.run.run_id)}</code> · ${escHtml(fmtDateTime(input.run.started))} → ${escHtml(fmtDateTime(input.run.finished))} · ${statePill(input.run.state)} · layout ${escHtml(input.run.layout)}${degraded}</p>
<p class="counts"><b>${fmtInt(c.new)} new</b> · ${fmtInt(c.changed)} changed · ${fmtInt(c.reopened)} back · ${fmtInt(c.resolved)} fixed · open: ${fmtInt(c.open_critical)} critical, ${fmtInt(c.open_high)} high · ${fmtInt(c.unobserved)} not re-checked · ${fmtInt(c.suppressed)} suppressed</p>
${input.findings_truncated === undefined || input.findings_truncated === 0 ? "" : `<p class="cut">${fmtInt(input.findings_truncated)} more ${input.findings_truncated === 1 ? "finding is" : "findings are"} in the run bundle only: the board's input caps at 5,000, worst first.</p>`}
<p class="muted">A resource shown only as a handle (res-n, user-n) had no name recorded in this run; an e-mail-named principal is shown redacted; an IAM access key is shown by its id, which opens nothing without its secret.</p>
<p class="trust">${escHtml(input.trust_line)}</p>
${input.consequence_line === undefined ? "" : `<p class="consequence">${escHtml(input.consequence_line)}</p>`}
${input.model_line === undefined ? "" : `<p class="muted">${escHtml(input.model_line)}</p>`}
${tally}
${lines("What needs a config change", input.config_lines)}
${lines("Not measured by this build", input.declared_lines)}
<p class="links">${links}</p>
</header>`;
}

function needsLook(p: Page, open: boolean): string {
  const rows = p.input.findings.filter((f) => f.state in LOOK_ORDER).sort(needsLookOrder);
  const body = rows.length === 0 ? none("Nothing needs a look today.") : findingTable(p, rows, open);
  return section("needs-a-look", "Needs a look today", body);
}

function openBoard(p: Page): string {
  const rows = p.input.findings.filter((f) => f.state === "PERSISTING" || f.state === "OPEN").sort(bySeverityThenAge);
  const body = rows.length === 0 ? none("The open board is empty: nothing is open.") : findingTable(p, rows);
  return section("open-board", "Open board", body);
}

// A rule's first run against an estate enters its whole backlog as BASELINE (diff/lifecycle.ts bootstrapRules), and
// BASELINE is an open state — the digest, the weekly board and the console all carry those rows.
function firstRunBoard(p: Page): string {
  const rows = p.input.findings.filter((f) => f.state === "BASELINE").sort(bySeverityThenAge);
  if (rows.length === 0) return "";
  return section(
    "first-run",
    "First run of a check",
    `<p class="muted">A check ran here for the first time and found these already standing. They were entered as the environment's starting picture rather than posted one by one; from the next run they age and alert like any other finding.</p>${findingTable(p, rows)}`,
  );
}

// Shadow mode (policy/shadow.ts): rules that count and do not post, what they would have fired, and how their reviewed
// rows stood.
function shadowBoard(p: Page): string {
  const statuses = (p.input.rules ?? []).filter((r) => r.status === "shadow" || r.changed !== undefined);
  const rows = p.input.findings.filter((f) => f.state === "SHADOW").sort(bySeverityThenAge);
  if (statuses.length === 0 && rows.length === 0) return "";
  const day = (r: DashboardRuleStatus): number =>
    Math.min(r.shadow_days, Math.floor((Date.parse(p.input.generated_at) - Date.parse(r.since)) / 86_400_000) + 1);
  const line = (r: DashboardRuleStatus): string => {
    const reviewed =
      r.reviewed === 0 ? "nothing reviewed yet" : `${r.reviewed} reviewed, ${r.marked_false} marked false`;
    const precision = r.precision === null ? "" : `, precision ${r.precision.toFixed(2)}`;
    if (r.changed === "promoted")
      return `${r.rule_id}: now posts, after ${r.shadow_days} days in shadow (${reviewed}${precision})`;
    if (r.changed === "demoted")
      return `${r.rule_id}: back in shadow, ${r.marked_false} of ${r.reviewed} reviewed rows were marked false`;
    const why = r.because === "policy" ? "held in shadow by policy" : `day ${day(r)} of ${r.shadow_days}`;
    return `${r.rule_id}: would have fired ${r.fired} ${r.fired === 1 ? "row" : "rows"} (${why}, ${reviewed}${precision})`;
  };
  const list = statuses.length === 0 ? "" : `<ul>${statuses.map((r) => `<li>${escHtml(line(r))}</li>`).join("")}</ul>`;
  return section(
    "shadow",
    "Would have fired (shadow)",
    `<p class="muted">A check new to this install counts here before it posts: it is promoted once it has run for its shadow days and the rows anyone reviewed stood, and a posting check whose reviewed rows turn out mostly false steps back here. Mark a row false or accepted from its page; that is what the ledger reads.</p>${list}${rows.length === 0 ? "" : findingTable(p, rows)}`,
  );
}

function unobserved(p: Page): string {
  const assessed = p.input.findings.filter(isBoardNodePortAssessment);
  const assessment =
    assessed.length === 0 ? "" : section("assessed", "Network path assessment", findingTable(p, assessed));
  const rows = p.input.findings.filter(isNotRechecked);
  if (rows.length === 0)
    return assessment + section("unobserved", "Unobserved", none("Every finding was re-checked this run."));
  const groups = CAUSES.map((cause) => {
    const of = rows.filter((f) => (f.cause ?? "build") === cause).sort(bySeverityThenAge);
    if (of.length === 0) return "";
    const fixes =
      cause === "config" && p.input.config_lines.length > 0
        ? `<ul>${p.input.config_lines.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul>`
        : "";
    return `<h3>${escHtml(cause)} · ${fmtInt(of.length)}</h3><p class="muted">${escHtml(CAUSE_LINE[cause])}</p>${fixes}${findingTable(p, of)}`;
  });
  return assessment + section("unobserved", "Unobserved", groups.join("\n"));
}

function suppressed(p: Page): string {
  const rows = p.input.findings.filter((f) => f.state === "SUPPRESSED").sort(bySeverityThenAge);
  const body = rows.length === 0 ? none("No finding is suppressed.") : findingTable(p, rows);
  const exp = p.input.suppressions_expiring;
  const expiring =
    exp.length === 0
      ? none("No suppression expires within 30 days.")
      : `<ul>${exp
          .map(
            (s) =>
              `<li><code>${escHtml(s.id)}</code> (${escHtml(s.rule_id)}, owner:${escHtml(ownerLocal(s.owner))}) — ${fmtInt(s.days_left)} ${s.days_left === 1 ? "day" : "days"} left · renew by signing a new decision in the console</li>`,
          )
          .join("")}</ul>`;
  return `${section("suppressed", "Suppressed", body)}\n${section("suppressions-expiring", "Suppressions expiring", expiring)}`;
}

function fixedToday(p: Page): string {
  const rows = p.input.findings.filter((f) => f.state === "RESOLVED").sort(bySeverityThenAge);
  const body = rows.length === 0 ? none("Nothing was fixed today.") : findingTable(p, rows);
  return section("fixed-today", "Fixed today", body);
}

function ratio(label: string, [n, m]: readonly [number, number]): string {
  return `<div class="ratio"><span class="num">${fmtInt(n)}/${fmtInt(m)}</span><span class="muted">${escHtml(label)}</span></div>`;
}

function coverage(p: Page): string {
  const cov = p.input.coverage;
  const ratios = `<div class="ratios">${ratio("accounts", cov.accounts)}${ratio("regions", cov.regions)}${ratio("clusters", cov.clusters)}${ratio("collectors", cov.collectors)}</div>`;
  const controls = `<p>controls: ${fmtInt(cov.controls.pass)} pass · ${fmtInt(cov.controls.fail)} fail · ${fmtInt(cov.controls.na)} n/a</p>`;
  // What this build proves against a replayed attack (src/replay): a number a buyer can check, gaps named.
  const replayed =
    cov.attack_replay === undefined
      ? ""
      : `<p>attack replay: ${fmtInt(cov.attack_replay.detected)} of ${fmtInt(cov.attack_replay.total)} steps of the replayed intrusion detected by this build${
          cov.attack_replay.gaps.length === 0
            ? ""
            : ` · declared gaps: ${cov.attack_replay.gaps.map((g) => escHtml(g)).join(", ")}`
        }</p>`;
  const bad = cov.receipts.filter((r) => r.status !== "OK");
  const receipts =
    bad.length === 0
      ? none("Every receipt read OK.")
      : `<div class="scroll"><table><tr><th>Collector</th><th>Account</th><th>Region</th><th>Cluster</th><th>Status</th><th>Reason</th></tr>${bad
          .map(
            (r) =>
              `<tr><td><code>${escHtml(r.collector)}</code></td><td>${accountCell({ id: r.account, alias: p.input.accounts.find((a) => a.id === r.account)?.alias })}</td><td>${escHtml(r.region ?? "—")}</td><td>${escHtml(r.cluster ?? "—")}</td><td>${statePill(r.status)}</td><td>${escHtml(r.reason ?? "")}${r.detail === undefined ? "" : ` ${escHtml(r.detail)}`}</td></tr>`,
          )
          .join("\n")}</table></div>`;
  return section("coverage", "Coverage", `${ratios}\n${controls}\n${replayed}\n${receipts}`);
}

function lastRuns(p: Page): RunSummary[] {
  return [...p.input.history.runs].slice(-TREND_RUNS).reverse();
}

function trend(p: Page): string {
  // A stopped run has no counts of its own (its summary was written for it, or before it stopped): plotted, it would
  // read as a day the estate was clean.
  const runs = lastRuns(p).filter((r) => r.state !== STOPPED_RUN_STATE);
  if (runs.length === 0) return section("trend", "Trend", none("No run history yet."));
  const max = Math.max(1, ...runs.map((r) => r.counts.open_critical + r.counts.open_high));
  const rows = runs
    .map((r) => {
      const open = r.counts.open_critical + r.counts.open_high;
      const pct = Math.round((open / max) * 100);
      return `<tr><td>${escHtml(r.started.slice(0, 10))}</td><td>${statePill(r.state)}</td><td class="num">${fmtInt(r.counts.new)}/${fmtInt(r.counts.changed)}/${fmtInt(r.counts.resolved)}</td><td class="num">${fmtInt(r.counts.open_critical)}/${fmtInt(r.counts.open_high)}</td><td class="bar"><span class="barbox"><span class="barfill" style="width:${pct}%"></span></span> ${fmtInt(open)}</td><td class="num">${fmtInt(r.counts.unobserved)}</td><td class="num">${fmtInt(r.model.verified)}/${fmtInt(r.model.disputed)}/${fmtInt(r.model.unsettled)}</td><td class="num">${fmtUsd(r.model.usd)}</td></tr>`;
    })
    .join("\n");
  const table = `<div class="scroll"><table><tr><th>Date</th><th>State</th><th>new/changed/resolved</th><th>open crit/high</th><th>open crit+high</th><th>unobserved</th><th>verified/disputed/unsettled</th><th>usd</th></tr>${rows}</table></div>`;
  return section("trend", "Trend", table);
}

function runsList(p: Page): string {
  const runs = lastRuns(p);
  if (runs.length === 0) return section("runs", "Runs", none("No run history yet."));
  const { run_page_url, bundle_url } = p.input.links;
  const rows = runs
    .map(
      (r) =>
        `<tr><td><code>${escHtml(r.run_id)}</code></td><td>${escHtml(fmtDateTime(r.started))}</td><td>${statePill(r.state)}</td><td>${escHtml(r.layout)}</td><td>${link(p, siblingUrl(run_page_url, r.run_id, ".html"), "page")} · ${link(p, siblingUrl(bundle_url, r.run_id, ".json.gz"), "bundle")}</td><td class="cov">${escHtml(r.coverage_line)}</td></tr>`,
    )
    .join("\n");
  return section(
    "runs",
    "Runs",
    `<div class="scroll"><table><tr><th>Run</th><th>Started</th><th>State</th><th>Layout</th><th>Links</th><th>Coverage</th></tr>${rows}</table></div>`,
  );
}

function stillOpenCritical(p: Page): string {
  const crit = p.input.findings.filter((f) => f.severity === "critical" && openRow(f)).sort(bySeverityThenAge);
  if (crit.length === 0) return section("still-open", "Still open and critical", none("No critical finding is open."));
  const items = crit
    .map(
      (f) =>
        `<li><code>${escHtml(f.fid)}</code> ${escHtml(f.title)} — ${accountCell(projectAccount(f))}, ${fmtInt(f.age_days)} d</li>`,
    )
    .join("");
  return section(
    "still-open",
    "Still open and critical",
    `<p>${fmtInt(crit.length)} on the board.</p><ul>${items}</ul>`,
  );
}

function footer(p: Page): string {
  const f = p.input.footer;
  const schedule = f.schedule === undefined ? "" : ` · schedule <code>${escHtml(f.schedule)}</code>`;
  return `<footer><p class="muted">image <code>${escHtml(f.image_digest)}</code> · rules ${escHtml(f.rulepack_version)} · policy <code>${escHtml(pageHashPrefix(f.policy_hash))}</code>@<code>${escHtml(f.policy_git_sha.slice(0, 7))}</code>${schedule} · generated ${escHtml(p.input.generated_at)}</p></footer>`;
}

const CSS = `
:root{color-scheme:light}
body{margin:0;padding:1.5rem 2rem 3rem;background:#fbfaf7;color:#1e1e1c;font:15px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums}
h1{font-size:1.6rem;margin:0 0 .5rem}h2{font-size:1.2rem;margin:2rem 0 .6rem;border-bottom:1px solid #d9d5cc;padding-bottom:.2rem}h3{font-size:1rem;margin:1.2rem 0 .3rem}
header{max-width:72rem}header p{margin:.3rem 0}.trust{font-weight:600}.consequence{color:#7a2e0e}
.muted{color:#6b675f}.none{color:#6b675f;font-style:italic}.cut{color:#7a2e0e;font-weight:600}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:#f1efe9;border:1px solid #d9d5cc;padding:.6rem .8rem;white-space:pre-wrap;overflow-wrap:anywhere;max-width:70rem}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;vertical-align:top;padding:.35rem .5rem;border-bottom:1px solid #e6e2d8}th{background:#f1efe9;font-weight:600;white-space:nowrap}td code{white-space:nowrap}
td.num,span.num{text-align:right;white-space:nowrap}td.title{min-width:18rem}td.res{max-width:26rem;overflow-wrap:anywhere}td.cov{max-width:30rem}
.name{overflow-wrap:anywhere}
.pill{display:inline-block;padding:0 .45rem;border-radius:.6rem;font-size:12px;font-weight:700;letter-spacing:.02em;border:1px solid transparent}
.sev-critical{background:#fde2e1;color:#8b1a10;border-color:#e8a19a}.sev-high{background:#fdebd3;color:#8a4b00;border-color:#efc27f}.sev-medium{background:#fff7c2;color:#6b5a00;border-color:#e6d46a}.sev-low{background:#e6f0f7;color:#1f4f73;border-color:#a9c6dc}.sev-info{background:#eeeeea;color:#4a4a45;border-color:#cfcfc6}
.state{font-size:12px;font-weight:600;white-space:nowrap}.st-NEW,.st-REOPENED{color:#8b1a10}.st-CHANGED{color:#8a4b00}.st-RESOLVED{color:#1f6b2e}.st-UNOBSERVED,.st-SUPPRESSED{color:#6b675f}.st-FAILED,.st-STOPPED{color:#8b1a10}.st-PARTIAL,.st-DEGRADED{color:#8a4b00}.st-COMPLETE,.st-OK{color:#1f6b2e}
.verdict{white-space:nowrap}.v-supported{color:#1f6b2e}.v-contradicted{color:#8b1a10}.v-unsupported{color:#6b675f}
details>summary{cursor:pointer;font-weight:600}.detail{padding:.4rem 0 .6rem;font-weight:400}.detail p{margin:.3rem 0}.detail ul{margin:.2rem 0 .4rem 1.2rem}
.ratios{display:flex;gap:1.5rem;flex-wrap:wrap;margin:.4rem 0}.ratio{display:flex;flex-direction:column}.ratio .num{font-size:1.4rem;font-weight:700;text-align:left}
td.bar{white-space:nowrap}.barbox{display:inline-block;width:8rem;height:.7rem;background:#eeeeea;vertical-align:middle;border:1px solid #d9d5cc}.barfill{display:block;height:100%;background:#c2412d}
a{color:#1f4f73}.nolink{color:#6b675f}footer{margin-top:3rem;border-top:1px solid #d9d5cc;padding-top:.6rem}
`;

function htmlDocument(p: Page, body: string): string {
  return localReportDocument(`Warden AI board — ${p.input.run.instance_id}`, body, footer(p));
}

export function localReportDocument(title: string, body: string, ending = ""): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escHtml(title)}</title>
<style>${CSS}</style>
</head>
<body>
${body}
${ending}
</body>
</html>
`;
}

// The account ids the page prints on purpose, held out of the sweep wherever they appear whole.
function accountIds(input: DashboardInput): string[] {
  const ids = new Set<string>();
  for (const a of input.accounts) ids.add(a.id);
  for (const f of input.findings) ids.add(f.account.id);
  for (const r of input.coverage.receipts) ids.add(r.account);
  for (const c of input.known_good_candidates ?? []) ids.add(candidateAccount(c));
  return [...ids].filter((id) => /^[0-9]{12}$/.test(id)).sort();
}

// The install's packs, every detector on: a key id is withheld wherever it sits. No board field shows one, since an
// access key's own name is withheld where it is written (rules/evidence-view.ts safeResourceName).
function sweepOptions(input: DashboardInput): SweepOptions {
  return input.detector_packs === undefined ? {} : { packs: input.detector_packs };
}

const WORLD_RANGE = /(?<![\w.:])(?:0\.0\.0\.0|::)\/0(?![\w/])/g;
const REDACTED = /\[REDACTED:([a-z0-9_]+)\]/g;
// Every account id is a whole run of twelve digits, so one pass finds them all, however many accounts the board holds.
const ACCOUNT_RUN = /(?<![0-9])[0-9]{12}(?![0-9])/g;

// One estate string, swept on its own with the page's account ids held out: a hit is bounded by the field it sits in.
function sweepString(
  s: string,
  ids: ReadonlyMap<string, number>,
  options: SweepOptions,
  elided: Record<string, number>,
  kind?: string,
): string {
  // Control characters go first (the escape drops them anyway), so no estate string can carry the mark below
  // and be read back as an account id.
  let text = s.replace(/[^\P{Cc}\n\t]|\p{Cf}/gu, "");
  // A mark's number is the id's place in the page's sorted ids; the ranges below are numbered after them. Only the marks
  // this string uses are kept, so a string costs the same on a board of one account or fifty.
  const marks = new Map<number, string>();
  const hold = (index: number, held: string): string => {
    marks.set(index, held);
    return `${NUL}${index}${NUL}`;
  };
  text = text.replace(ACCOUNT_RUN, (run) => {
    const index = ids.get(run);
    return index === undefined ? run : hold(index, run);
  });
  let next = ids.size;
  text = text.replace(WORLD_RANGE, (cidr) => hold(next++, cidr));
  // An AWS identifier (rules/identifier-shapes.ts) is swept by every shaped detector, the access-key one included,
  // and its components by the entropy detector one at a time; a hit withholds the whole name. Every other string is
  // swept by every detector.
  const shape = identifierShape(s, kind);
  const swept = sweep(text, shape === undefined ? options : { ...options, keep: ["high_entropy"] });
  for (const [k, v] of Object.entries(swept.counts)) elided[k] = (elided[k] ?? 0) + (v ?? 0);
  if (shape !== undefined && swept.hits === 0 && identifierReason(s, shape) !== undefined) {
    elided.high_entropy = (elided.high_entropy ?? 0) + 1;
    return "[redacted high_entropy]";
  }
  const out = swept.text.replace(REDACTED, "[redacted $1]");
  return marks.size === 0 ? out : out.replace(SENTINEL, (_, n: string) => marks.get(Number(n)) ?? "");
}

// The input with every estate-bearing string swept on its own; the config links are not the estate's and are left alone
// (their account digits are the switch-role page's, not a number to hide).
function sweepInput(input: DashboardInput, elided: Record<string, number>): DashboardInput {
  const ids = new Map(accountIds(input).map((id, i) => [id, i]));
  const options = sweepOptions(input);
  const walk = (v: unknown, kind?: string): unknown => {
    if (typeof v === "string") return sweepString(v, ids, options, elided, kind);
    if (Array.isArray(v)) return v.map((x) => walk(x));
    if (v !== null && typeof v === "object") {
      const out: Record<string, unknown> = {};
      const o = v as Record<string, unknown>;
      // A resource's name is read with its type, which tells an AWS name from free text.
      const type = typeof o.type === "string" && typeof o.name === "string" ? o.type : undefined;
      // A suppression owner is printed as its local part by the renderer; swept whole it would be an address.
      for (const [k, x] of Object.entries(o)) out[k] = k === "owner" ? x : walk(x, k === "name" ? type : undefined);
      return out;
    }
    return v;
  };
  const { links, ...rest } = input;
  return { ...(walk(rest) as Omit<DashboardInput, "links">), links };
}

// The same sweep for a reader that renders the input itself (the console): every estate string swept on its own with
// the account ids held out, and a hit printed in the board's words, so the console never shows what the board elides.
export function sweepDashboardInput(raw: DashboardInput): DashboardInput {
  return sweepInput(raw, {});
}

// The resource names the per-field sweep already judged as AWS identifiers and let stand: the second net over the
// assembled page reads them without their type, so it holds them out rather than undo that judgement.
function shownIdentifiers(input: DashboardInput): string[] {
  const names = input.findings.flatMap((f) =>
    f.resources.flatMap((r) =>
      r.name !== undefined && !r.name.startsWith("[redacted") && identifierShape(r.name, r.type) !== undefined
        ? [escHtml(r.name)]
        : [],
    ),
  );
  // Longest first, so a name never splits a longer one that contains it.
  return [...new Set(names)].sort((a, b) => b.length - a.length);
}

/**
 * The page with each of `names` (longest first) swapped for its mark: the text a split and join for one name after the
 * other gives, from one walk over the page. A pass for each name copies megabytes of page a thousand times over.
 */
export function holdNames(html: string, names: readonly string[], keep: (name: string) => string): string {
  // The names as one tree of characters, node 0 its root: an edge's key is its node and its character code.
  const edges = new Map<number, number>();
  const edge = (node: number, code: number) => node * 0x10000 + code;
  let nodes = 1;
  const placesAt = new Map<number, number[]>();
  const found = names.map((name) => {
    let node = 0;
    for (let i = 0; i < name.length; i += 1) {
      const key = edge(node, name.charCodeAt(i));
      let next = edges.get(key);
      if (next === undefined) {
        next = nodes;
        nodes += 1;
        edges.set(key, next);
      }
      node = next;
    }
    const places: number[] = [];
    placesAt.set(node, places);
    return { name, places };
  });
  let inMark = false;
  for (let at = 0; at < html.length; at += 1) {
    // The number inside a mark the page already holds (a link) is no name, even when a resource is named by a number.
    if (html.charCodeAt(at) === 0) inMark = !inMark;
    if (inMark) continue;
    let node = edges.get(html.charCodeAt(at));
    for (let end = at + 1; node !== undefined; end += 1) {
      placesAt.get(node)?.push(at);
      node = end < html.length ? edges.get(edge(node, html.charCodeAt(end))) : undefined;
    }
  }
  const taken = new Uint8Array(html.length);
  const held: { at: number; end: number; mark: string }[] = [];
  for (const { name, places } of found) {
    const mark = keep(name);
    for (const at of places) {
      const end = at + name.length;
      // A place already taken holds a name at least this long, so an overlap covers this one's first or last character.
      if (taken[at] === 1 || taken[end - 1] === 1) continue;
      taken.fill(1, at, end);
      held.push({ at, end, mark });
    }
  }
  const parts: string[] = [];
  let from = 0;
  for (const { at, end, mark } of held.sort((a, b) => a.at - b.at)) {
    parts.push(html.slice(from, at), mark);
    from = end;
  }
  parts.push(html.slice(from));
  return parts.join("");
}

function finish(p: Page, html: string, elided: Record<string, number>): string {
  const keep = (text: string) => p.vault.keep(text);
  let text = holdNames(html, shownIdentifiers(p.input), keep);
  const ids = new Map(accountIds(p.input).map((id) => [id, keep(id)]));
  text = text.replace(ACCOUNT_RUN, (run) => ids.get(run) ?? run);
  // The second net over the assembled document; the strings were swept one by one already, so this sees nothing.
  text = text.replace(WORLD_RANGE, (cidr) => p.vault.keep(cidr));
  const swept = sweep(text, sweepOptions(p.input));
  for (const [k, v] of Object.entries(swept.counts)) elided[k] = (elided[k] ?? 0) + (v ?? 0);
  return p.vault.restore(swept.text.replace(REDACTED, "[redacted $1]"));
}

function page(input: DashboardInput): Page {
  return { vault: new Vault(), input, budget: { rows: MAX_ROWS } };
}

export function renderDashboard(raw: DashboardInput): DashboardPages {
  const elided: Record<string, number> = {};
  const input = sweepInput(raw, elided);

  const idx = page(input);
  const indexBody = [
    header(idx, "index"),
    "<main>",
    needsLook(idx, false),
    firstRunBoard(idx),
    shadowBoard(idx),
    openBoard(idx),
    unobserved(idx),
    suppressed(idx),
    fixedToday(idx),
    coverage(idx),
    trend(idx),
    runsList(idx),
    "</main>",
  ].join("\n");
  const index = finish(idx, htmlDocument(idx, indexBody), elided);

  const run = page(input);
  const runBody = [
    header(run, "run"),
    "<main>",
    needsLook(run, true),
    firstRunBoard(run),
    shadowBoard(run),
    coverage(run),
    fixedToday(run),
    stillOpenCritical(run),
    "</main>",
  ].join("\n");
  const runPage = finish(run, htmlDocument(run, runBody), elided);

  return { index, run: runPage, elided };
}
