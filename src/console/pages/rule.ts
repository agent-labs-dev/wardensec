import { NEVER_QUIET } from "../../authority/kernel/policykeys.js";
import { COUNTED_HITS_RETENTION_DAYS, type LaneCountedHit, MAX_COUNTED_HITS_SHOWN } from "../../lane/counted-hits.js";
import { LANE_SEVERITY_BANDS, type LaneRuleId } from "../../lane/rules/index.js";
import type { Severity } from "../../lane/rules/lr-shared.js";
import { HANDED_OFF, plannerSkips } from "../../lane/seeds.js";
import type { ReadManagement } from "../../model/read-management.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { escHtml } from "../../render/dashboard.js";
import { untrustedHtml } from "../../render/escape.js";
import type { RuleNeed } from "../../rules/types.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { renderPolicyEntryForm } from "../authority/policy-form.js";
import type { LiveRead } from "../live-read.js";
import { sentenceHtml } from "../model/cases.js";
import { scanCountsOf } from "../model/scan-counts.js";
import { caseHeadline } from "../words/contain.js";
import { BOOK_WORDS, LANE_MATCH_WORDS, SOURCE_WORDS, STATUS_WORDS } from "../words/rules.js";
import { findingRunbook } from "../words/runbook.js";
import { WAIT_WORDS } from "../words/settings.js";
import { dateTimeWords, isoSecondWords } from "../words/when.js";
import { ruleInputCoverageHtml } from "./rule-input-coverage.js";
import {
  causeHtml,
  configRecorderWords,
  coverageWords,
  findingsOfRuleHref,
  firstFullScanOf,
  historyShown,
  laneCoverageHtml,
  outcomeOf,
  publicTestWords,
  type RuleBook,
  type RuleRow,
  receiptPlacesFor,
  resultIncomplete,
  ruleRunWhen,
  severityWords,
  skippedOf,
  statusHtml,
  stripHtml,
  techniqueName,
  whenWords,
} from "./rules.js";

// The rule page: /rules/<id>.

const RULE_ID = /^(?:V-[0-9]{3}[a-z]?|LR-[0-9]{2}[a-z]?|CR-[0-9]{3}|P-[0-9]{3})$/;
export const RULE_PATH = /^\/rules\/(?<id>(?:V-[0-9]{3}[a-z]?|LR-[0-9]{2}[a-z]?|CR-[0-9]{3}|P-[0-9]{3}))$/;
export const isRuleId = (s: string): boolean => RULE_ID.test(s);

/** A need, as a reader says it. */
export function needWords(n: RuleNeed): string {
  if (n.startsWith("ev:")) {
    const [family, call] = n.slice(3).split("/");
    return call === undefined ? `Live events: ${family}` : `Live events: ${family}, ${call}`;
  }
  return n.replaceAll(/[._]/g, " ");
}

function section(title: string, inner: string): string {
  return `<section><h2>${escHtml(title)}</h2>${inner}</section>`;
}

// Each check with what it reads and, once a run has recorded the rule, what that run did with it.
function checksHtml(book: RuleBook, r: RuleRow): string {
  if (r.checks.length === 0) return `<p>${escHtml(BOOK_WORDS.checks_none)}</p>`;
  const latest = book.observed.find((o) => o.run_id !== null && o.rules.some((x) => x.rule === r.id));
  const entry = latest?.rules.find((x) => x.rule === r.id);
  const outcomeOfCheck = (id: string): string | null => {
    const c = entry?.checks.find((x) => x.id === id);
    if (c === undefined) return null;
    if (r.id === "V-046" && c.outcome === "skipped") return BOOK_WORDS.vuln_input_unavailable(c.missing_inputs ?? []);
    const missing = c.unobserved_scopes > 0 || (latest?.run_id === r.coverage?.runId && (r.coverage?.unread ?? 0) > 0);
    return BOOK_WORDS.check_outcome[c.outcome === "ran" && missing ? "unobserved" : c.outcome];
  };
  const shown = entry !== undefined && r.checks.some((c) => entry.checks.some((x) => x.id === c.id));
  const anyNeeds = r.checks.some((c) => c.needs.length > 0);
  const rows = r.checks
    .map((c) => {
      const needs = !anyNeeds ? null : c.needs.map(needWords).join(", ");
      const outcome = outcomeOfCheck(c.id);
      const cell = !shown
        ? ""
        : `<td>${outcome === null ? "" : outcome === BOOK_WORDS.check_outcome.ran ? escHtml(outcome) : `<span class="warn">${escHtml(outcome)}</span>`}</td>`;
      return `<tr><td>${escHtml(c.what)}</td>${needs === null ? "" : `<td>${escHtml(needs)}</td>`}${cell}</tr>`;
    })
    .join("");
  const last = shown ? `<th>${escHtml(BOOK_WORDS.col_last_run)}</th>` : "";
  const needsHead = anyNeeds ? `<th>${escHtml(BOOK_WORDS.needs)}</th>` : "";
  return `<table id="checks"><thead><tr><th>${escHtml(BOOK_WORDS.col_check)}</th>${needsHead}${last}</tr></thead><tbody>${rows}</tbody></table>`;
}

// Every place the run read in each account, a row each: account-wide first, then every region the run read anything in
// (so a rule that reads no region still shows each one, as a dash), then each cluster. One column per account.
function gridHtml(book: RuleBook, r: RuleRow): string {
  // Event history coverage says nothing about what reached the live-event queue: a live-event rule has no grid.
  if (book.board === null || r.collectors.length === 0 || r.source === "lane") return "";
  const { rows: receipts } = receiptPlacesFor(book.board, r.collectors);
  if (receipts.length === 0) return "";
  const all = book.board.coverage.receipts;
  const accounts = [...new Set([...receipts, ...all].map((x) => x.account))].sort();
  const regions = [
    ...new Set(
      all.flatMap((x) =>
        x.cluster === undefined && x.region !== undefined && x.region !== "global" ? [x.region] : [],
      ),
    ),
  ].sort();
  const clusters = [
    ...new Map(
      all.flatMap((x) =>
        x.cluster === undefined
          ? []
          : [[JSON.stringify([x.region, x.cluster]), { cluster: x.cluster, region: x.region }] as const],
      ),
    ).values(),
  ];
  const placeKey = (x: { cluster?: string | undefined; region?: string | undefined }): string =>
    x.cluster === undefined ? (x.region ?? "global") : JSON.stringify([x.region, x.cluster]);
  const places: { key: string; kind: "global" | "region" | "cluster"; cluster?: string }[] = [
    { key: "global", kind: "global" },
    ...regions.map((key) => ({ key, kind: "region" as const })),
    ...clusters.map((scope) => ({ key: placeKey(scope), kind: "cluster" as const, cluster: scope.cluster })),
  ];
  const alias = new Map(book.board.accounts.map((a) => [a.id, a.alias]));
  const state = (account: string, place: string): string => {
    const here = receipts.filter((x) => x.account === account && placeKey(x) === place);
    if (here.length === 0) return `<span class="muted">${escHtml(BOOK_WORDS.grid_none)}</span>`;
    if (here.every((x) => x.complete)) return escHtml(BOOK_WORDS.grid_read);
    // A read that began and stopped short is said as read in part, as the coverage sentence counts it.
    const word = here.some((x) => !x.complete && !x.partial) ? BOOK_WORDS.grid_not_read : BOOK_WORDS.grid_partial;
    return `<strong class="warn">${escHtml(word)}</strong>`;
  };
  const head = accounts
    .map((a) => {
      const name = alias.get(a);
      return `<th scope="col">${name === undefined ? "" : `${untrustedHtml(name)} `}<span class="acct-id">${escHtml(a)}</span></th>`;
    })
    .join("");
  const body = places
    .map((p) => {
      const label =
        p.kind === "global"
          ? escHtml(BOOK_WORDS.grid_global)
          : p.kind === "cluster"
            ? `${untrustedHtml(p.cluster ?? "")} <span class="muted">${escHtml(clusters.find((x) => placeKey(x) === p.key)?.region ?? "cluster")}</span>`
            : `<code>${escHtml(p.key)}</code>`;
      return `<tr><th scope="row">${label}</th>${accounts.map((a) => `<td>${state(a, p.key)}</td>`).join("")}</tr>`;
    })
    .join("");
  return `<p class="muted">${escHtml(BOOK_WORDS.grid_lead)}</p><div class="scroll"><table class="cover-grid keep-grid"><thead><tr><th scope="col">${escHtml(BOOK_WORDS.grid_place)}</th>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

function laneHourHtml(book: RuleBook, r: RuleRow): string {
  const hour = book.laneHour;
  if (r.source !== "lane" || hour === undefined || !Number.isSafeInteger(hour.at)) return "";
  return `<p>${escHtml(BOOK_WORDS.last_hour_hits(hour.hits[r.id] ?? 0, new Date(hour.at).toISOString()))}</p>`;
}

function historyHtml(book: RuleBook, r: RuleRow): string {
  const runs = book.observed
    .map((o) => ({ o, e: o.rules.find((x) => x.rule === r.id) }))
    .filter((x) => x.e !== undefined)
    .slice(0, 14);
  // Quick looks evaluate non-lane rules, and only when scan runs were read does this history show them alone.
  const looks =
    r.source !== "lane" && book.runsRead && book.quickLooksRead === false
      ? `<p class="warn">${escHtml(BOOK_WORDS.history_looks_unread)}</p>`
      : "";
  if (runs.length === 0) return `${looks}<p>${escHtml(BOOK_WORDS.history_none)}</p>`;
  const first = firstFullScanOf(book.board);
  const counts = book.board === null ? null : scanCountsOf(book.board);
  // Two lane cycles can end inside one minute: each row then says its second, so no two rows read the same.
  const minutes = runs.map(({ o }) => Math.floor(o.at_ms / 60_000));
  const clash = (i: number): boolean => minutes.filter((m) => m === minutes[i]).length > 1;
  const rows = runs
    .map(({ o, e }, i) => {
      if (e === undefined) return "";
      const fresh = e.checks.reduce((n, c) => n + c.findings_new, 0);
      const opens = e.checks.map((c) => c.findings_open);
      const summed = opens.some((x) => x === null) ? null : opens.reduce<number>((n, x) => n + (x ?? 0), 0);
      // The board's own run counts as Findings does (scanCountsOf); its first full scan's findings are all found then.
      const onBoard = counts !== null && o.run_id === counts.run_id;
      const open = onBoard ? (counts.openByRule[r.id] ?? 0) : summed;
      const incomplete =
        outcomeOf(e) !== "ran" || (o.run_id !== null && o.run_id === r.coverage?.runId && resultIncomplete(r));
      const said =
        o.run_id !== null && o.run_id === first
          ? (open ?? fresh) === 0 && incomplete
            ? [BOOK_WORDS.result_incomplete]
            : [BOOK_WORDS.n_first(open ?? fresh)]
          : o.kind === "quick_look"
            ? fresh === 0 && outcomeOf(e) !== "ran"
              ? []
              : [BOOK_WORDS.look_found(fresh)]
            : [BOOK_WORDS.n_new(fresh), ...(open === null ? [] : [BOOK_WORDS.n_open(open)])];
      const own = onBoard ? (counts.ownByRule[r.id] ?? 0) : 0;
      const unavailable = r.source === "lane" && r.status === "unavailable" && fresh === 0;
      // A rule that could not be evaluated found nothing and missed nothing: it has no count to state.
      const ranNothing = outcomeOf(e) === "skipped" && (open ?? 0) === 0 && fresh === 0 && own === 0;
      const words =
        unavailable || ranNothing || said.length === 0
          ? "—"
          : [...said, ...(own > 0 ? [BOOK_WORDS.n_own(own)] : [])].join(", ");
      const outcome = unavailable
        ? r.id === "LR-10"
          ? BOOK_WORDS.outcome_unavailable
          : BOOK_WORDS.not_evaluated
        : BOOK_WORDS.outcome[outcomeOf(e)];
      const when = clash(i) ? isoSecondWords(new Date(o.at_ms).toISOString()) : whenWords(o.at_ms);
      return `<tr><td>${escHtml(ruleRunWhen(o.at_ms, o.kind, when))}</td><td>${escHtml(outcome)}</td><td>${escHtml(words)}</td></tr>`;
    })
    .join("");
  // The strip reads over days: one run says nothing a row does not.
  const strip = historyShown(book) && r.daily.some((d) => d !== null && d > 0) ? `<p>${stripHtml(r.daily)}</p>` : "";
  return `${looks}${strip}<table><thead><tr><th>${escHtml(BOOK_WORDS.col_run)}</th><th>${escHtml(BOOK_WORDS.col_outcome)}</th><th>${escHtml(BOOK_WORDS.findings)}</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// Where a live-event rule's matches go, by the grades its band allows and the grades the lane hands to Cases.
const GRADES: readonly Severity[] = ["info", "low", "medium", "high", "critical"];

/** HTML table for below-hand-off live-event matches on a rule's page. */
export function laneCountedHitsHtml(hits: readonly LaneCountedHit[]): string {
  if (hits.length === 0) return "";
  const rows = hits
    .map(
      (h) =>
        `<tr><td>${escHtml(isoSecondWords(h.at))}</td><td>${escHtml(h.grade)}</td><td><code>${escHtml(h.account)}</code></td><td>${escHtml(h.region)}</td><td><code>${escHtml(h.event_id)}</code></td><td>${h.reason === undefined ? "—" : `<code>${escHtml(h.reason)}</code>`}</td></tr>`,
    )
    .join("");
  const intro = LANE_MATCH_WORDS.table_intro(hits.length, MAX_COUNTED_HITS_SHOWN, COUNTED_HITS_RETENTION_DAYS);
  return `<p>${escHtml(intro)}</p><div class="scroll"><table data-lane-counted-hits><thead><tr><th>${escHtml(LANE_MATCH_WORDS.col_time)}</th><th>${escHtml(LANE_MATCH_WORDS.col_grade)}</th><th>${escHtml(LANE_MATCH_WORDS.col_account)}</th><th>${escHtml(LANE_MATCH_WORDS.col_region)}</th><th>${escHtml(LANE_MATCH_WORDS.col_event)}</th><th>${escHtml(LANE_MATCH_WORDS.col_reason)}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function laneMatchWords(id: string, laneHits: readonly LaneCountedHit[] | null | undefined): string {
  const band = Object.hasOwn(LANE_SEVERITY_BANDS, id) ? LANE_SEVERITY_BANDS[id as LaneRuleId] : undefined;
  // This rule records deployment-window calls as info. Its other matches are critical.
  const grades =
    band === undefined
      ? []
      : id === "LR-11"
        ? [...band]
        : GRADES.slice(GRADES.indexOf(band[0]), GRADES.indexOf(band[1]) + 1);
  const handed = grades.filter((g) => HANDED_OFF.has(g));
  const counted = grades.filter((g) => !HANDED_OFF.has(g));
  const countedGrade = counted.join(" or ");
  return [
    BOOK_WORDS.lane_findings,
    ...(handed.length === 0 ? [] : [BOOK_WORDS.lane_handed(handed.join(" or "))]),
    ...(handed.length === 0 || !plannerSkips(id) ? [] : [BOOK_WORDS.lane_code_only]),
    ...(counted.length === 0
      ? []
      : [
          laneHits === null
            ? LANE_MATCH_WORDS.unread(countedGrade)
            : laneHits !== undefined && laneHits.length > 0
              ? LANE_MATCH_WORDS.recorded(countedGrade)
              : LANE_MATCH_WORDS.none_recorded(countedGrade, MAX_COUNTED_HITS_SHOWN, COUNTED_HITS_RETENTION_DAYS),
        ]),
  ].join(" ");
}

function findingsHtml(book: RuleBook, r: RuleRow, laneHits?: readonly LaneCountedHit[] | null): string {
  if (r.source === "lane") {
    const table = laneHits == null || laneHits.length === 0 ? "" : laneCountedHitsHtml(laneHits);
    return `<p>${escHtml(laneMatchWords(r.id, laneHits))}</p>${table}`;
  }
  const open = book.board === null ? 0 : (scanCountsOf(book.board).openByRule[r.id] ?? 0);
  const unchecked = r.coverage?.history?.unchecked ?? 0;
  const earlier = r.coverage?.history?.earlier ?? 0;
  const text = open === 0 ? BOOK_WORDS.findings_none : BOOK_WORDS.findings_open(open);
  if (open > 0)
    return `<p>${escHtml(text)} <a href="${escHtml(findingsOfRuleHref(r.id))}">${escHtml(BOOK_WORDS.findings_link)}</a></p>`;
  if (unchecked === 0) return `<p>${escHtml(resultIncomplete(r) ? BOOK_WORDS.result_incomplete : text)}</p>`;
  const href = `${findingsOfRuleHref(r.id)}&state=unobserved`;
  const link = earlier > 0 ? BOOK_WORDS.findings_link_unchecked : BOOK_WORDS.findings_link_undecided;
  return `<p>${escHtml(text)} <a href="${escHtml(href)}">${escHtml(link)}</a></p>`;
}

function fedHtml(r: RuleRow, live: LiveRead): string {
  // No live record yet is no case yet; only a read that failed is said as one.
  if (r.fed.kind === "none" || live.kind === "none") return `<p>${escHtml(BOOK_WORDS.fed_no_case)}</p>`;
  if (r.fed.kind !== "ok" || live.kind !== "ok") return `<p>${escHtml(BOOK_WORDS.fed_unread)}</p>`;
  if (r.fed.cases.length === 0 && r.fed.agents === 0) return `<p>${escHtml(BOOK_WORDS.fed_cases_none)}</p>`;
  const wanted = new Set(r.fed.cases);
  const items = live.snap.cases
    .filter((c) => wanted.has(c.case_id))
    .map((c) => `<li><a href="/c/${escHtml(c.case_id)}">${sentenceHtml(caseHeadline(c))}</a></li>`)
    .join("");
  const agents = r.fed.agents === 0 ? "" : `<p>${escHtml(BOOK_WORDS.fed_agents(r.fed.agents))}</p>`;
  return `${items === "" ? "" : `<ul>${items}</ul>`}${agents}`;
}

// The rule's own words on fixing it (check-copy.ts, keyed by the rule's catalogue title). The remediation template's
// step is an operator line shared by unrelated rules; it stays in the digest and the operator output.
function fixHtml(book: RuleBook, r: RuleRow): string {
  if (r.source === "lane" && r.status === "unavailable" && r.id !== "LR-10") return `<p>${laneCoverageHtml(r)}</p>`;
  if (r.id === "LR-10" && r.status === "unavailable")
    return `<p>${escHtml(BOOK_WORDS.fix_unavailable)} <a href="/install#parameters">Install, Parameters</a></p>`;
  // A rule that could not run names its missing input and the switch that supplies it, never "review and wait".
  if (r.unavailable !== undefined) return `<p data-rule-unavailable>${causeHtml(r.unavailable)}</p>`;
  const incomplete = resultIncomplete(r) || r.status === "unavailable";
  const unknown = incomplete
    ? `<p>${escHtml(BOOK_WORDS.fix_unknown)} <a href="#checks">${escHtml(BOOK_WORDS.checks)}</a> · <a href="/settings#watching">${escHtml(BOOK_WORDS.coverage)}</a></p>`
    : "";
  const rb = findingRunbook(r.id, r.remediation ?? undefined);
  const rbLink = rb === undefined ? "" : `<p><a href="/runbooks/${escHtml(rb)}">Runbook ${escHtml(rb)}</a></p>`;
  const fix = CHECK_COPY[`${r.id}::${r.title}`]?.fix;
  if (fix !== undefined && fix.trim() !== "") return `${unknown}<p>${escHtml(fix)}</p>${rbLink}`;
  const open = book.board === null ? null : (scanCountsOf(book.board).openByRule[r.id] ?? 0);
  if (incomplete) return `${unknown}${rbLink}`;
  return `<p>${escHtml(open === 0 && r.source !== "lane" ? BOOK_WORDS.fix_nothing_open : BOOK_WORDS.fix_none)}</p>${rbLink}`;
}

function draftTurnOffForm(
  intent: string,
  key: "rules.custom" | "rules.status",
  op: "unset" | "set",
  subject: string,
  extraHidden: string,
  buttonLabel: string,
): string {
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="intent" value="${escHtml(intent)}"><input type="hidden" name="key" value="${escHtml(key)}"><input type="hidden" name="op" value="${escHtml(op)}"><input type="hidden" name="subject" value="${escHtml(subject)}">${extraHidden}<label for="ro-note">${escHtml(BOOK_WORDS.turn_off_why)}</label><input type="text" id="ro-note" name="note" maxlength="200" required><div class="button-row"><button type="submit" class="control">${escHtml(buttonLabel)}</button></div><span class="hint">${escHtml(WAIT_WORDS.rule_off_hint)}</span>`,
    "policy-form",
  );
}

function pendingTurnOffHtml(r: RuleRow): string | null {
  if (r.pendingTurnOff != null) {
    const msg =
      r.pendingTurnOff.moreApprovals > 0
        ? BOOK_WORDS.turn_off_waiting_approvals(r.pendingTurnOff.moreApprovals)
        : r.pendingTurnOff.until_ms !== null
          ? BOOK_WORDS.turn_off_waiting_until(dateTimeWords(r.pendingTurnOff.until_ms))
          : BOOK_WORDS.turn_off_waiting_link;
    return `<p data-turn-off-pending>${escHtml(msg)} <a href="/pending">${escHtml(BOOK_WORDS.turn_off_pending_link)}</a></p>`;
  }
  if (r.pendingTurnOffUnread === true) {
    return `<p class="warn" data-turn-off-unread>${escHtml(BOOK_WORDS.turn_off_pending_unread)} <a href="/pending">${escHtml(BOOK_WORDS.turn_off_pending_link)}</a></p>`;
  }
  return null;
}

function turnOffSection(
  r: RuleRow,
  controls: { keeper: boolean; turnOffIntent: string | null; turnOffWait?: string },
): string {
  if (r.source === "yours" || r.source === "lane") return "";
  if (NEVER_QUIET.rules.includes(r.id)) {
    return `<section id="turn-off"><h2>${escHtml(BOOK_WORDS.turn_off_heading)}</h2><p class="hint" data-turn-off-blocked>${escHtml(BOOK_WORDS.cannot_turn_off)}</p></section>`;
  }
  if (r.status === "not_adopted") {
    return `<section id="turn-off"><h2>${escHtml(BOOK_WORDS.turn_off_heading)}</h2><p><a class="control" href="/rules/updates">${escHtml(BOOK_WORDS.adopt_rule_set_link)}</a></p></section>`;
  }
  if (r.status === "off") return "";
  if (r.heldSilent === true) {
    return `<section id="turn-off"><h2>${escHtml(BOOK_WORDS.turn_off_heading)}</h2><p data-rule-held-silent>${escHtml(BOOK_WORDS.turn_off_held_silent)} <a href="/settings/change/rules.status?subject=${escHtml(r.id)}">${escHtml(BOOK_WORDS.turn_off_change_settings)}</a></p></section>`;
  }
  const pendingHtml = pendingTurnOffHtml(r);
  if (pendingHtml !== null) {
    return `<section id="turn-off"><h2>${escHtml(BOOK_WORDS.turn_off_heading)}</h2>${pendingHtml}</section>`;
  }
  const effect = controls.turnOffWait ?? WAIT_WORDS.wait_unknown;
  const label = WAIT_WORDS.rule_off(effect);
  const body =
    controls.keeper && controls.turnOffIntent !== null
      ? draftTurnOffForm(
          controls.turnOffIntent,
          "rules.status",
          "set",
          r.id,
          `<input type="hidden" name="v" value="&quot;shadow&quot;">`,
          label,
        )
      : `<p><a class="control" href="/settings/change/rules.status?subject=${escHtml(r.id)}">${escHtml(label)}</a></p>`;
  return `<section id="turn-off"><h2>${escHtml(BOOK_WORDS.turn_off_heading)}</h2>${body}</section>`;
}

function recordHtml(
  r: RuleRow,
  controls: { keeper: boolean; turnOffIntent: string | null; turnOffWait?: string },
): string {
  const c = r.custom;
  if (c === null) return "";
  const lines = [
    `<li>${escHtml(BOOK_WORDS.record_version(c.version))}</li>`,
    `<li>${escHtml(c.mode === "live" ? STATUS_WORDS.live : STATUS_WORDS.shadow)}</li>`,
    `<li>${escHtml(BOOK_WORDS.versions)}: ${escHtml(String(c.versions))}</li>`,
    `<li>${escHtml(c.previewed ? BOOK_WORDS.preview_ok : BOOK_WORDS.preview_none)}</li>`,
  ].join("");
  const edit =
    controls.keeper && r.status !== "off"
      ? `<a class="control" href="/rules/${escHtml(r.id)}/edit">${escHtml(BOOK_WORDS.edit)}</a>`
      : "";
  const effect = controls.turnOffWait ?? WAIT_WORDS.wait_unknown;
  const pendingHtml = pendingTurnOffHtml(r);
  const off =
    pendingHtml !== null
      ? pendingHtml
      : controls.keeper && r.status !== "off" && controls.turnOffIntent !== null
        ? draftTurnOffForm(controls.turnOffIntent, "rules.custom", "unset", r.id, "", WAIT_WORDS.rule_off(effect))
        : "";
  const promote =
    controls.keeper &&
    controls.turnOffIntent !== null &&
    pendingHtml === null &&
    c.mode === "shadow" &&
    r.status === "shadow" &&
    c.entry !== undefined
      ? renderPolicyEntryForm({
          key: "rules.custom",
          subject: r.id,
          value: { ...c.entry, status: "live" },
          intent: controls.turnOffIntent,
          id: "rule-promote",
          button: BOOK_WORDS.promote,
        })
      : "";
  return section(BOOK_WORDS.record, `<ul>${lines}</ul><p>${edit}</p>${promote}${off}`);
}

function noteOf(r: RuleRow): string {
  const text =
    r.status === "withdrawn"
      ? BOOK_WORDS.withdrawn_note
      : r.status === "not_adopted"
        ? BOOK_WORDS.not_adopted_note
        : r.status === "field_changed"
          ? BOOK_WORDS.field_changed_note
          : r.source === "lane" && r.status === "unavailable"
            ? r.id === "LR-10"
              ? BOOK_WORDS.recon_threshold_unavailable
              : BOOK_WORDS.last_unread_lane
            : "";
  return text === "" ? "" : `<p class="banner" role="note">${escHtml(text)}</p>`;
}

export function renderRulePage(
  book: RuleBook,
  r: RuleRow,
  live: LiveRead,
  controls: {
    keeper: boolean;
    turnOffIntent: string | null;
    turnOffWait?: string;
    inputReads?: ReadManagement | null;
    laneHits?: readonly LaneCountedHit[] | null;
    laneReason?: string;
  },
): { title: string; body: string } {
  const configGap = configRecorderWords(r);
  const cov = coverageWords(r.coverage, r.collectors.length > 0, r.id === "V-046" ? null : skippedOf(r));
  const tech =
    r.techniques.length === 0
      ? `<p>${escHtml(BOOK_WORDS.techniques_none)}</p>`
      : `<ul>${r.techniques.map((t) => `<li><code>${escHtml(t)}</code> ${escHtml(techniqueName(t))}</li>`).join("")}</ul>`;
  const changelog =
    r.changelog.length === 0
      ? ""
      : section(BOOK_WORDS.changelog, `<ul>${r.changelog.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul>`);
  const facts = `<p class="meta">${escHtml(SOURCE_WORDS[r.source])}. ${escHtml(severityWords(r))}. ${statusHtml(r)}.${r.unavailable === undefined ? ` ${escHtml(BOOK_WORDS.col_tested)}: ${escHtml(publicTestWords(r))}.` : ""}</p>`;
  const body = [
    `<p><a href="/rules">${escHtml(BOOK_WORDS.back)}</a></p>`,
    `<h1>${escHtml(r.title)} <code>${escHtml(r.id)}</code></h1>`,
    `<p class="lede">${escHtml(r.what)}</p>`,
    facts,
    noteOf(r),
    // The result leads; the checks, their input reads and the history are its reference.
    section(
      BOOK_WORDS.findings,
      findingsHtml(book, r, controls.laneHits) + (controls.laneReason ? `<p>${escHtml(controls.laneReason)}</p>` : ""),
    ),
    section(BOOK_WORDS.checks, checksHtml(book, r)),
    section(
      BOOK_WORDS.coverage,
      r.source === "lane"
        ? `<p>${laneCoverageHtml(r, true, book.latestLaneCycle)}</p>${configGap === null ? "" : `<p>${escHtml(configGap)}</p>`}`
        : `<p>${escHtml(cov.text)}</p>${gridHtml(book, r)}`,
    ),
    ruleInputCoverageHtml(r, controls.inputReads ?? null),
    section(BOOK_WORDS.history, laneHourHtml(book, r) + historyHtml(book, r)),
    section(BOOK_WORDS.fed, fedHtml(r, live)),
    section(BOOK_WORDS.techniques, tech),
    section(BOOK_WORDS.fix, fixHtml(book, r)),
    changelog,
    turnOffSection(r, controls),
    recordHtml(r, controls),
  ].join("");
  return { title: r.title, body };
}
