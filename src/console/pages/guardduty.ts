import { guardDutyHeldOutOfCases } from "../../intel/cases.js";
import { GUARD_DUTY_FINDING_ID, guardDutyTypeName } from "../../model/guardduty.js";
import { FindingId } from "../../model/primitives.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { EvidenceView } from "../../rules/evidence-view.js";
import type { GuardDutyBoard, NativeGuardDutyFinding } from "../model/guardduty.js";
import { GUARD_DUTY_WORDS as GW } from "../words/guardduty.js";

const GROUPS_SHOWN = 12;
const LINKS_PER_GROUP = 8;
const SCOPES_SHOWN = 30;

function stamp(value: string): string {
  return `<time datetime="${escHtml(value)}">${escHtml(value)}</time>`;
}

function nativeId(value: string | undefined): string {
  return value !== undefined && GUARD_DUTY_FINDING_ID.test(value) ? `<code>${escHtml(value)}</code>` : "Unknown";
}

export function guardDutyDetail(view: EvidenceView, carried: boolean): string {
  const facts = new Map(view.facts.map((fact) => [fact.field, fact.value]));
  if (facts.get("native_provider") !== "guardduty") return "";
  const field = (key: string) => escHtml(facts.get(key) ?? "Unknown");
  const scope = [field("native_account"), field("native_region")].join(" · ");
  const time =
    facts.get("native_backlog") === "true"
      ? "Backlog"
      : facts.has("native_last_activity") && facts.get("native_activity_unknown") === "false"
        ? GW.recent_activity
        : "Activity time unknown";
  const state = facts.get("native_open");
  const type = facts.get("native_type");
  const fields = [
    ["Native ID", field("native_id")],
    ["Native type", type === undefined ? "Unknown" : escHtml(guardDutyTypeName(type))],
    ["Provider scope", scope],
    ["Provider severity", field("gd_severity")],
    ["Provider record", state === "true" ? "Open" : state === "false" ? "Archived" : "Unknown"],
    ["Created", field("native_created_at")],
    ["Updated", field("native_updated_at")],
    ["Activity first seen", field("native_first_activity")],
    ["Activity last seen", field("native_last_activity")],
  ];
  // Only records held out of cases by intel/cases.ts get no-case review guidance here, so the page and cases agree.
  const held =
    state === "true"
      ? guardDutyHeldOutOfCases({
          check: facts.get("check"),
          before_install: facts.get("before_install") === "true",
          native_activity_unknown: facts.get("native_activity_unknown") === "true",
        })
      : null;
  const review =
    held === null
      ? ""
      : `<p data-case-hold="${held}">${escHtml(held === "before_install" ? GW.before_install_review : GW.activity_unknown_review)}</p>`;
  return `<section class="card"><h2>GuardDuty record</h2><p>${time}${carried ? " · carried from the previous read" : ""}. ${escHtml(GW.record_note)}</p>${review}<dl class="facts">${fields
    .map(([label, value]) => `<div><dt>${label}</dt><dd>${value}</dd></div>`)
    .join("")}</dl></section>`;
}

export function guardDutyPanel(
  data: GuardDutyBoard,
  rows: DashboardInput["findings"],
  accounts: DashboardInput["accounts"],
  grouped: boolean,
): string {
  const groups = new Map<string, NativeGuardDutyFinding[]>();
  for (const row of rows) {
    if (row.state === "UNOBSERVED" || row.state === "RESOLVED") continue;
    const f = data.native.get(row.fid);
    if (f?.open !== true || f.group === undefined) continue;
    const members = groups.get(f.group) ?? [];
    members.push(f);
    groups.set(f.group, members);
  }
  const groupedRecords = [...groups.values()].reduce((n, members) => n + members.length, 0);
  const groupedSummary =
    groupedRecords === 0
      ? ""
      : `<p>${groupedRecords} listed ${groupedRecords === 1 ? "record" : "records"} in ${groups.size} ${groups.size === 1 ? "group" : "groups"} by type and resource.</p>`;
  const repeated = grouped ? [...groups.values()].filter((members) => members.length > 1) : [];
  const repeats = repeated
    .slice(0, GROUPS_SHOWN)
    .map(([first, ...rest]) => {
      if (first === undefined) return "";
      const list = [first, ...rest]
        .slice(0, LINKS_PER_GROUP)
        .map((f) => {
          const id = FindingId.safeParse(f.fid);
          return id.success
            ? `<li><a href="/${id.data}">${f.id === undefined ? "Open finding" : nativeId(f.id)}</a>${f.last === undefined ? "" : ` · ${stamp(f.last)}`}</li>`
            : "";
        })
        .join("");
      const more = rest.length + 1 > LINKS_PER_GROUP ? `<p>${escHtml(GW.more_in_group)}</p>` : "";
      return `<details><summary>${escHtml(first.type ?? "")} · ${escHtml(first.region ?? "")} · ${rest.length + 1} findings for one resource</summary><ul>${list}</ul>${more}</details>`;
    })
    .join("");
  const columns = ["counted", "listed", "fetched", "triaged"] as const;
  const countCells = (counts: readonly (number | null)[]) => counts.map((n) => `<td>${n ?? "Unknown"}</td>`).join("");
  const agrees = (row: GuardDutyBoard["parity"][number]) =>
    row.complete && row.counted !== null && columns.every((key) => row[key] === row.counted);
  const mismatches = data.parity.filter((r) => !agrees(r));
  const shown = mismatches.slice(0, SCOPES_SHOWN);
  const incomplete = shown.some((r) => !r.complete);
  // A region where GuardDuty listed nothing and nothing is on the board says one thing: said once, not a row each.
  const quiet = data.parity.filter(
    (r) => r.complete && r.counted === 0 && r.listed === 0 && r.fetched === 0 && (r.triaged ?? 0) === 0,
  );
  if (shown.length === 0 && !grouped && data.parity.length > 0) {
    const count = data.parity.reduce((sum, row) => sum + (row.counted ?? 0), 0);
    const off = data.off === 0 ? "" : `<p>${escHtml(GW.off(data.off, quiet.length))}</p>`;
    return `<section class="card" aria-label="GuardDuty triage"><p>${escHtml(GW.summary(count))} · <a href="/findings?rule=V-019">${GW.open_findings}</a></p>${groupedSummary}${off}</section>`;
  }
  const totals = shown
    .map((r) => {
      const counts = columns.map((key) => r[key]);
      const status = !r.complete
        ? "Read incomplete"
        : counts.includes(null)
          ? GW.comparison_gap
          : counts.every((n) => n === r.counted)
            ? "Counts agree"
            : "Counts differ";
      const account = accounts.find((a) => a.id === r.account) ?? { id: r.account };
      return `<tr><td>${accountCell(account)}</td><td>${escHtml(r.region)}</td>${countCells(counts)}<td>${status}</td></tr>`;
    })
    .join("");
  const limits = `<p class="muted">${escHtml(GW.other_services)}</p>`;
  if (totals === "" && repeats === "" && groupedSummary === "") {
    if (data.off > 0)
      return `<section class="card" aria-label="GuardDuty triage"><h2>GuardDuty triage</h2><p>${escHtml(GW.off(data.off, quiet.length))}</p>${limits}</section>`;
    if (quiet.length > 0)
      return `<section class="card" aria-label="GuardDuty triage"><h2>GuardDuty triage</h2><p>${escHtml(GW.quiet(quiet.length))}</p>${limits}</section>`;
    return "";
  }
  const all = columns.map((key) =>
    shown.reduce<number | null>((sum, r) => {
      const n = r[key];
      return sum === null || n === null ? null : sum + n;
    }, 0),
  );
  const footer =
    shown.length < 2
      ? ""
      : `<tfoot><tr><th colspan="2">Scopes shown</th>${countCells(all)}<td>${incomplete ? "Includes incomplete reads" : ""}</td></tr></tfoot>`;
  const scopes =
    mismatches.length > shown.length ? `<p>${escHtml(GW.scopes_shown(shown.length, mismatches.length))}</p>` : "";
  const table =
    totals === ""
      ? ""
      : `<p>${escHtml(GW.counted)}${quiet.length === 0 ? "" : ` ${escHtml(GW.quiet(quiet.length))}`}</p><div class="scroll"><table><thead><tr><th>Account</th><th>Region</th><th>Provider count</th><th>Listed</th><th>Details read</th><th>On board</th><th>Comparison</th></tr></thead><tbody>${totals}</tbody>${footer}</table></div>${scopes}`;
  const more =
    repeated.length > GROUPS_SHOWN ? `<p>${escHtml(GW.groups_shown(GROUPS_SHOWN, repeated.length))}</p>` : "";
  return `<section class="card" aria-label="GuardDuty triage"><h2>GuardDuty triage</h2>${shown.length === 0 ? "" : `<p class="warn">${GW.reconcile}</p>`}${data.off === 0 ? "" : `<p>${escHtml(GW.off(data.off, quiet.length))}</p>`}${groupedSummary}${table}${repeats}${more}${limits}</section>`;
}
