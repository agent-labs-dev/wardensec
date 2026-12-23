import { EVENT_FAMILY_KEYS, EventNeed, parseEventNeed } from "../../model/event.js";
import { RECON_KEYS, WRITE_NAMES } from "../../model/lane-forward.js";
import type { ReadManagement, ReadManagementScope } from "../../model/read-management.js";
import { escHtml } from "../../render/dashboard.js";
import type { RuleNeed } from "../../rules/types.js";
import { RULE_INPUT_WORDS as W } from "../words/rule-input-coverage.js";
import type { RuleRow } from "./rules.js";

const selected = new Set(RECON_KEYS);
const objectData = new Set<string>(EVENT_FAMILY_KEYS.object_data);

const writeNames = new Set(WRITE_NAMES);
const writes = new Set<string>(
  Object.values(EVENT_FAMILY_KEYS)
    .flat()
    .filter((call) => writeNames.has(call.split("|")[1] ?? "")),
);

function declaredCalls(needs: readonly RuleNeed[]): readonly string[] {
  return needs.flatMap((need) => {
    const parsed = EventNeed.safeParse(need);
    if (!parsed.success) return [];
    const { family, name } = parseEventNeed(parsed.data);
    return EVENT_FAMILY_KEYS[family].filter((key) => name === undefined || key.endsWith(`|${name}`));
  });
}

function delivery(row: ReadManagementScope, observed: boolean): string {
  if (row.selection !== "selected") return W.selection[row.selection];
  if (row.trail !== "configured") return W.trail[row.trail];
  if (row.source !== "configured") return W.forwarder[row.source];
  if (row.destination !== "configured") return W.destination[row.destination];
  if (!row.lane_complete) return W.partial;
  return observed ? W.received : W.unseen;
}

function managementPart(reads: ReadManagement | null, actions: ReadonlySet<string>): string {
  if (reads === null) return `<p>${escHtml(W.no_scope)}</p>`;
  const scope = `<p>${escHtml(W.scope_count(reads.rows.length, reads.total))}</p>`;
  if (reads.rows.length === 0) return scope;
  const rows = reads.rows.map((row) => {
    const counts = row.observed.filter(({ action }) => actions.has(action));
    const list = counts.map(({ action, count }) => `<li><code>${escHtml(action)}</code> × ${count}</li>`).join("");
    return `<tr data-account="${escHtml(row.account)}" data-region="${escHtml(row.region)}"><td>${escHtml(row.account)}</td><td>${escHtml(row.region)}</td><td>${escHtml(delivery(row, counts.length > 0))}${list === "" ? "" : `<ul>${list}</ul>`}</td></tr>`;
  });
  return `<p>${escHtml(W.lead)}</p>${scope}<div class="scroll"><table><thead><tr><th>${escHtml(W.account)}</th><th>${escHtml(W.region)}</th><th>${escHtml(W.result)}</th></tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}

export function ruleInputCoverageHtml(rule: RuleRow, reads: ReadManagement | null): string {
  const needs = [...rule.needs, ...(rule.optionalInputNeeds ?? [])];
  const calls = rule.inputCalls ?? declaredCalls(needs);
  // Credential use, Region spread and read bursts can each consume any selected read.
  const inputs = ["LR-02", "LR-09", "LR-10"].includes(rule.id) ? [...selected] : calls;
  const readsForRule = new Set(inputs.filter((call) => selected.has(call)).map((call) => call.replace("|", ":")));
  const part = (title: string, html: string): string => `<h3>${escHtml(title)}</h3>${html}`;
  const unmeasured = `<p>${escHtml(W.unmeasured)}</p>`;
  const parts = [
    readsForRule.size === 0 ? "" : part(W.management_reads, managementPart(reads, readsForRule)),
    needs.includes("ev:write_sample") || calls.some((call) => writes.has(call))
      ? part(W.management_writes, unmeasured)
      : "",
    needs.includes("ev:defend") ||
    (rule.source === "lane" && rule.id !== "LR-10") ||
    calls.some((call) => !selected.has(call) && !objectData.has(call) && !writes.has(call))
      ? part(W.other_events, unmeasured)
      : "",
    calls.some((call) => objectData.has(call)) ? part(W.data, unmeasured) : "",
  ].join("");
  return parts === "" ? "" : `<section id="input-coverage"><h2>${escHtml(W.title)}</h2>${parts}</section>`;
}
