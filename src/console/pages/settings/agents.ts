import {
  AGENT_MODEL_ALLOW,
  AGENT_MODEL_SERVING,
  AGENT_ROLES,
  type AgentRole,
  agentModelChoices,
  agentModelNeedsProfile,
  MODEL_OFF,
} from "../../../authority/kernel/policykeys/intel.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { type CheckAnswer, REASON_WORDS } from "../../../checks/catalogue.js";
import { preferredRoute, routeOf } from "../../../model/bedrock-serving.js";
import { escHtml } from "../../../render/html-escape.js";
import { type AgentsKnown, agentsStatusOf } from "../../model/live-state.js";
import { modelPreview } from "../../words/agents.js";
import { SUBJECT_WORDS, AGENTS_WORDS as W } from "../../words/settings.js";
import { whenUtc } from "../clusters.js";

// (4.6 and 5.2 item 2): Settings › Agents, beyond its policy rows.

export const AGENTS_CHECK_FORM = "agents-bedrock-check";
export const AGENTS_CHECK_ACTION = "/settings/agents/check";

export interface AgentsSectionInput {
  readonly preview?: boolean;
  readonly policy: Readonly<Record<string, Json>>;
  readonly checkIntent: string | null;
  readonly check: CheckAnswer | null;
  readonly checkable: boolean;
  /** The hub's home region, where the agents' calls start; null when the console has not read it. */
  readonly region: string | null;
  readonly checkFailed?: boolean;
  /**
   * The agents as the latest run's live record says they are: its agents line, `unread` when the console could not
   * read the record, `none` (or absent) when no run has written one.
   */
  readonly live?: AgentsLive;
}

/** The latest run's agents line, as Settings reads it. */
export type AgentsLive = AgentsKnown;

/** The model a role calls: its signed choice, or the release's preferred model for it. */
export function roleModel(policy: Readonly<Record<string, Json>>, role: AgentRole): string {
  const map = policy["agents.models"];
  const chosen =
    map !== null && typeof map === "object" && !Array.isArray(map) ? (map as Record<string, Json>)[role] : undefined;
  return typeof chosen === "string" ? chosen : (AGENT_MODEL_ALLOW[role][0] as string);
}

/**
 * The id a role calls from the hub's region: its signed choice, or with none its preferred model's route there, the
 * route the gate grants and the run takes (src/run/agents/step.ts modelFor); `off` where an unsigned role has no route.
 * With the region unread, the choice itself: the console then names no route it has not computed.
 */
export function roleCall(policy: Readonly<Record<string, Json>>, role: AgentRole, region: string | null): string {
  const choice = roleModel(policy, role);
  if (isSigned(policy, role) || region === null) return choice;
  const route = preferredRoute(AGENT_MODEL_SERVING, choice, region, policy["agents.allow_global_profile"] === true);
  return route.ok ? route.route.invoke : MODEL_OFF;
}

/**
 * A role's model as a page shows it: the id it calls, or Off. With the region unread, a profile-only model is named
 * with its profile, never as a bare id the release does not allow.
 */
export function roleModelHtml(policy: Readonly<Record<string, Json>>, role: AgentRole, region: string | null): string {
  const model = roleCall(policy, role, region);
  if (model === MODEL_OFF) return escHtml(W.role_off);
  const waits = region === null && !isSigned(policy, role) && agentModelNeedsProfile(model);
  return `<code>${escHtml(model)}</code>${waits ? ` ${escHtml(W.via_profile)}` : ""}`;
}

function isSigned(policy: Readonly<Record<string, Json>>, role: AgentRole): boolean {
  const map = policy["agents.models"];
  return (
    map !== null &&
    typeof map === "object" &&
    !Array.isArray(map) &&
    typeof (map as Record<string, Json>)[role] === "string"
  );
}

export function centsWords(cents: number): string {
  const d = cents / 100;
  return Number.isInteger(d) ? `$${d.toLocaleString("en-US")}` : `$${d.toFixed(2)}`;
}

const num = (v: Json | undefined): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const DAYS_IN_MONTH = 31;

function checkCell(role: AgentRole, check: CheckAnswer | null): string {
  if (check === null) return escHtml(W.not_checked);
  // Only the four role rows are drawn; an answer item names a role by its subject, matched against the closed list.
  const item = check.items.find((i) => i.subject === role);
  if (item === undefined) return escHtml(W.not_known);
  const reason = escHtml(REASON_WORDS[item.reason]);
  const detail = item.detail === undefined ? "" : ` <code>${escHtml(item.detail)}</code>`;
  switch (item.status) {
    case "done":
      return `<span class="ok">${escHtml(W.reachable)}</span>${detail}`;
    case "needed":
      return `<span class="warn">${escHtml(W.needs_access)}</span>${detail}. ${reason}`;
    default:
      return `${escHtml(W.not_known)}${detail}. ${reason}`;
  }
}

function modelsTable(input: AgentsSectionInput): string {
  const roleWords = SUBJECT_WORDS["agents.models"] ?? {};
  const note = modelPreview(input.preview);
  const rows = AGENT_ROLES.map((role) => {
    const shown = roleModelHtml(input.policy, role, input.region);
    const allowed = agentModelChoices(role)
      .map((m) => `<code>${escHtml(m)}</code>`)
      .join(", ");
    return {
      role: escHtml(roleWords[role] ?? role),
      shown,
      check: checkCell(role, input.check),
      allowed: `<dt>${escHtml(roleWords[role] ?? role)}</dt><dd>${allowed}${note}</dd>`,
    };
  });
  // One answer for every role (nothing checked yet) is said once under the table, not four times in a column.
  const same = rows.every((r) => r.check === rows[0]?.check);
  const head = `<th>${escHtml(W.role)}</th><th>${escHtml(W.model)}</th>${same ? "" : `<th>${escHtml(W.bedrock)}</th>`}`;
  const body = rows
    .map((r) => `<tr><td>${r.role}</td><td>${r.shown}${note}</td>${same ? "" : `<td>${r.check}</td>`}</tr>`)
    .join("");
  const once = same && rows[0] !== undefined ? `<p class="muted">${escHtml(W.bedrock)}: ${rows[0].check}</p>` : "";
  // What the release allows is reference, not state: it sits behind one disclosure under the table.
  return `<h3>${escHtml(W.models)}</h3><div class="scroll"><table class="models"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>${once}<details class="fold"><summary>${escHtml(W.allowed_fold)}</summary><dl class="kv">${rows.map((r) => r.allowed).join("")}</dl></details>`;
}

// The regions each role's profile may process a call in from the hub's region, from the release's table: a prerequisite
// no probe can measure, so it is named, never checked.
function destinationsNote(input: AgentsSectionInput): string {
  if (input.region === null) return "";
  const region = input.region;
  const allowGlobal = input.policy["agents.allow_global_profile"] === true;
  const items = [...new Set(AGENT_ROLES.map((role) => roleCall(input.policy, role, region)))]
    .filter((id) => id !== MODEL_OFF)
    .flatMap((id) => {
      const r = routeOf(AGENT_MODEL_SERVING, id, region, allowGlobal);
      return r.ok && r.route.kind === "geo"
        ? [`<li><code>${escHtml(id)}</code> ${escHtml(W.routes_to)} ${escHtml(r.route.destinations.join(", "))}</li>`]
        : [];
    });
  if (items.length === 0) return "";
  return `<p class="setting-states">${escHtml(W.destinations)}</p><ul class="destinations">${items.join("")}</ul>`;
}

function checkLine(input: AgentsSectionInput): string {
  const c = input.check;
  const facts: string[] = [];
  if (c?.status === "limited") facts.push(escHtml(W.limited));
  else if (input.checkFailed === true) facts.push(escHtml(W.no_answer));
  if (c !== null && c.at !== null)
    facts.push(`${escHtml(W.checked_at)} <time datetime="${escHtml(c.at)}">${escHtml(whenUtc(c.at))}</time>.`);
  if (c?.probes !== undefined) facts.push(`${escHtml(W.probes)}: ${c.probes.used}.`);
  const said = facts.length === 0 ? "" : `<p class="setting-states">${facts.join(" ")}</p>`;
  if (!input.checkable) return `${said}<p>${escHtml(W.cannot_check)}</p>`;
  if (input.checkIntent === null) return said;
  return `${said}<form method="post" action="${AGENTS_CHECK_ACTION}" class="inline"><input type="hidden" name="intent" value="${escHtml(input.checkIntent)}"><button type="submit">${escHtml(W.check)}</button></form>`;
}

// The budgets as one ceiling and the parts it is made of: the day's work, the chat, and the reserve kept for the most
// urgent cases, which may be spent on top of the other two. The most a day can cost is all three; each is a row below.
function budgetList(policy: Readonly<Record<string, Json>>): string {
  const day = num(policy["agents.budget.day_usd"]);
  const chat = num(policy["agents.budget.chat_day_usd"]);
  const reserve = num(policy["agents.budget.attack_reserve_usd"]);
  const all = day + chat + reserve;
  const money = (cents: number): string => `${centsWords(cents)} ${W.a_day}`;
  const line = W.ceiling(money(all), centsWords(all * DAYS_IN_MONTH), money(day), money(chat), money(reserve));
  return `<h3>${escHtml(W.budget)}</h3><p class="setting-states">${escHtml(line)}</p>`;
}

// The agents' state in the head and sentence every page uses (model/live-state.ts agentsStatusOf).
function stateHtml(input: AgentsSectionInput): string {
  const st = agentsStatusOf(input.policy["llm.enabled"] !== false, input.live ?? { kind: "none" });
  const note = modelPreview(input.preview && st.head.startsWith("AI agents: on"));
  return `<div class="setting-head"><h3>${escHtml(st.head)}${note}</h3></div><p class="setting-value">${escHtml(st.line)}${note}</p>`;
}

export function agentsSection(input: AgentsSectionInput): string {
  const head = stateHtml(input);
  return `<div class="setting" id="s-agents">${head}${modelsTable(input)}${destinationsNote(input)}${checkLine(input)}${budgetList(input.policy)}</div>`;
}
