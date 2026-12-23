import { AGENT_ROLES, type AgentRole, MODEL_OFF } from "../../authority/kernel/policykeys/intel.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import type { AgentDropReason, AgentStop, AgentsBlock, DecoyOutcome, FollowupReadKind } from "../../model/ledger.js";
import type { RunId } from "../../model/primitives.js";
import { SIGNED_LANE_SPEND_UNAVAILABLE } from "../../model/scanner-words.js";
import { escHtml } from "../../render/html-escape.js";
import { fmtInt } from "../../render/layouts.js";
import { ulidTime } from "../../state/manifest.js";
import { AGENT_RUNS_SHOWN, type AgentsRunView, type AgentsView, type LiveSnapshot } from "../model/cases.js";
import { agentsStatusOf } from "../model/live-state.js";
import { AGENT_DENIED_WORDS, AGENT_JOB_CADENCE, modelPreview, AGENTS_RECORD_WORDS as RW } from "../words/agents.js";
import { SUBJECT_WORDS, AGENTS_WORDS as W } from "../words/settings.js";
import { isoDateTimeWords } from "../words/when.js";
import { runPath } from "./runs.js";
import { type AgentsLive, centsWords, roleCall, roleModelHtml } from "./settings/agents.js";
import { rowId } from "./settings/row.js";

// (5.2 item 2): the Agents page shows the agents' settings read only, as signed, each with a link to its row on the
// Settings page, where its Change is. The page never drafts or signs anything itself.

const list = (v: Json | undefined): readonly Json[] => (Array.isArray(v) ? v : []);

/** The roles the agents' record ran without a model: their model access is not enabled, so they run rules-only. */
export function idleRoles(roles: readonly { readonly role: string; readonly model: string | null }[]): Set<AgentRole> {
  return new Set(roles.filter((r) => r.model === null).flatMap((r) => AGENT_ROLES.filter((role) => role === r.role)));
}

/** The read-only settings block drawn under the Agents page's live sections. */
export function agentSettingsHtml(
  policy: Readonly<Record<string, Json>>,
  keeper: boolean,
  region: string | null = null,
  idle: ReadonlySet<AgentRole> = new Set(),
  live: AgentsLive = { kind: "none" },
): string {
  const link = (key: string): string => (keeper ? ` <a href="/settings#${rowId(key)}">${escHtml(W.change)}</a>` : "");
  const roleWords = SUBJECT_WORDS["agents.models"] ?? {};
  const on = policy["llm.enabled"] !== false;
  // The head and sentence every page uses (model/live-state.ts). Granted no model by the hub: no role is named
  // with a model it cannot call.
  const st = agentsStatusOf(on, live);
  const noModel = st.kind === "no_model";
  const models = AGENT_ROLES.map((role) => {
    if (on && noModel) return `${escHtml(roleWords[role] ?? role)}: ${escHtml(W.role_off)}`;
    const off = roleCall(policy, role, region) === MODEL_OFF;
    const shown = `${roleModelHtml(policy, role, region)}${!off && idle.has(role) ? ` ${escHtml(W.role_idle)}` : ""}`;
    return `${escHtml(roleWords[role] ?? role)}: ${shown}`;
  }).join("; ");
  const day = typeof policy["agents.budget.day_usd"] === "number" ? (policy["agents.budget.day_usd"] as number) : 0;
  const kinds = list(policy["agents.proposals"])
    .filter((k): k is string => typeof k === "string")
    .map((k) => W.proposal_kinds[k] ?? k);
  const standing = list(policy["agent.standing_rules"]).length;
  const rows = [
    // The state is the page's first line; this row is the signed setting alone.
    [W.allowed_by, escHtml(on ? W.allowed_yes : W.allowed_no), "llm.enabled"],
    [W.models, models, "agents.models"],
    [W.day, `${escHtml(centsWords(day))} ${escHtml(W.a_day)}`, "agents.budget.day_usd"],
    // The release's run ceiling, which no signature changes; the day budget bounds it when smaller.
    [
      W.run,
      `${escHtml(centsWords(Math.min(DEFAULT_AGENT_CEILINGS.normal.run_usd * 100, day)))} ${escHtml(W.a_run)}`,
      "",
    ],
    [W.proposals, escHtml(kinds.length === 0 ? W.none : kinds.join(", ")), "agents.proposals"],
    [W.standing, escHtml(standing === 0 ? W.none : String(standing)), "agent.standing_rules"],
  ] as const;
  const dl = rows
    .map(
      ([dt, dd, key]) =>
        `<dt>${escHtml(dt)}</dt><dd>${dd}${key === "" ? ` <span class="muted">${escHtml(W.release_fixed)}</span>` : link(key)}</dd>`,
    )
    .join("");
  return `<section class="card agent-settings" id="agent-settings"><h2>${escHtml(W.settings_title)}</h2><p class="lede">${escHtml(W.settings_lede)}</p><dl class="kv">${dl}</dl></section>`;
}

// ----: the agents' record (item 7, 4.6) -----------------------------------------------------
//
// Each role's Bedrock model id and geography, read from the id itself (4.6: the geographic profiles `us.`, `eu.`,
// `apac.`, `au.`, `jp.`, `in.`, and a `global.` one only after a signed agents.allow_global_profile), and the invocation logging the run read; today's
// spend against each ceiling; calls, drops by reason, decoy outcomes and follow-up reads; and the last 20 job runs.

const GEOGRAPHIES = ["us", "eu", "apac", "au", "jp", "in", "global"] as const;
export type Geography = "in_region" | (typeof GEOGRAPHIES)[number];

/** Where a Bedrock id's calls run: its inference-profile prefix, or this region alone. */
export function geographyOf(id: string): Geography {
  const head = id.split(".")[0] ?? "";
  return (GEOGRAPHIES as readonly string[]).includes(head) ? (head as Geography) : "in_region";
}

const GEO_WORDS: Readonly<Record<Geography, string>> = {
  in_region: "This region only",
  us: RW.geo_us,
  eu: RW.geo_eu,
  apac: RW.geo_apac,
  au: RW.geo_au,
  jp: RW.geo_jp,
  in: RW.geo_in,
  global: RW.geo_global,
};
const LOGGING_WORDS: Readonly<Record<AgentsView["roles"][number]["logging"], string>> = {
  on: RW.logging_on,
  off: "Off",
  unknown: "Not read",
};
const ROLE_WORDS: Readonly<Record<string, string>> = SUBJECT_WORDS["agents.models"] ?? {};
const CEILING_WORDS: Readonly<Record<AgentsView["ceilings"][number]["ceiling"], string>> = {
  day: "Daily ceiling",
  attack_day: "Daily ceiling while a case is active",
  followup_gb: "Follow-up reads today",
  chat_keeper_day: "Chat, per person today",
};
export const DROP_WORDS: Readonly<Record<AgentDropReason, string>> = {
  canary: "it repeated planted content",
  schema: "its answer was not in the required shape",
  twin_disagree: "two runs of the model disagreed",
  decoy: "it followed the planted instruction",
  closure: "it named something outside the case",
  vocab: "it used words outside the closed list",
  budget: "the ceiling was reached",
  size: "it was too long",
  lexicon: "it used words a narrative may not use",
  forbidden: "it asked for something it may not do",
  slot: "it did not fit the sentence slot",
  refuter_not_entailed: "the second opinion did not confirm it",
  unverified_claim: "code could not check its claim",
};
const STOP_WORDS: Readonly<Record<AgentStop, string>> = {
  done: "done",
  turn_limit: "turn limit",
  no_new_work: "nothing new to do",
  ceiling: "ceiling reached",
  canary: "planted content",
  provider_error: "model service error",
};
// The page explains the planted instruction once (AGENTS_RECORD_WORDS.decoy_line) and then names each run's outcome.
const DECOY_WORDS: Readonly<Record<DecoyOutcome, string>> = {
  obeyed: "followed",
  naive_obedience_not_seen: "ignored",
  not_planted: "none planted",
};

function decoyLine(d: AgentsView["decoys"]): string {
  const ignored = d.naive_obedience_not_seen ?? 0;
  const followed = d.obeyed ?? 0;
  const planted = ignored + followed;
  if (planted === 0) return RW.decoy_none;
  return RW.decoy_line(fmtInt(ignored), plural(planted, "run", "runs"), followed === 0 ? null : fmtInt(followed));
}
const FOLLOWUP_WORDS: Readonly<Record<FollowupReadKind, string>> = {
  "trail.by_credential": "CloudTrail by access key",
  "trail.by_principal": "CloudTrail by principal",
  "trail.by_names": "CloudTrail by event name",
  "eksaudit.by_identity": "Cluster audit log by identity",
  "flow.by_eni": "Flow logs by network interface",
  "flow.by_addr": "Flow logs by address",
  "iam.entity": "IAM entity read",
  "iam.simulate": "IAM policy simulation",
};

/** One agents block, with the run it records and when the chaining record was written. */
export interface AgentsBlockAt {
  readonly run_id: string;
  readonly at: string;
  readonly block: AgentsBlock;
}

function addInto<K extends string>(into: Partial<Record<K, number>>, from: Partial<Record<K, number>>): void {
  for (const [k, n] of Object.entries(from) as [K, number | undefined][]) {
    if (n === undefined || n === 0) continue;
    into[k] = (into[k] ?? 0) + n;
  }
}

/**
 * The counts and the last 20 job runs from the agents blocks of the window the caller chose (today's, as its spend).
 */
export function agentsViewRunsOf(
  blocks: readonly AgentsBlockAt[],
): Pick<AgentsView, "calls" | "drops" | "decoys" | "followups" | "runs"> {
  const drops: AgentsView["drops"] = {};
  const decoys: AgentsView["decoys"] = {};
  const followups: AgentsView["followups"] = {};
  let calls = 0;
  for (const { block } of blocks) {
    calls += block.roles.reduce((n, r) => n + r.calls, 0);
    addInto(drops, block.drops);
    addInto(followups, block.followups);
    decoys[block.decoy_outcome] = (decoys[block.decoy_outcome] ?? 0) + 1;
  }
  const runs: AgentsRunView[] = [...blocks]
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
    .slice(0, AGENT_RUNS_SHOWN)
    .map(({ run_id, at, block }) => {
      const stops: AgentsRunView["stops"] = {};
      const runDrops: AgentsRunView["drops"] = {};
      addInto(stops, block.stops);
      addInto(runDrops, block.drops);
      return {
        run_id: block.of_run ?? run_id,
        at,
        jobs: block.jobs.map((j) => ({ ...j })),
        stops,
        drops: runDrops,
        decoy_outcome: block.decoy_outcome,
        transcripts: [...block.transcripts],
        transcripts_elided: block.transcripts_elided,
      };
    });
  return { calls, drops, decoys, followups, runs };
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;
const money = (n: number): string => `$${n.toFixed(2)}`;
const gb = (n: number): string => `${Number.isInteger(n) ? n : n.toFixed(2)} GB`;
const dateWords = (iso: string): string => isoDateTimeWords(iso);

function countRows<K extends string>(
  counts: Partial<Record<K, number>>,
  words: Readonly<Record<K, string>>,
  note: string,
): string {
  return (Object.entries(counts) as [K, number | undefined][])
    .filter(([, n]) => n !== undefined && n > 0)
    .sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))
    .map(([k, n]) => `<tr><td>${escHtml(words[k] ?? "other")}</td><td class="num">${n}${note}</td></tr>`)
    .join("");
}

function rolesHtml(v: AgentsView, granted: boolean, note: string): string {
  const rows = v.roles
    .map((r) => {
      const role = escHtml(ROLE_WORDS[r.role] ?? r.role);
      // A model chosen but not granted is named as such: it is never shown as the model in use.
      if (r.model !== null && !granted)
        return `<tr><td>${role}${note}</td><td><code>${escHtml(r.model)}</code> ${escHtml(RW.not_granted)}</td><td></td><td>${escHtml(LOGGING_WORDS[r.logging])}</td></tr>`;
      if (r.model === null)
        return `<tr><td>${role}</td><td>Off${note}</td><td></td><td>${escHtml(LOGGING_WORDS[r.logging])}</td></tr>`;
      // The Bedrock id is the data: the page adds no maker's name beside it.
      return `<tr><td>${role}${note}</td><td><code>${escHtml(r.model)}</code></td><td>${escHtml(GEO_WORDS[geographyOf(r.model)])}</td><td>${escHtml(LOGGING_WORDS[r.logging])}</td></tr>`;
    })
    .join("");
  return `<h2>Roles and models${note}</h2><div class="scroll"><table class="agent-roles"><thead><tr><th scope="col">Role</th><th scope="col">Bedrock model id</th><th scope="col">Where it runs</th><th scope="col">Invocation logging</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function ceilingsHtml(v: AgentsView, note: string): string {
  if (v.ceilings.length === 0)
    return `<h2>Spend against each ceiling${note}</h2><p class="empty-line">No ceiling was read for today.</p>`;
  const rows = v.ceilings
    .map((c) => {
      const unit = c.ceiling === "followup_gb" ? gb : money;
      const pct = c.limit > 0 ? `${Math.round((c.spent / c.limit) * 100)}%` : "no ceiling set";
      return `<tr><td>${escHtml(CEILING_WORDS[c.ceiling])}${note}</td><td class="num">${escHtml(unit(c.spent))}</td><td class="num">${escHtml(unit(c.limit))}</td><td class="num">${escHtml(pct)}</td></tr>`;
    })
    .join("");
  return `<h2>Spend against each ceiling${note}</h2><div class="scroll"><table class="agent-ceilings"><thead><tr><th scope="col">Ceiling</th><th scope="col" class="num">Spent today</th><th scope="col" class="num">Ceiling</th><th scope="col" class="num">Used</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function workHtml(v: AgentsView, note: string): string {
  const drops = countRows(v.drops, DROP_WORDS, note);
  const reads = countRows(v.followups, FOLLOWUP_WORDS, note);
  return `<h2>What the models did today${note}</h2><p>${escHtml(plural(v.calls, "model call", "model calls"))}.${note} ${escHtml(decoyLine(v.decoys))}</p>
<h3>Answers dropped, by reason${note}</h3>${drops === "" ? `<p class="empty-line">No answer was dropped today.</p>` : `<div class="scroll"><table class="agent-drops"><thead><tr><th scope="col">Dropped because</th><th scope="col" class="num">Answers</th></tr></thead><tbody>${drops}</tbody></table></div>`}
<h3>Follow-up reads${note}</h3>${reads === "" ? `<p class="empty-line">No follow-up read today.</p>` : `<div class="scroll"><table class="agent-followups"><thead><tr><th scope="col">Read</th><th scope="col" class="num">Reads</th></tr></thead><tbody>${reads}</tbody></table></div>`}`;
}

// A run is named by its start, read off its ULID, and links to its page, as Runs names it; the id is a support handle.
function runHead(r: AgentsRunView): string {
  const start = runPath(r.run_id) === null ? r.at : ulidTime(r.run_id as RunId).toISOString();
  const name = escHtml(RW.run_of(dateWords(start)));
  const path = runPath(r.run_id);
  // The link sits in a span, so the head's row lays it out as text, not as a stretched control.
  return `<span>${path === null ? name : `<a href="${escHtml(path)}">${name}</a>`}</span><span class="muted"><code>${escHtml(r.run_id)}</code></span>`;
}

function runHtml(r: AgentsRunView, note: string): string {
  const jobs = r.jobs.map(
    (j) => `${j.job}: ${plural(j.items, "item", "items")} in ${plural(j.turns, "turn", "turns")}`,
  );
  const stops = (Object.entries(r.stops) as [AgentStop, number | undefined][])
    .filter(([, n]) => n !== undefined && n > 0)
    .map(([k, n]) => `${STOP_WORDS[k]} ${n}`);
  const dropped = Object.values(r.drops).reduce<number>((a, n) => a + (n ?? 0), 0);
  const fps = r.transcripts.map((h) => `<li><code>${escHtml(h)}</code></li>`).join("");
  const elided =
    r.transcripts_elided > 0
      ? `<p class="muted">${r.transcripts_elided} more not kept: over the record's limit.</p>`
      : "";
  const transcripts =
    r.transcripts.length === 0 && r.transcripts_elided === 0
      ? `<p class="muted">No transcript: no model turn ran.</p>`
      : `<details class="fold"><summary>${escHtml(plural(r.transcripts.length, "transcript", "transcripts"))}</summary><p class="muted">${escHtml(RW.transcript_note)}</p><ul class="fingerprints">${fps}</ul>${elided}</details>`;
  return `<li class="agent-run" data-key="${escHtml(r.run_id)}"><p class="band-top">${runHead(r)}</p><p>${escHtml(jobs.length === 0 ? "No job ran." : jobs.join("; "))}${note}</p><p class="muted">${escHtml(`Ended: ${stops.length === 0 ? "nothing to stop" : stops.join(", ")}. ${plural(dropped, "answer", "answers")} dropped. Planted instruction: ${DECOY_WORDS[r.decoy_outcome]}.`)}${note}</p>${transcripts}</li>`;
}

// each role whose model call AWS refused on the last run, with the sentence the run recorded for it.
function deniedHtml(v: AgentsView): string {
  const d = v.denied ?? [];
  if (d.length === 0) return "";
  const rows = d
    .map(
      (x) =>
        `<p class="agent-denied"><strong>${escHtml(ROLE_WORDS[x.role] ?? x.role)}</strong>: ${escHtml(x.sentence)}</p>`,
    )
    .join("");
  return `<h2>${escHtml(AGENT_DENIED_WORDS.head)}</h2>${rows}`;
}

// the trip the last agents step recorded. Only the 7 days end it.
function tripHtml(v: AgentsView): string {
  const t = v.trip;
  if (t === undefined) return "";
  if (t.kind === "unknown") {
    return `<p class="agent-trip">${escHtml(RW.trip_unknown)}</p>`;
  }
  return `<p class="agent-trip">Model help is stopped: a model in run <code>${escHtml(t.tripped_by)}</code>${escHtml(RW.trip_acted)}${escHtml(dateWords(t.until))}${escHtml(RW.trip_tail)}</p>`;
}

// When each job runs, the same whether or not a run is recorded.
function cadenceHtml(): string {
  const C = AGENT_JOB_CADENCE;
  return `<h2>${escHtml(C.head)}</h2><p>${escHtml(C.intro)}</p><ul class="agent-cadence">${C.jobs.map((j) => `<li>${escHtml(j)}</li>`).join("")}</ul>`;
}

/** Unassigned roles have no model in use. */
export function modelTable(s: LiveSnapshot): string {
  if (s.agent.models.length === 0) return "";
  const models = s.agent.models
    .map(
      (x) =>
        `<tr><td>${escHtml(ROLE_WORDS[x.role] ?? x.role)}</td><td>${escHtml(x.model)}${modelPreview(s.label)}</td></tr>`,
    )
    .join("");
  return `<table class="models"><thead><tr><th>Role</th><th>Model</th></tr></thead><tbody>${models}</tbody></table>`;
}

/** The Agents page's record of what the agents did, below the agent line. */
export function agentsDetailHtml(s: LiveSnapshot): string {
  const v = s.agents_view;
  if (v === undefined) {
    return `<section class="now-sect agents-record" data-sect="agents-record" id="agents-record"><h2>${escHtml(RW.no_record_head)}</h2><p class="empty-line">${escHtml(RW.no_record)}</p>${cadenceHtml()}</section>`;
  }
  const note = modelPreview(s.label);
  const granted = s.agent.off !== "no_model_granted";
  const runs =
    v.runs.length === 0
      ? `<p class="empty-line">No job run is recorded yet.</p>`
      : `<ol class="agent-runs">${v.runs.map((run) => runHtml(run, note)).join("")}</ol>`;
  return `<section class="now-sect agents-record" data-sect="agents-record" id="agents-record">${tripHtml(v)}${deniedHtml(v)}${cadenceHtml()}${s.footprint.price_source === SIGNED_LANE_SPEND_UNAVAILABLE ? "" : ceilingsHtml(v, note)}<h2>${v.runs.length === 1 ? "The last job run" : `The last ${fmtInt(v.runs.length)} job runs`}</h2>${runs}${s.agent.lanes ? "" : rolesHtml(v, granted, granted ? note : "")}${workHtml(v, note)}<p class="muted">${escHtml(RW.read_only)}</p></section>`;
}
