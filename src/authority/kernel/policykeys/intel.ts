// The intelligence area: whether the model runs, which model each role calls, what the agents may spend and propose. The
// planner endpoint and trip clearance rows are added with their keys.
//
// Lowering an agent budget is restraint: code decides status (Principle 1), so less agent time quiets nothing. The
// exceptions are the attack reserve, and `agents.max_cases` or `agents.max_gb_scanned_day` below their defaults: they
// starve attack investigations as surely as the reserve, so they are quiet. A raise to twice the default is loud,
// beyond that root (24 h), and always within the cost rule (policykeys/cost.ts).
//
// This file imports only sibling kernel files.

import defaultsFile from "../data/defaults.json" with { type: "json" };
import alpha4 from "../data/model-compat-alpha4.json" with { type: "json" };
import type { Json } from "../strictjson.js";
import { costRule } from "./cost.js";
import { admitModelTarget, classifyModelTarget, isModelTarget } from "./model-target.js";
import {
  bool,
  cls,
  described,
  int,
  oneOf,
  type PolicyRowSpec,
  quietBounded,
  type RowVerdict,
  refuse,
  rootLong,
  stricter,
  type Transition,
  text,
} from "./row.js";

/**
 * The release's model allow list, per role (models.lock `roles.<role>.allow`; intel.test.ts holds the two equal).
 * The first id is the role's preferred model. A role's maker rule lives in the lock; the refuter's here is that it
 * never shares a maker with a drafting role.
 */
export const AGENT_MODEL_ALLOW: Readonly<Record<AgentRole, readonly string[]>> = Object.freeze({
  lead: Object.freeze(["anthropic.claude-opus-5-5"]),
  triage: Object.freeze(["anthropic.claude-haiku-5-5"]),
  hunt: Object.freeze(["anthropic.claude-sonnet-5-5", "anthropic.claude-opus-5-5"]),
  refuter: Object.freeze(["openai.gpt-oss-120b-1:0", "amazon.nova-pro-v1:0"]),
});

/** How Bedrock serves one allowed model (models.lock `serving`; src/model/bedrock-serving.ts reads it). */
export interface AgentModelServing {
  readonly on_demand: readonly string[];
  readonly reason?: string;
  readonly profiles: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>;
  readonly global: { readonly id: string; readonly sources: readonly string[] } | null;
  readonly lifecycle: { readonly state: "active" | "legacy"; readonly eol: string | null };
}

/**
 * How Bedrock serves every model a release has allowed: the frozen alpha.4 catalog. A role's choices come from the allow
 * list above, so a row only an older release allowed is read only to route and classify a choice signed under it.
 */
export const AGENT_MODEL_SERVING = alpha4.serving as unknown as Readonly<Record<string, AgentModelServing>>;

/**
 * The ids a role's choice may name: each allowed base model that some region serves on demand, its geographic profiles
 * and its global profile (which the gate takes only under a signed agents.allow_global_profile). A base model served
 * only through a profile is not choosable by its bare id.
 */
export function agentModelChoices(role: AgentRole): readonly string[] {
  return choicesOf(role, AGENT_MODEL_ALLOW, AGENT_MODEL_SERVING);
}

function choicesOf(
  role: AgentRole,
  allow: typeof AGENT_MODEL_ALLOW,
  serving: typeof AGENT_MODEL_SERVING,
): readonly string[] {
  return allow[role].flatMap((base) => {
    const m = serving[base];
    if (m === undefined) return [];
    return [
      ...(m.on_demand.length > 0 ? [base] : []),
      ...Object.keys(m.profiles).sort(),
      ...(m.global === null ? [] : [m.global.id]),
    ];
  });
}

/** The base model an allowed id calls: itself, or the model under its profile; null for an id no role allows. */
export function agentModelBase(id: string): string | null {
  return baseOf(id, AGENT_MODEL_SERVING);
}

function baseOf(id: string, serving: typeof AGENT_MODEL_SERVING): string | null {
  for (const [base, m] of Object.entries(serving)) {
    if (id === base || Object.hasOwn(m.profiles, id) || m.global?.id === id) return base;
  }
  return null;
}

/** Whether an id is an allowed base model that only an inference profile can call. */
export function agentModelNeedsProfile(id: string): boolean {
  return (AGENT_MODEL_SERVING[id]?.on_demand.length ?? 1) === 0;
}

export const AGENT_ROLES = Object.freeze(["lead", "triage", "hunt", "refuter"] as const);
export type AgentRole = (typeof AGENT_ROLES)[number];
const DRAFTING: readonly AgentRole[] = ["lead", "triage", "hunt"];

/** A role switched off. */
export const MODEL_OFF = "off";

/** The maker of a Bedrock model id: its first label after any inference-profile prefix (src/model/makers.ts). */
export function makerOf(id: string): string | null {
  const m = /^(?:(?:us|us-gov|eu|apac|au|jp|in|global)\.)?([a-z0-9-]+)\./.exec(id);
  return m === null ? null : (m[1] as string);
}

const LEGACY_ALLOW = Object.freeze({
  lead: Object.freeze([...alpha4.roles.lead.allow]),
  triage: Object.freeze([...alpha4.roles.triage.allow]),
  hunt: Object.freeze([...alpha4.roles.hunt.allow]),
  refuter: Object.freeze([...alpha4.roles.refuter.allow]),
});
const LEGACY_SERVING = alpha4.serving as unknown as typeof AGENT_MODEL_SERVING;
const MODEL_IDS = new Set(
  AGENT_ROLES.flatMap((role) => [...LEGACY_ALLOW[role], ...choicesOf(role, LEGACY_ALLOW, LEGACY_SERVING)]),
);

/** The model a role calls under a map of choices: the choice, or the preferred model. */
function effectiveModel(models: Readonly<Record<string, Json>>, role: AgentRole, allow = AGENT_MODEL_ALLOW): string {
  const chosen = models[role];
  return typeof chosen === "string" ? chosen : (allow[role][0] as string);
}

/**
 * Whether the refuter's model shares a maker with a drafting role's, under a map of choices and an allow list. A role
 * switched off drafts nothing and refutes nothing.
 */
export function refuterSameMaker(
  models: Readonly<Record<string, Json>>,
  allow: Readonly<Record<AgentRole, readonly string[]>> = AGENT_MODEL_ALLOW,
): boolean {
  const refuter = effectiveModel(models, "refuter", allow);
  if (refuter === MODEL_OFF) return false;
  const maker = makerOf(refuter);
  const drafters = DRAFTING.map((r) => effectiveModel(models, r, allow))
    .filter((m) => m !== MODEL_OFF)
    .map(makerOf);
  return maker === null || drafters.includes(maker);
}

// Toward the role's preferred model is loud; away from it, or off, is root (24 h). A model off the role's own allow
// list is out of bounds.
function modelsClassify(t: Transition): RowVerdict {
  const role = t.subject as AgentRole;
  const after = t.after as Readonly<Record<string, Json>>;
  const chosen = effectiveModel(after, role, LEGACY_ALLOW);
  if (chosen === MODEL_OFF) return refuterSameMaker(after, LEGACY_ALLOW) ? refuse("refuter_same_maker") : cls("root");
  // Unset, the role takes its preferred base model, which the gate routes for the home region; only a signed bare id
  // must be one a region serves on demand.
  const signed = typeof after[role] === "string";
  if (signed && LEGACY_SERVING[chosen]?.on_demand.length === 0 && LEGACY_ALLOW[role].includes(chosen))
    return refuse("model_needs_profile");
  if (signed && !choicesOf(role, LEGACY_ALLOW, LEGACY_SERVING).includes(chosen)) return refuse("row_out_of_bounds");
  if (refuterSameMaker(after, LEGACY_ALLOW)) return refuse("refuter_same_maker");
  // The preferred model through any of its regional routes is still the preferred model; a global profile, which may
  // route a call through any region, is root however it is reached.
  const preferred = baseOf(chosen, LEGACY_SERVING) === LEGACY_ALLOW[role][0] && !chosen.startsWith("global.");
  return preferred ? cls("loud") : cls("root");
}

const DEFAULTS = (defaultsFile as unknown as { keys: Readonly<Record<string, Json>> }).keys;

/**
 * An agent ceiling: lower restraint (quiet when `quietLower` says so for the value after), raise to twice the default
 * loud and beyond it root, each within the cost rule.
 */
function ceiling(key: string, quietLower: (after: number, def: number) => boolean) {
  const def = DEFAULTS[key] as number;
  return (t: Transition): RowVerdict => {
    const a = t.after as number;
    if (a < (t.before as number)) return quietLower(a, def) ? quietBounded() : cls("restraint");
    const own = a > 2 * def ? cls("root") : cls("loud");
    return stricter(own, costRule(key, t.before, t.after));
  };
}

/** What the agents may propose. */
export const PROPOSAL_KINDS = Object.freeze(["suppress", "harden", "lead"] as const);

const NEVER = (): boolean => false;
const ALWAYS = (): boolean => true;
const BELOW_DEFAULT = (a: number, d: number): boolean => a < d;

// The agents read their rows at use: every agents.* row names them as its reader.
function value(key: string, check: PolicyRowSpec["check"], classify: PolicyRowSpec["classify"]): PolicyRowSpec {
  return { key, shape: "value", check, classify, ...(key.startsWith("agents.") ? { reader: "agents" } : {}) };
}

/** The advisory fetch modes, most frequent first (model/config.ts ADVISORIES_FETCH_MODES). */
export const ADVISORIES_FETCH_ORDER = Object.freeze(["live", "hourly", "daily", "on_request"] as const);

// Less often is restraint the keeper chose for privacy or cost: quiet, and it ends a stale high. More often is loud:
// the hosts see more requests.
function fetchClassify(t: Transition): RowVerdict {
  const rank = (v: unknown) => ADVISORIES_FETCH_ORDER.indexOf(v as (typeof ADVISORIES_FETCH_ORDER)[number]);
  return rank(t.after) < rank(t.before) ? cls("loud") : quietBounded();
}

// The SBOM export is the one AWS job Warden starts. Turning it on is loud; turning it off takes the software lists
// away from matching, so it is quiet and time-boxed, as switching a sensor off is. Naming a member account as
// Inspector's administrator gives a Warden role reach there: root. Moving it back to the hub is loud.
const sbomExportClassify = (t: Transition): RowVerdict => (t.after === true ? cls("loud") : quietBounded());
const sbomAdminClassify = (t: Transition): RowVerdict => (t.after === "" ? cls("loud") : cls("root"));

const GATE = { shape: "value", applies: "gate" } as const;
const sbomAccount = described((v) => v === "" || (typeof v === "string" && /^[0-9]{12}$/.test(v)), {
  kind: "text",
  max: 12,
});

export const INTEL_ROWS: readonly PolicyRowSpec[] = [
  { ...GATE, key: "intel.advisories.fetch", check: oneOf(...ADVISORIES_FETCH_ORDER), classify: fetchClassify },
  { ...GATE, key: "intel.advisories.sbom_export", check: bool, classify: sbomExportClassify },
  { ...GATE, key: "intel.advisories.sbom_admin_account", check: sbomAccount, classify: sbomAdminClassify },
  // Off is restraint; on is root with the widening-row lock, since text then leaves for an outside endpoint.
  {
    key: "llm.enabled",
    shape: "value",
    check: bool,
    classify: (t) => (t.after === true ? rootLong() : cls("restraint")),
  },
  {
    key: "agents.models",
    shape: "map",
    subject: oneOf(...AGENT_ROLES),
    check: (v) => v === MODEL_OFF || (typeof v === "string" && MODEL_IDS.has(v) && text(/^\S+$/, 128)(v)),
    max_items: AGENT_ROLES.length,
    reader: "agents",
    classify: modelsClassify,
  },
  {
    key: "agents.model_target",
    shape: "map",
    subject: oneOf(...AGENT_ROLES),
    check: isModelTarget,
    reader: "agents",
    applies: "gate",
    max_items: AGENT_ROLES.length,
    classify: classifyModelTarget,
    admit: admitModelTarget,
    replay: "signed_before",
  },
  // A global inference profile may route a call through any region: on is root with the widening-row lock.
  value("agents.allow_global_profile", bool, (t) => (t.after === true ? rootLong() : cls("restraint"))),
  value("agents.budget.day_usd", int(0, 50_000), ceiling("agents.budget.day_usd", NEVER)),
  value("agents.budget.attack_reserve_usd", int(0, 50_000), ceiling("agents.budget.attack_reserve_usd", ALWAYS)),
  value("agents.budget.chat_day_usd", int(0, 50_000), ceiling("agents.budget.chat_day_usd", NEVER)),
  value("agents.max_cases", int(1, 12), ceiling("agents.max_cases", BELOW_DEFAULT)),
  value("agents.max_gb_scanned_day", int(1, 50), ceiling("agents.max_gb_scanned_day", BELOW_DEFAULT)),
  // What the agents may propose: removing a kind is restraint, adding one loud.
  {
    key: "agents.proposals",
    shape: "list",
    check: oneOf(...PROPOSAL_KINDS),
    max_items: 3,
    reader: "agents",
    classify: (t) => (t.op === "add" ? cls("loud") : cls("restraint")),
  },
];
