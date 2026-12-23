// The agents' signed limits, read at use: the day pool, the attack reserve, the chat day, the follow-up gigabytes,
// cases per tick, the model per role, global inference profiles and what the agents may propose come from the run's
// fold, never from config.yaml.

import { type AgentCeilings, DEFAULT_AGENT_CEILINGS, type LoadedConfig } from "../model/config.js";
import { type AgentBudgetInput, ceilingsFromPolicy } from "./ceilings.js";

export type AgentRole = "lead" | "triage" | "hunt" | "refuter";
export type ProposalKind = "suppress" | "harden" | "lead";

export interface AgentPolicy {
  readonly ceilings: AgentCeilings;
  /** Cases one tick may open (1..12). */
  readonly max_cases: number;
  /** Each signed role's model or `off`; an unsigned role takes the gate's route for it (step.ts modelFor). */
  readonly models: Readonly<Partial<Record<AgentRole, string>>>;
  readonly signedModels?: Readonly<Partial<Record<AgentRole, string>>>;
  readonly signedModelBackings?: Readonly<Partial<Record<AgentRole, string>>>;
  readonly signedModelPrices?: AgentBudgetInput["signedModelPrices"];
  readonly allow_global_profile: boolean;
  readonly home_region: string;
  readonly proposals: readonly ProposalKind[];
}

/** The signed ceilings over the release's: the agents' and the sink's model calls answer to the same numbers. */
export function agentCeilingsOf(config: LoadedConfig, defaults: AgentCeilings = DEFAULT_AGENT_CEILINGS): AgentCeilings {
  const a = config.policy.agents;
  return ceilingsFromPolicy(defaults, {
    "agents.budget.day_usd": a.budget.day_usd,
    "agents.budget.attack_reserve_usd": a.budget.attack_reserve_usd,
    "agents.budget.chat_day_usd": a.budget.chat_day_usd,
    "agents.max_gb_scanned_day": a.max_gb_scanned_day,
  });
}

/** The agents' limits this run reads, from the fold's policy, over the release's ceilings. */
export function agentPolicyOf(
  config: LoadedConfig,
  homeRegion: string,
  defaults: AgentCeilings = DEFAULT_AGENT_CEILINGS,
): AgentPolicy {
  const a = config.policy.agents;
  return Object.freeze({
    ceilings: agentCeilingsOf(config, defaults),
    max_cases: a.max_cases,
    models: Object.freeze({ ...a.models }),
    allow_global_profile: a.allow_global_profile,
    home_region: homeRegion,
    proposals: Object.freeze([...a.proposals]),
  });
}
