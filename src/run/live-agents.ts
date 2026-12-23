import { agentPolicyOf } from "../agent/policy.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { enabledModelChoices } from "../authority/scanner-ai.js";
import type { LoadedConfig } from "../model/config.js";
import { modelLabel } from "../model/model-choice.js";
import { modelFor } from "./agents/step.js";
import type { AgentsSetting } from "./live-snapshot.js";

/** The agents' settings as the snapshot states them, from the signed policy and the models lock. */
export function agentsSettingOf(
  config: LoadedConfig,
  homeRegion: string,
  spent_today_usd: number | null,
  logging: AgentsSetting["logging"] = "unknown",
  fold?: FoldState | null,
): AgentsSetting {
  const policy = agentPolicyOf(config, homeRegion);
  const lock = config.installedScanner ? undefined : config.models;
  const lanes = config.installedScanner
    ? enabledModelChoices(fold).map(({ ref, target }) => ({
        role: ref.lane,
        revision: ref.revision,
        model: target.invokeId,
        label: modelLabel(ref.lane, target),
        status: "waiting" as const,
      }))
    : [];
  const models = LANES.map((role) => ({ role, model: lock === undefined ? null : modelFor(policy, lock, role) }));
  return {
    on: lock !== undefined && models.some((m) => m.model !== null),
    models,
    ...(lanes.length ? { on: true, models: lanes, lanes, signedLaneBudgets: true as const } : {}),
    day_usd: policy.ceilings.day_usd,
    attack_reserve_usd: policy.ceilings.attack_reserve_usd,
    spent_today_usd,
    logging,
  };
}
