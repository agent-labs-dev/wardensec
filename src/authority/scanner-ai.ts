import { signedModelRuleDeclared } from "../model/scanner-route.js";
import {
  INSTALLED_AI_GRANT_RECORDED,
  INSTALLED_AI_UNAVAILABLE,
  INSTALLED_MODEL_CHOICE,
} from "../model/scanner-words.js";
import type { FoldState } from "./kernel/fold.js";
import { MODEL_OFF } from "./kernel/policykeys/intel.js";
import { isModelTarget, LANES, modelAuthorityMatches, modelAuthorityOf } from "./kernel/policykeys/model-target.js";

/** The same effective signed settings drive the scanner snapshot and every installed reader. */
export function enabledModelChoices(fold: FoldState | null | undefined) {
  if (
    !fold?.install ||
    fold.status !== "folded" ||
    fold.degraded !== null ||
    !fold.trust.current ||
    !signedModelRuleDeclared(fold) ||
    fold.policy["llm.enabled"] === false
  )
    return [];
  const map = fold.policy["agents.model_target"];
  if (!map || typeof map !== "object" || Array.isArray(map)) return [];
  const authority = modelAuthorityOf(fold.install);
  return LANES.flatMap((lane) => {
    const value = (map as Record<string, unknown>)[lane];
    return isModelTarget(value) &&
      value.ref.lane === lane &&
      modelAuthorityMatches(value.ref, authority) &&
      value.target.kind !== "off"
      ? [{ ref: value.ref, target: value.target }]
      : [];
  });
}

export function installedInvestigationLanes(fold: FoldState | null | undefined): boolean {
  return enabledModelChoices(fold).length > 0;
}

export function installedAiWords(state?: FoldState | null): string {
  const policy = state?.policy;
  if (signedModelRuleDeclared(state)) {
    if (!state?.trust.current || state.degraded !== null || state.status !== "folded")
      return "Model access could not be verified. Check the ledger and installed version.";
    if (policy?.["llm.enabled"] === false)
      return "Model access is paused for this installation. Approvers can resume access in Settings → Agents. Fixed rules keep running.";
    if (installedInvestigationLanes(state))
      return "Signed Bedrock choices apply to investigation lanes only. Model findings are advisory. Fixed rules and Defend approvals stay independent.";
    return `No investigation lane is enabled. ${INSTALLED_MODEL_CHOICE}`;
  }
  const models = policy?.["agents.models"];
  const modelGranted =
    models !== null &&
    typeof models === "object" &&
    !Array.isArray(models) &&
    Object.values(models).some((model) => typeof model === "string" && model !== MODEL_OFF);
  const grant =
    policy?.["llm.enabled"] !== false &&
    (state?.genesis?.model?.llm_enabled === true ||
      modelGranted ||
      (policy?.["llm.enabled"] === true && state?.policy_changes["llm.enabled"]?.some((c) => c.change.value === true)));
  return grant && state?.status === "folded" && state.degraded === null
    ? `${INSTALLED_AI_GRANT_RECORDED} ${INSTALLED_AI_UNAVAILABLE}`
    : INSTALLED_AI_UNAVAILABLE;
}
