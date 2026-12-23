import { canon } from "../authority/kernel/canon.js";
import type { Now } from "../authority/kernel/clock.js";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { sha256, utf8 } from "../authority/kernel/intrinsics.js";
import { isObject, type JsonObject, REGION } from "../authority/kernel/kinds/read.js";
import { stackPolicyKey } from "../authority/kernel/kinds/stack-policy-deployment.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { STACK_NAMES } from "./contract.js";
import type { DeploymentIntent } from "./deployment-intent.js";
import { readDeploymentReview } from "./deployment-review.js";

export const FLOW_LOG_POLICY = "sensors.flowlogs";
export const WATCH_GLOBAL_REGION = "us-east-1";
const YES = Buffer.from(sha256(utf8("yes"))).toString("hex");

export function signedHubRecon(state: FoldState): "yes" | "no" {
  return state.install_records.params.find(({ stack, name }) => stack === "hub" && name === "ReconEnabled")
    ?.value_sha256 === YES
    ? "yes"
    : "no";
}

export function globalReconTarget(scope: Json | undefined, home: string, enabled: boolean): string {
  if (!enabled || home === WATCH_GLOBAL_REGION) return "";
  if (
    scope === undefined ||
    (isObject(scope) &&
      (scope.mode === "all" ||
        (scope.mode === "only" && Array.isArray(scope.regions) && scope.regions.includes(WATCH_GLOBAL_REGION))))
  )
    return home;
  return "";
}

export function flowLogSensor(value: Json | undefined): string | null {
  if (!isObject(value) || typeof value.on !== "boolean") return null;
  return value.on ? "on" : "off";
}

/** Only mode is bounded by the named Regions. Every plan also keeps the installation’s own Region reachable. */
export function proxyRegions(value: Json | undefined, enabled: readonly string[], home: string): string | null {
  if (!isObject(value) || (value.mode !== "only" && value.mode !== "all") || !Array.isArray(value.regions)) return null;
  const regions = value.regions;
  const selected = value.mode === "all" ? enabled : enabled.filter((region) => regions.includes(region));
  return [...new Set([...selected, home])].sort().join(",");
}

/** Use only the current policy's signed tuple, with a separate tuple for a scheduled expiry. */
export function stackPolicyDeployment(state: FoldState, decision: DecisionView, body: JsonObject, now: Now) {
  const key = stackPolicyKey(body.change);
  const current = state.trust.adopted?.release_sha256;
  const deployment = body.stack_deployment;
  if (key === null || !current || !isObject(deployment) || state.policy_by[key]?.at(-1) !== decision.body_sha256)
    return null;
  const expiry = decision.expires_ms;
  if (expiry !== undefined && now.early < expiry && now.late >= expiry) return null;
  const rows = expiry !== undefined && now.early >= expiry ? deployment.expiry : deployment.apply;
  return rows === undefined || rows === null ? null : readDeploymentReview(Buffer.from(canon(rows)), current);
}

/** Check the exact parameter owned by this policy against the independently folded current policy. */
export function stackPolicyEdits(
  state: FoldState,
  body: JsonObject,
  intent: DeploymentIntent,
): Readonly<Record<string, string>> | null {
  if (intent.target.kind !== "stack") return null;
  const key = stackPolicyKey(body.change);
  if (key === FLOW_LOG_POLICY && intent.target.name === STACK_NAMES.hub) {
    const value = flowLogSensor(state.policy[key]);
    return value !== null && intent.parameters.FlowLogsSensor === value ? { FlowLogsSensor: value } : null;
  }
  if (key === "scope.regions" && intent.target.name === STACK_NAMES.hubGlobal) {
    const home = intent.parameters.HubRegion;
    if (!home || !REGION.test(home) || home === WATCH_GLOBAL_REGION || intent.region !== WATCH_GLOBAL_REGION)
      return null;
    const target = globalReconTarget(state.policy[key], home, signedHubRecon(state) === "yes");
    return intent.parameters.ReconHubRegion === target ? { ReconHubRegion: target } : null;
  }
  if (key === "scope.regions" && intent.target.name === STACK_NAMES.hub) {
    const value = intent.parameters.ProxiedRegions;
    const regions = value?.split(",");
    if (!regions || regions.length > 100 || regions.some((region) => !REGION.test(region))) return null;
    return proxyRegions(state.policy[key], regions, intent.region) === value ? { ProxiedRegions: value } : null;
  }
  return null;
}
