import { createHash } from "node:crypto";
import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";
import type { CfnPlanResult } from "./apply/cfn-plan.js";
import { edgeForwardingChanges } from "./apply/edge-lifecycle.js";
import type { EdgePhase } from "./edge-transfer.js";

const object = (v: Json | undefined): Record<string, Json> =>
  v && typeof v === "object" && !Array.isArray(v) ? v : {};
export const EDGE_FILE = "wardensec-edge.yaml";
export const EDGE_PHASE_PARAMS = ["EdgeGeneration", "EdgeTraffic", "EdgeDeletionProtection"] as const;

/** The CFN create-only properties in the edge resource, including their referenced parameter values. */
export function replacementShape(template: Uint8Array, parameters: Readonly<Record<string, string>>): string {
  const t = object(parseTemplateStrict(template)),
    resource = object(object(t.Resources).Alb),
    props = object(resource.Properties);
  if (resource.Type !== "AWS::ElasticLoadBalancingV2::LoadBalancer" || !props.Name)
    throw new Error("EdgeTemplateIdentity");
  const selected: Record<string, Json> = {};
  for (const k of ["Name", "Scheme", "Type"]) if (props[k] !== undefined) selected[k] = props[k];
  const rendered = canonicalJson(selected);
  const refs = Object.entries(parameters).filter(
    ([k]) =>
      k !== "EdgeGeneration" && (rendered.includes('"Ref":' + JSON.stringify(k)) || rendered.includes("${" + k + "}")),
  );
  return createHash("sha256")
    .update(canonicalJson([selected, Object.fromEntries(refs)]))
    .digest("hex");
}

export { changedEdgeParams } from "../install/deployment-review.js";

export function verifyEdgePhase(phase: EdgePhase, result: CfnPlanResult, thirdRange = false) {
  if (result.refusals.length || !result.change_set_arn || !result.change_set_name || !result.changes_sha256)
    throw new Error("EdgeChangeSetRefused");
  const c = result.changes,
    alb = c.find((x) => x.logical_id === "Alb");
  if (phase === "replace") {
    if (
      !alb ||
      alb.resource_type !== "AWS::ElasticLoadBalancingV2::LoadBalancer" ||
      alb.action !== "Modify" ||
      alb.replacement !== "True" ||
      c.some((r) => r.logical_id === "ConsoleTargetGroup" || r.logical_id === "SignerTargetGroup")
    )
      throw new Error("EdgeReplacementUnproved");
  } else if (phase === "release" || phase === "reattach") {
    if (!edgeForwardingChanges(c, thirdRange)) throw new Error("EdgeRulesUnproved");
  } else if (
    c.length !== 1 ||
    alb?.resource_type !== "AWS::ElasticLoadBalancingV2::LoadBalancer" ||
    alb.action !== "Modify" ||
    alb.replacement !== "False"
  )
    throw new Error("EdgeProtectionUnproved");
  return { arn: result.change_set_arn, name: result.change_set_name, digest: result.changes_sha256 };
}
