import { parseUtcSeconds } from "../clock.js";
import type { Json } from "../strictjson.js";
import { exactly, isObject, isSha256 } from "./read.js";

export const DEFEND_DEPLOYMENT_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;

/** A stand-down can carry exact local stack tuples beside the separately committed member overrides. */
export function validDefendStandDown(value: Json | undefined): boolean {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.length > 0 &&
      value.length <= 2 &&
      value.every(
        (row) =>
          isObject(row) &&
          row.v === 2 &&
          isSha256(row.release_sha256) &&
          isObject(row.target) &&
          row.target.kind === "stack" &&
          (row.target.name === "wardensec-cluster" || row.target.name === "wardensec-member-defend") &&
          isObject(row.parameters) &&
          row.parameters.DefendEnabled === "no",
      ))
  );
}

export type DefendDeploymentApproval = {
  readonly v: 1;
  readonly plan_id: string;
  readonly retained_stack_id?: string;
  readonly retained_member_review?: string;
  readonly release_sha256: string;
  readonly deployment_intents_sha256: string;
  readonly expires: string;
  readonly expires_ms: number;
} & (
  | { readonly stage: "prepare" }
  | {
      readonly stage: "activate";
      readonly preparation_sha256: string;
      readonly outputs: Readonly<Record<string, string>>;
    }
);

const ORIGINAL_ALLOCATIONS = [
  "DefendVpcId",
  "DefendEip",
  "DefendStsVpce",
  "DefendStsVpceDns",
  "VerifierSecurityGroupId",
] as const;
export const DEFEND_ALLOCATIONS = [...ORIGINAL_ALLOCATIONS, "DefendS3Vpce"] as const;

export function readDefendDeployment(value: Json | undefined): DefendDeploymentApproval | null {
  if (!isObject(value) || value.v !== 1) return null;
  const { v, stage, plan_id, release_sha256, deployment_intents_sha256, expires, retained_stack_id } = value;
  if (
    (value.retained_member_review !== undefined &&
      (stage !== "prepare" || retained_stack_id === undefined || !isSha256(value.retained_member_review))) ||
    (retained_stack_id !== undefined &&
      (typeof retained_stack_id !== "string" ||
        !/^arn:aws:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/wardensec-defend\/[A-Za-z0-9-]+$/.test(
          retained_stack_id,
        ))) ||
    (stage !== "prepare" && stage !== "activate") ||
    !exactly(value, [
      "v",
      "stage",
      "plan_id",
      "release_sha256",
      "deployment_intents_sha256",
      "expires",
      ...(retained_stack_id === undefined ? [] : ["retained_stack_id"]),
      ...(value.retained_member_review === undefined ? [] : ["retained_member_review"]),
      ...(stage === "activate" ? ["preparation_sha256", "outputs"] : []),
    ]) ||
    !isSha256(plan_id) ||
    !isSha256(release_sha256) ||
    !isSha256(deployment_intents_sha256) ||
    typeof expires !== "string"
  )
    return null;
  const expires_ms = parseUtcSeconds(expires);
  if (expires_ms === null) return null;
  const base = {
    v,
    ...(isSha256(value.retained_member_review) ? { retained_member_review: value.retained_member_review } : {}),
    ...(typeof retained_stack_id === "string" ? { retained_stack_id } : {}),
    plan_id,
    release_sha256,
    deployment_intents_sha256,
    expires,
    expires_ms,
  } as const;
  if (stage === "prepare") return { ...base, stage };
  const { preparation_sha256, outputs } = value;
  if (!isSha256(preparation_sha256) || !isObject(outputs)) return null;
  // Earlier activation records remain readable. The applier always checks all current allocations.
  const names = Object.hasOwn(outputs, "DefendS3Vpce") ? DEFEND_ALLOCATIONS : ORIGINAL_ALLOCATIONS;
  if (!exactly(outputs, names)) return null;
  const values = Object.values(outputs);
  if (!values.every((v) => typeof v === "string" && /^[A-Za-z0-9.-]{1,255}$/.test(v))) return null;
  return { ...base, stage, preparation_sha256, outputs: outputs as Record<string, string> };
}
