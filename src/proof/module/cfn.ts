import type { PolicyDoc } from "../policy-eval.js";
import { MODULE_TAG_VALUE, PROOF_PATH, RUN_TAG } from "./names.js";

// What every module piece renders its CloudFormation resources with: the JSON type, the module tag, and a role under
// the proof path with a one-hour session cap and the module tag. The pieces render with the slot values in place of the
// hub's names; template.ts turns them into substitutions.

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export const moduleTags = (): Json => [{ Key: RUN_TAG, Value: MODULE_TAG_VALUE }];

export const json = (d: PolicyDoc | Record<string, unknown>): Json => structuredClone(d) as unknown as Json;

/** A module role: under /wardensec-proof/, one-hour sessions, the module tag, its trust and one inline policy. */
export function moduleRole(name: string, trust: PolicyDoc, policyName: string, policy: Json): Json {
  return {
    Type: "AWS::IAM::Role",
    Properties: {
      RoleName: name,
      Path: PROOF_PATH,
      MaxSessionDuration: 3600,
      AssumeRolePolicyDocument: json(trust),
      Policies: [{ PolicyName: policyName, PolicyDocument: policy }],
      Tags: moduleTags(),
    },
  };
}
