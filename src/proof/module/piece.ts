import { PROOF_PATH, ProofRenderError, RUN_TAG } from "../names.js";
import type { PolicyDoc } from "../policy-eval.js";
import { MODULE_TAG_VALUE, type ModuleNames } from "./names.js";

// What a module piece adds to the module template (template.ts): its parameters and its resources. A piece renders
// its documents with the module's names, whose account and Region are template.ts's slots, and with a slot of its own
// for each launch parameter it reads; `subbed` turns every string holding a slot into an Fn::Sub on the pseudo
// parameter or the launch parameter, so template.ts's own slot pass finds nothing left to do. The documents a piece
// renders are the documents its escape tests ask: the slot names a parameter, never a value.

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export interface PieceTemplate {
  readonly parameters: Record<string, Json>;
  readonly resources: Record<string, Json>;
}

// biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation's Fn::Sub syntax, not a JavaScript template
const ACCOUNT = "${AWS::AccountId}";
// biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation's Fn::Sub syntax, not a JavaScript template
const REGION = "${AWS::Region}";

/** `x` with every string holding the names' account or Region, or a parameter's slot, made an Fn::Sub. */
export function subbed(x: Json, n: ModuleNames, params: Readonly<Record<string, string>>): Json {
  const slots: [string, string][] = [
    [n.account, ACCOUNT],
    [n.region, REGION],
    ...Object.entries(params).map(([slot, name]): [string, string] => [slot, `\${${name}}`]),
  ];
  const walk = (v: Json): Json => {
    if (typeof v === "string") {
      if (!slots.some(([slot]) => v.includes(slot))) return v;
      if (v.includes("${")) throw new ProofRenderError(`"${v}" already holds a substitution`);
      let out = v;
      for (const [slot, sub] of slots) out = out.replaceAll(slot, sub);
      return { "Fn::Sub": out };
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, w]) => [k, walk(w)]));
    return v;
  };
  return walk(x);
}

export const moduleTags = (): Json => [{ Key: RUN_TAG, Value: MODULE_TAG_VALUE }];
const json = (d: PolicyDoc): Json => structuredClone(d) as unknown as Json;

/** A module role under the proof path, tagged as the module's, with one inline policy. */
export function moduleRole(name: string, trust: PolicyDoc, policyName: string, policy: PolicyDoc): Json {
  return {
    Type: "AWS::IAM::Role",
    Properties: {
      RoleName: name,
      Path: PROOF_PATH,
      MaxSessionDuration: 3600,
      AssumeRolePolicyDocument: json(trust),
      Policies: [{ PolicyName: policyName, PolicyDocument: json(policy) }],
      Tags: moduleTags(),
    },
  };
}
