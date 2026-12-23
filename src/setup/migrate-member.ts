// Moving an install from the spoke StackSets to the member stacks (5.), by CloudFormation's own move, so the resources
// never stop existing and no account is ever unwatched: import                a member stack per region made by
// resource import of exactly those resources 7.

import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";
import { MEMBER_DEFEND_STACK, MEMBER_STACK, type Parameter } from "./stackset.js";

export const OLD_SPOKE = "wardensec-spoke";
export const OLD_DEFEND_SPOKE = "wardensec-defend-spoke";

/**
 * What an old deployment held that the member templates do not make: never imported, and left without Retain so the
 * old stack's own deletion removes it. Defend's writes reach the pager through the member stack's forwarder, so the
 * Defend spoke's acted rule and pager role have no place in the member stacks.
 */
const RETIRED: Readonly<Record<string, readonly string[]>> = {
  [OLD_DEFEND_SPOKE]: ["ActedRule", "PagerRole", "PagerBoundary"],
};

/** IAM is global: these go to the global region's member stack whatever region the old stack was in. */
const GLOBAL_TYPES = new Set(["AWS::IAM::Role", "AWS::IAM::ManagedPolicy"]);

export interface OldResource {
  readonly logicalId: string;
  readonly type: string;
  /** As DescribeStackResources gives it: a role's name, a managed policy's ARN, a rule's name. */
  readonly physicalId: string;
}

export interface OldInstance {
  readonly account: string;
  readonly region: string;
  readonly stackId: string;
  readonly resources: readonly OldResource[];
}

export interface OldDeployment {
  readonly name: string;
  readonly kind: "stackset" | "stack";
  /** The released template bytes the old deployment runs; Retain is added here, never by hand. */
  readonly template: Uint8Array;
  readonly instances: readonly OldInstance[];
}

export interface MigrationInput {
  readonly partition: string;
  readonly globalRegion: string;
  readonly organisation: boolean;
  /** The accounts the effective signed defend.enable record names. */
  readonly defendAccounts: readonly string[];
  readonly old: readonly OldDeployment[];
  readonly memberTemplate: Uint8Array;
  readonly memberDefendTemplate: Uint8Array;
  readonly memberStackSetsExist: Readonly<Record<string, boolean>>;
  /** Every parameter value the member stacks take; DefendEnabled is added here, per account. */
  readonly parameters: { readonly member: readonly Parameter[]; readonly memberDefend: readonly Parameter[] };
}

export interface ResourceToImport {
  readonly ResourceType: string;
  readonly LogicalResourceId: string;
  readonly ResourceIdentifier: Readonly<Record<string, string>>;
}

export type MigrationStep =
  | {
      readonly kind: "retain-old";
      readonly name: string;
      readonly target: "stackset" | "stack";
      readonly templateBody: string;
    }
  | { readonly kind: "verify-old-current"; readonly name: string }
  | { readonly kind: "create-member-stackset"; readonly name: string }
  | {
      readonly kind: "delete-old-instances";
      readonly name: string;
      readonly account: string;
      readonly regions: readonly string[];
      readonly retainStacks: true;
    }
  | { readonly kind: "delete-old-stack"; readonly account: string; readonly region: string; readonly stackId: string }
  | {
      readonly kind: "import";
      readonly account: string;
      readonly region: string;
      readonly stackName: string;
      readonly templateBody: string;
      readonly parameters: readonly Parameter[];
      readonly resourcesToImport: readonly ResourceToImport[];
    }
  | {
      readonly kind: "verify-imported";
      readonly account: string;
      readonly region: string;
      readonly stackName: string;
      readonly expect: readonly { readonly logicalId: string; readonly physicalId: string }[];
    }
  | { readonly kind: "adopt-into-stackset"; readonly name: string; readonly account: string; readonly region: string }
  | { readonly kind: "delete-old-stackset"; readonly name: string };

export type MigrationResult =
  | { readonly ok: true; readonly steps: readonly MigrationStep[] }
  | { readonly ok: false; readonly why: string };

type Template = { [k: string]: Json };

function parse(bytes: Uint8Array): Template {
  const t = parseTemplateStrict(bytes);
  if (t === null || typeof t !== "object" || Array.isArray(t)) throw new Error("a template is not a mapping");
  return t;
}

function resourcesOf(t: Template): Record<string, { [k: string]: Json }> {
  const r = t.Resources;
  if (r === null || typeof r !== "object" || Array.isArray(r)) throw new Error("a template has no Resources");
  return r as Record<string, { [k: string]: Json }>;
}

/** The template with DeletionPolicy and UpdateReplacePolicy Retain on every resource; nothing else changes. */
export function withRetain(bytes: Uint8Array, retired: readonly string[] = []): string {
  const t = parse(bytes);
  const resources = resourcesOf(t);
  for (const [id, r] of Object.entries(resources)) {
    if (retired.includes(id)) continue;
    r.DeletionPolicy = "Retain";
    r.UpdateReplacePolicy = "Retain";
  }
  return canonicalJson(t);
}

/** Every resource id a value names: Ref, GetAtt, and the plain variables of a Sub. */
function names(v: Json, out: Set<string>): Set<string> {
  if (Array.isArray(v)) for (const x of v) names(x, out);
  else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      if (k === "Ref" && typeof x === "string") out.add(x);
      else if (k === "Fn::GetAtt" && Array.isArray(x) && typeof x[0] === "string") out.add(x[0]);
      else if (k === "Fn::Sub") {
        const text = Array.isArray(x) ? x[0] : x;
        if (typeof text === "string")
          for (const m of text.matchAll(/\$\{([A-Za-z0-9]+)(\.[A-Za-z0-9.]+)?\}/g)) out.add(m[1] as string);
      }
      names(x, out);
    }
  }
  return out;
}

/**
 * The body a resource import submits: the member template holding exactly the resources imported and no outputs (an
 * import adds resources and nothing else; the update after it brings the rest). A kept resource that names a dropped
 * one is refused, since CloudFormation would refuse the body.
 */
export function importTemplate(bytes: Uint8Array, keep: readonly string[]): string {
  const t = parse(bytes);
  const resources = resourcesOf(t);
  for (const id of keep) if (resources[id] === undefined) throw new Error(`the member template has no resource ${id}`);
  const kept = Object.fromEntries(Object.entries(resources).filter(([id]) => keep.includes(id)));
  for (const [id, r] of Object.entries(kept)) {
    for (const n of names(r, new Set()))
      if (resources[n] !== undefined && !keep.includes(n)) throw new Error(`${id} names ${n}, which is not imported`);
  }
  const { Outputs: _outputs, ...rest } = t;
  return canonicalJson({ ...rest, Resources: kept } as Json);
}

function identifier(partition: string, account: string, region: string, r: OldResource): Record<string, string> | null {
  switch (r.type) {
    case "AWS::IAM::Role":
      return { RoleName: r.physicalId };
    case "AWS::IAM::ManagedPolicy":
      return { PolicyArn: r.physicalId };
    case "AWS::Events::Rule":
      return { Arn: `arn:${partition}:events:${region}:${account}:rule/${r.physicalId}` };
    default:
      return null;
  }
}

/** The ordered steps that move this install's old spoke deployments into the member stacks, or why it cannot. */
export function planMemberMigration(input: MigrationInput): MigrationResult {
  const fail = (why: string): MigrationResult => ({ ok: false, why });
  if (input.old.length === 0) return { ok: true, steps: [] };
  const targets: Record<string, { stack: string; template: Uint8Array; params: (a: string) => Parameter[] | null }> = {
    [OLD_SPOKE]: { stack: MEMBER_STACK, template: input.memberTemplate, params: () => [...input.parameters.member] },
    [OLD_DEFEND_SPOKE]: {
      stack: MEMBER_DEFEND_STACK,
      template: input.memberDefendTemplate,
      params: (a) =>
        input.defendAccounts.includes(a)
          ? [...input.parameters.memberDefend, { ParameterKey: "DefendEnabled", ParameterValue: "yes" }]
          : null,
    },
  };

  const first: MigrationStep[] = [];
  const perAccount = new Map<string, MigrationStep[]>();
  const last: MigrationStep[] = [];
  for (const old of input.old) {
    const target = targets[old.name];
    if (target === undefined)
      return fail(`${old.name} is not a deployment this release knows how to move; nothing moved`);
    if (old.kind === "stackset" && !input.organisation)
      return fail(`${old.name} is a StackSet but there is no organization`);
    const retired = RETIRED[old.name] ?? [];
    let memberIds: Record<string, unknown>;
    try {
      memberIds = resourcesOf(parse(target.template));
      first.push({
        kind: "retain-old",
        name: old.name,
        target: old.kind,
        templateBody: withRetain(old.template, retired),
      });
    } catch (e) {
      return fail(`${old.name}: ${(e as Error).message}`);
    }
    first.push({ kind: "verify-old-current", name: old.name });
    if (old.kind === "stackset" && input.memberStackSetsExist[target.stack] !== true)
      first.push({ kind: "create-member-stackset", name: target.stack });

    const accounts = [...new Set(old.instances.map((i) => i.account))];
    for (const account of accounts) {
      const params = target.params(account);
      if (params === null) {
        return fail(`${old.name} is in ${account}, which is not in the signed defend.enable record; nothing moved`);
      }
      const mine = old.instances.filter((i) => i.account === account);
      const steps = perAccount.get(account) ?? [];
      perAccount.set(account, steps);
      if (old.kind === "stackset") {
        steps.push({
          kind: "delete-old-instances",
          name: old.name,
          account,
          regions: [...new Set(mine.map((i) => i.region))],
          retainStacks: true,
        });
      }
      for (const i of mine) steps.push({ kind: "delete-old-stack", account, region: i.region, stackId: i.stackId });
      // Each resource goes to the member stack in its own region, IAM to the global region's.
      const byRegion = new Map<string, ResourceToImport[]>();
      const expected = new Map<string, { logicalId: string; physicalId: string }[]>();
      for (const i of mine) {
        for (const r of i.resources) {
          if (retired.includes(r.logicalId)) continue;
          if (memberIds[r.logicalId] === undefined) {
            return fail(`${old.name} in ${account} holds ${r.logicalId}, which the member template has no place for`);
          }
          const region = GLOBAL_TYPES.has(r.type) ? input.globalRegion : i.region;
          const id = identifier(input.partition, account, region, r);
          if (id === null)
            return fail(`${old.name} in ${account}: ${r.logicalId} is a ${r.type}, which cannot be imported`);
          byRegion.set(region, [
            ...(byRegion.get(region) ?? []),
            { ResourceType: r.type, LogicalResourceId: r.logicalId, ResourceIdentifier: id },
          ]);
          expected.set(region, [...(expected.get(region) ?? []), { logicalId: r.logicalId, physicalId: r.physicalId }]);
        }
      }
      const regions = [...byRegion.keys()].sort((a, b) =>
        a === input.globalRegion ? -1 : b === input.globalRegion ? 1 : a < b ? -1 : 1,
      );
      for (const region of regions) {
        const resourcesToImport = byRegion.get(region) ?? [];
        let templateBody: string;
        try {
          templateBody = importTemplate(
            target.template,
            resourcesToImport.map((r) => r.LogicalResourceId),
          );
        } catch (e) {
          return fail(`${old.name} in ${account} ${region}: ${(e as Error).message}`);
        }
        steps.push({
          kind: "import",
          account,
          region,
          stackName: target.stack,
          templateBody,
          parameters: params,
          resourcesToImport,
        });
      }
      for (const region of regions)
        steps.push({
          kind: "verify-imported",
          account,
          region,
          stackName: target.stack,
          expect: expected.get(region) ?? [],
        });
      if (old.kind === "stackset")
        for (const region of regions) steps.push({ kind: "adopt-into-stackset", name: target.stack, account, region });
    }
    if (old.kind === "stackset") last.push({ kind: "delete-old-stackset", name: old.name });
  }
  return { ok: true, steps: [...first, ...[...perAccount.values()].flat(), ...last] };
}
