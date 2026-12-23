// The member side of an install (and 10): what the setup deploys into every watched account and enabled region.
// Defend's IAM lives in the global region and the other regions' resources name its roles, so the global region always
// deploys first, one region at a time.

import { defendConfig } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";

export const MEMBER_STACK = "wardensec-member";
export const MEMBER_DEFEND_STACK = "wardensec-member-defend";
const MEMBER_FILE = "wardensec-member.yaml";
const MEMBER_DEFEND_FILE = "wardensec-member-defend.yaml";

/** wardensec-member.yaml's parameters; those with a template default may be left out. */
export const MEMBER_PARAMS = [
  "InstallId",
  "HubAccountId",
  "HubRegion",
  "HubClusterName",
  "SpokeRoleName",
  "TrailLogGroupName",
  "StateBucketName",
  "VpceIds",
  "NatEgressCidrs",
  "ManagedBy",
  "GlobalRegion",
  "RegionalAuditOnly",
  "ReconEnabled",
  "SbomExportAccount",
] as const;
// ReconEnabled defaults to "no": the recon rule is opt-in and priced first.
const MEMBER_DEFAULTED: readonly string[] = [
  "SpokeRoleName",
  "ManagedBy",
  "RegionalAuditOnly",
  "ReconEnabled",
  "SbomExportAccount",
];

/** wardensec-member-defend.yaml's parameters but DefendEnabled, which only this file sets. */
export const MEMBER_DEFEND_PARAMS = [
  "Hosting",
  // the watch StackSet's own InstallId, which every Defend resource carries as its wardensec:install tag.
  "InstallId",
  "GlobalRegion",
  "EstateEgressCidrs",
  "HubAccountId",
  "HubRegion",
  "DefendEip",
  "DefendStsVpce",
  "DefendS3Vpce",
  "ReleaseBucket",
  "Release",
  "FenceWriterCodeSha256",
  // the fence writer runs the signed copy of its zip under its own enforcing code signing config.
  "SigningProfileVersionArn",
  "SignedCodeBucket",
  "FenceWriterSignedKey",
  "FenceWriterSignedVersion",
  "BlockSets",
  "ProtectedPrincipals",
  "FencePolicyArn",
  "MemberExecutionRoleName",
] as const;
const MEMBER_DEFEND_DEFAULTED: readonly string[] = [
  "Hosting",
  "EstateEgressCidrs",
  "BlockSets",
  "ProtectedPrincipals",
  "FencePolicyArn",
  "MemberExecutionRoleName",
];

export type ParamValue = string | readonly string[];

export interface Tag {
  readonly Key: string;
  readonly Value: string;
}

/**
 * The stack tags every Warden stack carries, which CloudFormation propagates to every resource that takes tags: the
 * install and the part. They are what groups an install's resources (Tag Editor, a tag-based resource group, cost
 * allocation); no AWS application is made, since AppRegistry is closed to accounts that never used it.
 */
export function stackTags(installId: string, part: string): Tag[] {
  return [
    { Key: "wardensec:install-id", Value: installId },
    { Key: "wardensec:part", Value: part },
  ];
}

export interface MemberEstate {
  readonly hubAccountId: string;
  /** The partition's global region (IAM's), where every member's IAM is made. */
  readonly globalRegion: string;
  /** The estate's enabled regions; must include the global region. */
  readonly regions: readonly string[];
  /** Every watched account, the hub's included. */
  readonly accounts: readonly string[];
  readonly organisation: boolean;
  readonly watchParameters: Readonly<Record<string, ParamValue>>;
  readonly defendParameters: Readonly<Record<string, ParamValue>>;
  /** Accounts that hold a Defend instance today (read from the StackSet or the stacks). */
  readonly defendAccountsDeployed: readonly string[];
}

/** What the signed `defend.enable` record says about where Defend may be. */
export interface DefendScope {
  readonly effective: boolean;
  readonly accounts: readonly string[];
}

export interface Parameter {
  readonly ParameterKey: string;
  readonly ParameterValue: string;
}

export interface StackSetInstances {
  readonly account: string;
  readonly regions: readonly string[];
  readonly overrides: readonly Parameter[];
}

export interface StackSetPlan {
  readonly name: string;
  readonly templateFile: string;
  readonly permissionModel: "SELF_MANAGED";
  readonly tags: readonly Tag[];
  readonly parameters: readonly Parameter[];
  readonly instances: readonly StackSetInstances[];
  readonly operationPreferences: {
    readonly RegionOrder: readonly string[];
    readonly RegionConcurrencyType: "SEQUENTIAL";
    readonly FailureToleranceCount: 0;
    readonly MaxConcurrentCount: 1;
  };
}

export interface StackPlan {
  readonly stackName: string;
  readonly account: string;
  readonly region: string;
  readonly templateFile: string;
  readonly parameters: readonly Parameter[];
  readonly tags: readonly Tag[];
}

export type MemberPlan =
  | { readonly kind: "stacksets"; readonly watch: StackSetPlan; readonly defend: StackSetPlan | null }
  | { readonly kind: "stacks"; readonly watch: readonly StackPlan[]; readonly defend: readonly StackPlan[] };

export type PlanResult =
  | { readonly ok: true; readonly plan: MemberPlan }
  | { readonly ok: false; readonly why: string };

/**
 * The signed record's Defend scope, from the authority fold's one Defend reading (kernel/defend-on.ts): while Defend is
 * on, the effective scope (the signed scope within watch scope) of genesis's choice or the applied `defend.enable`;
 * otherwise genesis's carried accounts, not in effect.
 */
export function defendScopeOf(state: FoldState): DefendScope | null {
  const on = defendConfig(state);
  if (on !== null) return { effective: true, accounts: [...on.scope.accounts] };
  const carried = state.genesis?.defend ?? null;
  if (carried === null) return null;
  return { effective: false, accounts: [...carried.scope.accounts] };
}

const yesNo = (on: boolean): Parameter => ({ ParameterKey: "DefendEnabled", ParameterValue: on ? "yes" : "no" });

function parameters(
  file: string,
  declared: readonly string[],
  defaulted: readonly string[],
  given: Readonly<Record<string, ParamValue>>,
): Parameter[] | string {
  for (const key of Object.keys(given)) {
    if (key === "DefendEnabled") return "DefendEnabled is derived from the signed defend.enable record, never given";
    if (!declared.includes(key)) return `${file} has no parameter ${key}`;
  }
  const out: Parameter[] = [];
  for (const key of declared) {
    const v = given[key];
    if (v === undefined) {
      if (defaulted.includes(key)) continue;
      return `${file} needs ${key}`;
    }
    out.push({ ParameterKey: key, ParameterValue: typeof v === "string" ? v : v.join(",") });
  }
  return out;
}

/** The member deployment for this estate and this Defend scope, or why there is none. */
export function planMembers(estate: MemberEstate, scope: DefendScope | null): PlanResult {
  const fail = (why: string): PlanResult => ({ ok: false, why });
  const g = estate.globalRegion;
  if (!estate.regions.includes(g)) return fail(`the regions must include the global region ${g}, where IAM is made`);
  for (const [file, given] of [
    [MEMBER_FILE, estate.watchParameters],
    [MEMBER_DEFEND_FILE, estate.defendParameters],
  ] as const) {
    if (given.GlobalRegion !== undefined && given.GlobalRegion !== g) {
      return fail(`${file}: GlobalRegion must be the environment's global region ${g}`);
    }
  }
  const watchParams = parameters(MEMBER_FILE, MEMBER_PARAMS, MEMBER_DEFAULTED, estate.watchParameters);
  if (typeof watchParams === "string") return fail(watchParams);
  const defendParams = parameters(MEMBER_DEFEND_FILE, MEMBER_DEFEND_PARAMS, MEMBER_DEFEND_DEFAULTED, {
    ...(estate.watchParameters.InstallId === undefined ? {} : { InstallId: estate.watchParameters.InstallId }),
    ...estate.defendParameters,
  });
  if (typeof defendParams === "string") return fail(defendParams);

  const installId = estate.watchParameters.InstallId;
  if (typeof installId !== "string") return fail(`${MEMBER_FILE} needs InstallId`);
  const tags = (part: string) => stackTags(installId, part);
  const regions = [g, ...[...new Set(estate.regions)].filter((r) => r !== g)];
  const accounts = [...new Set(estate.accounts)];
  const wanted = scope?.effective === true ? [...new Set(scope.accounts)] : [];
  for (const a of wanted)
    if (!accounts.includes(a)) return fail(`the signed record names ${a} but that account is not watched`);
  // Every account that should have Defend, then every account that has it and should not, each with its explicit value.
  const defendAccounts: [string, boolean][] = [
    ...accounts.filter((a) => wanted.includes(a)).map((a): [string, boolean] => [a, true]),
    ...[...new Set(estate.defendAccountsDeployed)]
      .filter((a) => !wanted.includes(a))
      .map((a): [string, boolean] => [a, false]),
  ];

  // The fence writer runs in the hub's region, where the release bucket is (wardensec-member-defend.yaml
  // FenceWriterHere), so every Defend account needs a stack instance there.
  const hubRegion = estate.defendParameters.HubRegion;
  if (defendAccounts.some(([, on]) => on) && (typeof hubRegion !== "string" || !regions.includes(hubRegion))) {
    return fail(
      `the regions must include the hub's region ${String(hubRegion)}, where each Defend account's session cutoff writer runs`,
    );
  }

  if (!estate.organisation) {
    if (accounts.length !== 1 || accounts[0] !== estate.hubAccountId) {
      return fail(
        "without an organization the environment is one account, the hub's; plain stacks cannot reach another",
      );
    }
    const stack = (name: string, file: string, region: string, params: readonly Parameter[]): StackPlan => ({
      stackName: name,
      account: estate.hubAccountId,
      region,
      templateFile: file,
      parameters: params,
      tags: tags(name.slice("wardensec-".length)),
    });
    return {
      ok: true,
      plan: {
        kind: "stacks",
        watch: regions.map((r) => stack(MEMBER_STACK, MEMBER_FILE, r, watchParams)),
        defend: defendAccounts.flatMap(([, on]) =>
          regions.map((r) => stack(MEMBER_DEFEND_STACK, MEMBER_DEFEND_FILE, r, [...defendParams, yesNo(on)])),
        ),
      },
    };
  }

  const preferences = {
    RegionOrder: regions,
    RegionConcurrencyType: "SEQUENTIAL",
    FailureToleranceCount: 0,
    MaxConcurrentCount: 1,
  } as const;
  const watch: StackSetPlan = {
    name: MEMBER_STACK,
    templateFile: MEMBER_FILE,
    permissionModel: "SELF_MANAGED",
    tags: tags("member"),
    parameters: watchParams,
    instances: accounts.map((account) => ({ account, regions, overrides: [] })),
    operationPreferences: preferences,
  };
  const defend: StackSetPlan | null =
    defendAccounts.length === 0
      ? null
      : {
          name: MEMBER_DEFEND_STACK,
          templateFile: MEMBER_DEFEND_FILE,
          permissionModel: "SELF_MANAGED",
          tags: tags("member-defend"),
          // The set-level value is off; no instance relies on it.
          parameters: [...defendParams, yesNo(false)],
          instances: defendAccounts.map(([account, on]) => ({ account, regions, overrides: [yesNo(on)] })),
          operationPreferences: preferences,
        };
  return { ok: true, plan: { kind: "stacksets", watch, defend } };
}
