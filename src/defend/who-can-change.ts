import { deployRoleArnOf } from "../install/deploy-window-fuse.js";
import { FENCE_WRITER_FUNCTION, fencePolicyArn } from "../verifier/actions/fence.js";
// Who can change Defend's write path.

/** The calls that change what runs as the verifier or the signer, or remove what pins it. */
export const DEFEND_PATH_ACTIONS = [
  "lambda:UpdateFunctionCode",
  "lambda:UpdateFunctionConfiguration",
  "lambda:PublishVersion",
  "lambda:UpdateAlias",
  "lambda:DeleteFunction",
  "lambda:PutFunctionCodeSigningConfig",
  "lambda:DeleteFunctionCodeSigningConfig",
  "lambda:PutRuntimeManagementConfig",
  "lambda:AddPermission",
  "lambda:RemovePermission",
  // A concurrency of 0 silences the verifier.
  "lambda:PutFunctionConcurrency",
  "lambda:DeleteFunctionConcurrency",
] as const;

/** On the verifier's and the signer's roles: run new code as them, or let someone else assume them. */
export const DEFEND_ROLE_ACTIONS = [
  "iam:PassRole",
  "iam:UpdateAssumeRolePolicy",
  "iam:PutRolePolicy",
  "iam:DeleteRolePolicy",
  "iam:AttachRolePolicy",
  "iam:DetachRolePolicy",
  "iam:PutRolePermissionsBoundary",
  "iam:DeleteRolePermissionsBoundary",
] as const;

/** IAM write on any identity: whoever holds it can grant itself every call above. */
const IAM_CHANGES = {
  role: ["iam:PutRolePolicy", "iam:AttachRolePolicy"],
  user: ["iam:PutUserPolicy", "iam:AttachUserPolicy"],
  group: ["iam:PutGroupPolicy", "iam:AttachGroupPolicy", "iam:AddUserToGroup"],
  policy: ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
} as const;
export const IAM_WRITE_ACTIONS = Object.values(IAM_CHANGES).flat();

/**
 * Code signing (wardensec-hub.yaml): whoever may sign with the install's profile can make code the verifier's config
 * accepts, and whoever may change the config can make it accept other code.
 */
export const SIGNING_PROFILE_ACTIONS = [
  "signer:StartSigningJob",
  "signer:AddProfilePermission",
  "signer:RemoveProfilePermission",
  "signer:CancelSigningProfile",
  "signer:RevokeSignature",
] as const;
export const SIGNING_CONFIG_ACTIONS = ["lambda:UpdateCodeSigningConfig", "lambda:DeleteCodeSigningConfig"] as const;

/**
 * The hub's StackSets: every StackSet call reaches the held accounts' AWSCloudFormationStackSetExecutionRole, which a
 * hold exempts, through the hub's administration role, and so does a session of that role itself.
 */
export const STACKSET_CALL_ACTIONS = [
  "cloudformation:CreateStackSet",
  "cloudformation:UpdateStackSet",
  "cloudformation:DeleteStackSet",
  "cloudformation:CreateStackInstances",
  "cloudformation:UpdateStackInstances",
  "cloudformation:DeleteStackInstances",
  "cloudformation:ImportStacksToStackSet",
  "cloudformation:StopStackSetOperation",
] as const;
export const STACKSET_ADMIN_ROLE_ACTIONS = [...DEFEND_ROLE_ACTIONS, "sts:AssumeRole"] as const;

// CloudFormation and KMS assign IDs on creation. Only a confirmed absent, planned target gets this ID.
export const PLANNED_ID = "00000000-0000-0000-0000-000000000000";
export const DEFEND_STACKSETS = ["wardensec-member", "wardensec-member-defend"] as const;
type Scope = {
  deployRoleSuffix?: "V2";
  partition: string;
  region: string;
  account: string;
  install?: string | undefined;
};

export function stacksetAdminRole(at: { partition: string; account: string }): string {
  return `arn:${at.partition}:iam::${at.account}:role/AWSCloudFormationStackSetAdministrationRole`;
}

/** The confirm key's policy (wardensec-defend.yaml ConfirmKey): whoever may replace it may make the confirm words. */
export const KEY_POLICY_ACTIONS = [
  "kms:PutKeyPolicy",
  "kms:CreateGrant",
  "kms:RevokeGrant",
  "kms:RetireGrant",
] as const;

// the verifier's intake and orders function run the verifier's code as the verifier's role, so whoever may change
// either holds the path.
const FUNCTIONS = [
  "wardensec-defend",
  "wardensec-defend-intake",
  "wardensec-defend-plan",
  "wardensec-defend-orders",
  "wardensec-signer",
  FENCE_WRITER_FUNCTION,
] as const;
// The verifier's role (wardensec-defend.yaml VerifierRole) and the signer's (wardensec-edge.yaml SignerRole).
const ROLES = ["Wardensec-Defend-Verifier", "wardensec-signer", "Wardensec-Defend-FenceWriter"] as const;

/** The identities a list names besides the deploy role (the panel's "who can change Defend's code" count). */
export function besidesDeployRole(arns: readonly string[], at: Scope): number {
  const installed = deployRoleArnOf(at);
  return new Set(arns.filter((a) => a !== installed)).size;
}

export function defendPathFunctions(at: { partition: string; region: string; account: string }): string[] {
  return FUNCTIONS.map((f) => `arn:${at.partition}:lambda:${at.region}:${at.account}:function:${f}`);
}

export function defendPathRoles(at: { partition: string; account: string }): string[] {
  return ROLES.map((r) => `arn:${at.partition}:iam::${at.account}:role/${r}`);
}

/** The hub's signing profile, by ARN, from its CodeSigningProfileName output. */
export function signingProfileArn(at: { partition: string; region: string; account: string }, name: string): string {
  return `arn:${at.partition}:signer:${at.region}:${at.account}:/signing-profiles/${name}`;
}

/** What the path is: the two functions, the two roles they run as, and the code signing that fences them. */
export interface DefendPath {
  readonly deployRoleArn: string;
  readonly functions: readonly string[];
  readonly roles: readonly string[];
  readonly verifierBoundary: string;
  readonly install?: string;
  /** The signing profile's ARN and the code signing config's ARN; absent before the hub carries them. */
  readonly signing?: { readonly profile: string; readonly config: string };
  /** The hub's StackSets and its StackSets administration role (stacksetsOf, stacksetAdminRole). */
  readonly stacksets: { readonly stacksets: readonly string[]; readonly adminRole: string };
  readonly confirmKey: string;
  readonly iamTargets: readonly string[];
}

export interface PathIdentity {
  readonly arn: string;
  /** The calls IAM allows it on the path (either function, either role, or IAM write anywhere), sorted. */
  readonly actions: readonly string[];
}

export interface WhoCanChange {
  readonly deployRoleArn?: string;
  readonly identities: readonly PathIdentity[];
  /** Principals IAM would not simulate: each may hold the path too. */
  readonly unread: readonly string[];
}

export interface DiscoveredTargets {
  readonly stacksets: readonly string[];
  readonly confirmKey: string;
  readonly iamTargets: readonly string[];
}

export function deploymentPath(at: Scope, signing: DefendPath["signing"], discovered: DiscoveredTargets): DefendPath {
  const iamPrefix = `arn:${at.partition}:iam::${at.account}:`;
  if (
    discovered.iamTargets.some(
      (t) =>
        !t.startsWith(iamPrefix) ||
        !/^(role|user|group|policy)\/[!-~]+$/.test(t.slice(iamPrefix.length)) ||
        /[*?]/.test(t),
    )
  )
    throw new Error("Unread IAM target in the deployment inventory");
  const deployRoleArn = deployRoleArnOf(at);
  return {
    deployRoleArn,
    ...(at.install === undefined ? {} : { install: at.install }),
    functions: defendPathFunctions(at),
    roles: defendPathRoles(at),
    verifierBoundary: `arn:${at.partition}:iam::${at.account}:policy/Wardensec-Boundary-Defend-Verifier`,
    ...(signing === undefined ? {} : { signing }),
    stacksets: { stacksets: discovered.stacksets, adminRole: stacksetAdminRole(at) },
    confirmKey: discovered.confirmKey,
    iamTargets: [
      ...new Set([
        ...discovered.iamTargets,
        deployRoleArn,
        ...defendPathRoles(at),
        stacksetAdminRole(at),
        `arn:${at.partition}:iam::${at.account}:policy/Wardensec-Boundary-Defend-Verifier`,
      ]),
    ].sort(),
  };
}

export function pathQueries(path: DefendPath): readonly (readonly [readonly string[], readonly string[]])[] {
  const groups: [readonly string[], readonly string[]][] = [
    [DEFEND_PATH_ACTIONS, path.functions],
    [
      ["lambda:AddPermission", "lambda:RemovePermission", "lambda:UpdateAlias", "lambda:DeleteAlias"],
      path.functions.map((arn) => `${arn}:live`),
    ],
    [DEFEND_ROLE_ACTIONS, path.roles],
    [
      ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy"],
      [path.verifierBoundary],
    ],
    [KEY_POLICY_ACTIONS, [path.confirmKey]],
    [STACKSET_CALL_ACTIONS, path.stacksets.stacksets],
    [STACKSET_ADMIN_ROLE_ACTIONS, [path.stacksets.adminRole]],
  ];
  if (path.signing)
    groups.push([SIGNING_PROFILE_ACTIONS, [path.signing.profile]], [SIGNING_CONFIG_ACTIONS, [path.signing.config]]);
  if (path.install && path.roles[0]) {
    groups.push([
      ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy"],
      [fencePolicyArn(path.roles[0], path.install)],
    ]);
  }
  for (const [kind, actions] of Object.entries(IAM_CHANGES)) {
    const targets = path.iamTargets.filter((arn) => arn.split(":", 6)[5]?.startsWith(kind + "/"));
    for (let n = 0; n < targets.length; n += 50) groups.push([actions, targets.slice(n, n + 50)]);
  }
  for (const [, targets] of groups)
    if (!targets.length || targets.some((arn) => !/^arn:[^*?\s]+$/.test(arn)))
      throw new Error("A deployment target is not a concrete ARN");
  return groups;
}

export function targetArns(path: DefendPath): string[] {
  return [...new Set(pathQueries(path).flatMap(([, targets]) => targets))].sort();
}

/** Validate and rebuild the signed targets, including the allocated member StackSet returned to a delegated administrator. */
export function signedDeploymentPath(
  at: Scope,
  signing: DefendPath["signing"],
  targets: readonly string[],
): DefendPath {
  const region = `${at.region}:${at.account}:`;
  const base = `arn:${at.partition}:`;
  const setPrefix = `${base}cloudformation:${at.region}:`;
  const keyPrefix = `${base}kms:${region}key/`;
  const iamPrefix = `${base}iam::${at.account}:`;
  const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
  const keys = targets.filter((t) => t.startsWith(keyPrefix) && uuid.test(t.slice(keyPrefix.length)));
  if (keys.length !== 1) throw new Error("Invalid Defend key targets");
  const sets = DEFEND_STACKSETS.map((name) => {
    const found = targets.filter((arn) => {
      if (!arn.startsWith(setPrefix)) return false;
      const [account, resource, id, ...extra] = arn.slice(setPrefix.length).split(":");
      // A service-managed member StackSet can belong to the management account when setup reads as delegated admin.
      return (
        !!account &&
        /^[0-9]{12}$/.test(account) &&
        (account === at.account || (name === "wardensec-member" && id !== PLANNED_ID)) &&
        resource === "stackset/" + name &&
        !!id &&
        uuid.test(id) &&
        extra.length === 0
      );
    });
    if (found.length !== 1) throw new Error("Invalid Defend StackSet targets");
    return found[0] as string;
  });
  const iamTargets = targets.filter(
    (t) => t.startsWith(iamPrefix) && /^(role|user|group|policy)\/[!-~]+$/.test(t.slice(iamPrefix.length)),
  );
  const path = deploymentPath(at, signing, { stacksets: sets, confirmKey: keys[0] as string, iamTargets });
  const expected = targetArns(path);
  if (expected.length !== targets.length || !expected.every((t, i) => t === targets[i]))
    throw new Error("Invalid deployment target set");
  return path;
}

export interface PathEvaluation {
  EvalDecision?: string | undefined;
  EvalActionName?: string | undefined;
  EvalResourceName?: string | undefined;
}

export interface SimulationEvaluation extends PathEvaluation {
  MissingContextValues?: readonly string[] | null | undefined;
  ResourceSpecificResults?:
    | readonly {
        EvalResourceName: string;
        EvalResourceDecision: string;
        MissingContextValues?: readonly string[] | null | undefined;
      }[]
    | null
    | undefined;
}

/** IAM's top-level resource can be a template. Use individual decisions when returned. */
export function resourceDecisions(result: SimulationEvaluation): PathEvaluation[] {
  const potential = (decision: string | undefined, missing: boolean) =>
    missing && (decision === "implicitDeny" || decision === "explicitDeny") ? "allowed" : decision;
  const missing = Boolean(result.MissingContextValues?.length);
  if (!result.ResourceSpecificResults?.length)
    return [{ ...result, EvalDecision: potential(result.EvalDecision, missing) }];
  return result.ResourceSpecificResults.map((r) => ({
    EvalActionName: result.EvalActionName,
    EvalResourceName: r.EvalResourceName,
    EvalDecision: potential(r.EvalResourceDecision, missing || Boolean(r.MissingContextValues?.length)),
  }));
}

export async function readPathAccess(
  path: DefendPath,
  simulate: (actions: readonly string[], resources: readonly string[]) => Promise<readonly SimulationEvaluation[]>,
): Promise<{ resource: string; actions: string[] }[]> {
  const allowed = new Map<string, Set<string>>();
  for (const [actions, resources] of pathQueries(path)) {
    const results = await simulate(actions, resources);
    const seen = new Set<string>();
    for (const { EvalDecision, EvalActionName, EvalResourceName } of results.flatMap(resourceDecisions)) {
      if (
        !EvalActionName ||
        !actions.includes(EvalActionName) ||
        !EvalResourceName ||
        !resources.includes(EvalResourceName) ||
        !["allowed", "implicitDeny", "explicitDeny"].includes(EvalDecision ?? "")
      )
        throw new Error("Incomplete deployment access simulation");
      const key = EvalActionName + " " + EvalResourceName;
      if (seen.has(key)) throw new Error("Repeated deployment access evaluation");
      seen.add(key);
      if (EvalDecision !== "allowed") continue;
      const grants = allowed.get(EvalResourceName) ?? new Set<string>();
      grants.add(EvalActionName);
      allowed.set(EvalResourceName, grants);
    }
    if (seen.size !== actions.length * resources.length) throw new Error("Incomplete deployment access simulation");
  }
  return [...allowed.keys()]
    .sort()
    .map((resource) => ({ resource, actions: [...(allowed.get(resource) ?? [])].sort() }));
}
/** The lines A17 and the panel print: the root user first, then each identity by ARN, then what could not be read. */
export function whoCanChangeLines(result: WhoCanChange): string[] {
  return [
    "The account's root user, always",
    ...result.identities.map((i) =>
      i.arn === result.deployRoleArn ? `${i.arn} (the deploy role)` : `${i.arn}: ${i.actions.join(", ")}`,
    ),
    ...(result.unread.length === 0 ? [] : [`Not read, so it may also: ${result.unread.join(", ")}`]),
  ];
}

export interface PathChanged {
  readonly code: "DEFEND_PATH_CHANGED";
  readonly added: readonly string[];
  readonly removed: readonly string[];
}

/** DEFEND_PATH_CHANGED when the identities that can change the path differ from what A17 recorded. */
export function pathChanged(recorded: readonly string[], now: readonly string[]): PathChanged | null {
  const before = new Set(recorded);
  const after = new Set(now);
  const added = [...after].filter((a) => !before.has(a)).sort();
  const removed = [...before].filter((a) => !after.has(a)).sort();
  return added.length === 0 && removed.length === 0 ? null : { code: "DEFEND_PATH_CHANGED", added, removed };
}
