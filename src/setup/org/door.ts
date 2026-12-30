import { z } from "zod";
import {
  type AwsActionPair,
  AwsCallError,
  type AwsCaller,
  runtimeAwsCaller,
  type SdkLoader,
} from "../../install/aws-call.js";
import {
  type AttachmentPlan,
  type PolicySummary,
  planGuardAttachments,
  RCP_KIND,
  SCP_KIND,
  type TargetRead,
} from "./count.js";

// The org tree's own door. `warden org --admin-door` (admin-door.ts) runs under the organisation admin's own session
// in the management account, never the installer's and never Warden's own identity.

export const ORG_STACK = "wardensec-org";
export const STACKSET_RCP_SCOPE =
  "In the attached accounts and OUs, Wardensec-NoData denies assuming any AWSCloudFormationStackSetExecutionRole unless the caller is the hub's AWSCloudFormationStackSetAdministrationRole. This includes unrelated self-managed StackSets that use this execution-role name. Check their targets and execution roles before rollout.";

/** What the no-data policy breaks, how to find it, and when it ends. Said apart from the counts, before the apply step. */
export const STACKSET_BREAKS: readonly string[] = Object.freeze([
  "THIS CAN BREAK YOUR OWN STACKSETS  read this before you apply wardensec-org.",
  `  ${STACKSET_RCP_SCOPE}`,
  "  An update to such a StackSet then fails with access denied in those accounts. To see yours, run in each account and Region",
  "  where you manage StackSets: aws cloudformation list-stack-sets --status ACTIVE",
  "  The policy keeps denying after Warden is uninstalled, until wardensec-org is deleted.",
]);

export const ORG_STACK_WRITES = [
  ["cloudformation", "CreateChangeSet"],
  ["cloudformation", "ExecuteChangeSet"],
  ["cloudformation", "DeleteChangeSet"],
] as const satisfies readonly AwsActionPair[];

export const ORG_STACK_READS = [
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
] as const satisfies readonly AwsActionPair[];

export const ORG_READS = [
  ["organizations", "ListPoliciesForTarget"],
  ["organizations", "ListAccounts"],
  ["organizations", "DescribeOrganization"],
  ["organizations", "ListRoots"],
  ["organizations", "ListAWSServiceAccessForOrganization"],
] as const satisfies readonly AwsActionPair[];

/** Only `warden org` asks this: whether the organization's one resource policy is taken. */
export const ORG_POLICY_READS = [
  ["organizations", "DescribeResourcePolicy"],
] as const satisfies readonly AwsActionPair[];

export const ORG_SESSION_READS = [
  ["sts", "GetCallerIdentity"],
  ["iam", "GetRole"],
  ["iam", "SimulatePrincipalPolicy"],
] as const satisfies readonly AwsActionPair[];

export const ORG_DOOR = [
  ...ORG_STACK_WRITES,
  ...ORG_STACK_READS,
  ...ORG_READS,
  ...ORG_SESSION_READS,
] as const satisfies readonly AwsActionPair[];

/**
 * The read-only org tree's door: `warden org` at launch counts and checks, and applying wardensec-org stays the
 * administrator's own act, so no change-set verb and no CloudFormation call is in it at all.
 */
export const ORG_READ_DOOR = [
  ...ORG_READS,
  ...ORG_POLICY_READS,
  ...ORG_SESSION_READS,
] as const satisfies readonly AwsActionPair[];

/** The one action the org tree never needs: a session allowed it holds far more than this act. */
export const NEVER_NEEDED = "iam:CreateUser";

const LAPTOP_TIMEOUT_MS = 20_000;
const STACK_ARN = /^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/([^/]+)\/[0-9a-f-]+$/;
const CHANGE_SET_NAME = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;

// The stack a CloudFormation input names: the plain name, or the name inside a stack ARN. Anything else is no stack.
function stackNamed(input: Readonly<Record<string, unknown>>): string | null {
  const raw = input.StackName;
  if (typeof raw !== "string") return null;
  const arn = STACK_ARN.exec(raw);
  return arn === null ? raw : (arn[1] as string);
}

function onOrgStack(action: string, input: Readonly<Record<string, unknown>>): boolean {
  if (stackNamed(input) !== ORG_STACK) return false;
  // A change set is named by its name only, never by ARN: CloudFormation resolves an ARN-named change set by the ARN,
  // whatever StackName says, so an ARN could reach another stack's pending change set.
  const cs = input.ChangeSetName;
  if (
    action === "CreateChangeSet" ||
    action === "ExecuteChangeSet" ||
    action === "DeleteChangeSet" ||
    action === "DescribeChangeSet"
  ) {
    return typeof cs === "string" && CHANGE_SET_NAME.test(cs);
  }
  return true;
}

/** The org tree's AWS caller: ORG_DOOR only, and every CloudFormation call on `wardensec-org` only. */
export function orgAws(opts: { region: string; loader?: SdkLoader }): AwsCaller {
  const inner = runtimeAwsCaller({
    region: opts.region,
    allow: ORG_DOOR,
    loader: opts.loader,
    timeoutMs: LAPTOP_TIMEOUT_MS,
  });
  return {
    call(service, action, input, output, callOpts) {
      if (service === "cloudformation" && !onOrgStack(action, input)) {
        return Promise.reject(new AwsCallError(service, action.slice(0, 128), "StackNotAllowed", null));
      }
      return inner.call(service, action, input, output, callOpts);
    },
  };
}

/** The read-only org tree's caller: ORG_READ_DOOR only. */
export function orgReadAws(opts: { region: string; loader?: SdkLoader }): AwsCaller {
  return runtimeAwsCaller({
    region: opts.region,
    allow: ORG_READ_DOOR,
    loader: opts.loader,
    timeoutMs: LAPTOP_TIMEOUT_MS,
  });
}

// ---- the scope check ----

export type SessionPower =
  | { readonly kind: "scoped" }
  | { readonly kind: "broad"; readonly why: "allowed" | "root" }
  | { readonly kind: "unchecked"; readonly code: string };

const Role = z.looseObject({ Role: z.looseObject({ Arn: z.string().min(1).max(2048) }) });
const Simulated = z.looseObject({
  EvaluationResults: z
    .array(z.looseObject({ EvalActionName: z.string().optional(), EvalDecision: z.string().optional() }))
    .optional(),
});
const codeOf = (e: unknown): string => (e instanceof AwsCallError ? e.code : "Error");

// The IAM principal a session ARN stands for.
async function principalOf(aws: AwsCaller, arn: string): Promise<string | "root" | null> {
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:root$/.test(arn)) return "root";
  if (/^arn:aws[a-z-]*:iam::[0-9]{12}:user\/[A-Za-z0-9+=,.@_/-]{1,512}$/.test(arn)) return arn;
  const role = /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/([A-Za-z0-9+=,.@_-]{1,64})\/[^/]+$/.exec(arn)?.[1];
  if (role === undefined) return null;
  const r = await aws.call("iam", "GetRole", { RoleName: role }, Role);
  return r.Role.Arn;
}

/** Whether this session could do the one thing the org tree never needs. A read; a failure is said, never hidden. */
export async function orgSessionPower(aws: AwsCaller, arn: string): Promise<SessionPower> {
  let principal: string | "root" | null;
  try {
    principal = await principalOf(aws, arn);
  } catch (e) {
    return { kind: "unchecked", code: codeOf(e) };
  }
  if (principal === "root") return { kind: "broad", why: "root" };
  if (principal === null) return { kind: "unchecked", code: "PrincipalNotFound" };
  try {
    const r = await aws.call(
      "iam",
      "SimulatePrincipalPolicy",
      { PolicySourceArn: principal, ActionNames: [NEVER_NEEDED] },
      Simulated,
    );
    const decision = (r.EvaluationResults ?? []).find((x) => x.EvalActionName === NEVER_NEEDED)?.EvalDecision;
    if (decision === "allowed") return { kind: "broad", why: "allowed" };
    if (decision === "implicitDeny" || decision === "explicitDeny") return { kind: "scoped" };
    return { kind: "unchecked", code: "NoDecision" };
  } catch (e) {
    return { kind: "unchecked", code: codeOf(e) };
  }
}

/** The card's session lines. A broad or unchecked session is said plainly; it is the admin's choice, not a refusal. */
export function orgSessionLines(power: SessionPower): string[] {
  const advice = "  A permission set limited to the wardensec-org stack and these reads is the safer session for it.";
  const network = "NETWORK  the setup container can reach the network.";
  if (power.kind === "scoped") return [`SESSION  cannot do ${NEVER_NEEDED}: scoped as this step needs.`, network];
  if (power.kind === "broad") {
    const why = power.why === "root" ? "it is the account's root user" : `it could call ${NEVER_NEEDED}`;
    return [`SESSION  this session can do far more than this step needs (${why}).`, advice, network];
  }
  return [`SESSION  could not be checked for ${NEVER_NEEDED} (${power.code}).`, advice, network];
}

// ---- the organization's one resource policy ----

const ResourcePolicyRead = z.looseObject({
  ResourcePolicy: z.looseObject({ Content: z.string().min(1) }),
});

/** Whether the organization already has its one resource policy, and what that means for ExistingResourcePolicy. */
export async function orgResourcePolicyLines(aws: AwsCaller): Promise<string[]> {
  const title = "RESOURCE POLICY  an organization holds one, and wardensec-org makes it unless you say it exists.";
  try {
    await aws.call("organizations", "DescribeResourcePolicy", {}, ResourcePolicyRead);
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "ResourcePolicyNotFoundException")
      return [
        title,
        "  This organization has none: keep ExistingResourcePolicy at no. The stack then owns the policy, and deleting the",
        "  stack deletes it.",
      ];
    return [
      title,
      `  It was not read (${codeOf(e)}). Before you apply the stack, run: aws organizations describe-resource-policy`,
    ];
  }
  return [
    title,
    "  This organization already has one. For a new wardensec-org stack, set ExistingResourcePolicy to yes, then merge the",
    "  two statements in its ResourcePolicyStatements output into your policy. Left at no, a new stack fails.",
    "  Record which statements you merged. Deleting wardensec-org leaves them in your policy: after wardensec-hub is",
    "  gone, remove WardensecHubReadsOrganization and WardensecDefendGuardWalk from it and keep every other statement.",
    "  If wardensec-org made this policy, keep no: yes deletes it, and Warden loses its organization access.",
  ];
}

// ---- A15's per-target count, read through the door ----

const PoliciesPage = z.looseObject({
  Policies: z.array(z.looseObject({ Id: z.string(), Name: z.string(), AwsManaged: z.boolean().optional() })).optional(),
  NextToken: z.string().min(1).max(4096).optional(),
});

// Five direct SCPs per target is the ceiling, so a target needs one page; ten is room for an answer that pages oddly.
const MAX_POLICY_PAGES = 10;

export type GuardPolicyType = "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY";

/** Every policy of one type attached directly to one target, all pages, or a throw. */
export async function readTargetPolicies(
  aws: AwsCaller,
  targetId: string,
  filter: GuardPolicyType = "SERVICE_CONTROL_POLICY",
): Promise<TargetRead> {
  const policies: PolicySummary[] = [];
  let token: string | undefined;
  for (let page = 0; page < MAX_POLICY_PAGES; page += 1) {
    const r: z.infer<typeof PoliciesPage> = await aws.call(
      "organizations",
      "ListPoliciesForTarget",
      { TargetId: targetId, Filter: filter, ...(token === undefined ? {} : { NextToken: token }) },
      PoliciesPage,
    );
    for (const p of r.Policies ?? []) policies.push({ Id: p.Id, Name: p.Name, AwsManaged: p.AwsManaged });
    if (r.NextToken === undefined) return { id: targetId, policies };
    token = r.NextToken;
  }
  throw new Error(`${targetId}: ListPoliciesForTarget did not finish in ${MAX_POLICY_PAGES} pages`);
}

/** A15's attachment plan for the hub account and the genesis-signed target OUs, read through the door. */
export async function planOrgTargets(
  aws: AwsCaller,
  targets: { hub: string; ous: readonly string[] },
  filter: GuardPolicyType = "SERVICE_CONTROL_POLICY",
): Promise<AttachmentPlan> {
  const hub = await readTargetPolicies(aws, targets.hub, filter);
  const ous: TargetRead[] = [];
  for (const ou of targets.ous) ous.push(await readTargetPolicies(aws, ou, filter));
  return planGuardAttachments({ hub, ous }, filter === "SERVICE_CONTROL_POLICY" ? SCP_KIND : RCP_KIND);
}

export const STACKSETS_PRINCIPAL = "member.org.stacksets.cloudformation.amazonaws.com";

const RootsPage = z.looseObject({
  Roots: z
    .array(
      z.looseObject({
        Id: z.string().optional(),
        PolicyTypes: z.array(z.looseObject({ Type: z.string().optional(), Status: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
const AccessPage = z.looseObject({
  EnabledServicePrincipals: z.array(z.looseObject({ ServicePrincipal: z.string().optional() })).optional(),
  NextToken: z.string().min(1).max(4096).optional(),
});
const ROOT_ID = /^r-[0-9a-z]{4,32}$/;
const MAX_ACCESS_PAGES = 20;

export interface OrgReadiness {
  readonly rootId: string;
  readonly disabledTypes: readonly GuardPolicyType[];
  readonly stackSetsAccess: boolean;
}

export async function readOrgReadiness(aws: AwsCaller): Promise<OrgReadiness> {
  const roots = await aws.call("organizations", "ListRoots", {}, RootsPage);
  const root = roots.Roots?.[0];
  if (roots.Roots?.length !== 1 || root?.Id === undefined || !ROOT_ID.test(root.Id)) {
    throw new Error("ListRoots did not name the organization's one root");
  }
  const enabled = new Set((root.PolicyTypes ?? []).filter((t) => t.Status === "ENABLED").map((t) => t.Type));
  const disabledTypes = (["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"] as const).filter((t) => !enabled.has(t));
  let stackSetsAccess = false;
  let token: string | undefined;
  for (let page = 0; ; page += 1) {
    if (page === MAX_ACCESS_PAGES)
      throw new Error(`ListAWSServiceAccessForOrganization did not finish in ${MAX_ACCESS_PAGES} pages`);
    const r: z.infer<typeof AccessPage> = await aws.call(
      "organizations",
      "ListAWSServiceAccessForOrganization",
      token === undefined ? {} : { NextToken: token },
      AccessPage,
    );
    if ((r.EnabledServicePrincipals ?? []).some((p) => p.ServicePrincipal === STACKSETS_PRINCIPAL))
      stackSetsAccess = true;
    if (r.NextToken === undefined) break;
    token = r.NextToken;
  }
  return { rootId: root.Id, disabledTypes, stackSetsAccess };
}
