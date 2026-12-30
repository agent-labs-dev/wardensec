import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { orgAccountState } from "../../model/org-account.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../../release/command.js";
import type { WatchScope } from "../answers.js";
import { describeOneStack } from "../stack-reads.js";
import { type AttachmentPlan, RCP_DIRECT_LIMIT, SCP_DIRECT_LIMIT } from "./count.js";
import {
  type OrgReadiness,
  orgResourcePolicyLines,
  orgSessionLines,
  orgSessionPower,
  planOrgTargets,
  readOrgReadiness,
  STACKSET_BREAKS,
} from "./door.js";

// `warden org <hub account id> [<ou id>...]`.

export const HUB_ACCOUNT = /^[0-9]{12}$/;
export const OU_ID = /^ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}$/;
/** The OUs one run counts. Organizations' own nesting limit is five levels; twenty targets is room and a ceiling. */
export const MAX_OUS = 20;
const MAX_ACCOUNT_PAGES = 100;

const Org = z.looseObject({
  Organization: z.looseObject({ Id: z.string().optional(), MasterAccountId: z.string().optional() }).optional(),
});
const AccountsPage = z.looseObject({
  Accounts: z
    .array(z.looseObject({ Id: z.string().optional(), Status: z.string().optional(), State: z.string().optional() }))
    .optional(),
  NextToken: z.string().min(1).max(4096).optional(),
});

export interface OrgEntryDeps {
  /** The org tree's read door (door.ts orgReadAws): no change-set verb reaches AWS through it. */
  readonly aws: AwsCaller;
  /** The caller's own session, as sts:GetCallerIdentity answered it. */
  readonly arn: string;
  readonly account: string;
  readonly hub: string;
  readonly ous: readonly string[];
}

export interface OrgEntryResult {
  readonly ok: boolean;
  readonly lines: readonly string[];
}

const codeOf = (e: unknown): string => (e instanceof AwsCallError ? e.code : "Error");

type HubPlacement =
  | { kind: "member" | "management"; orgId: string | undefined }
  | { kind: "standalone" }
  | { kind: "unread"; why: string; denied?: true };
const ORG_ID = /^o-[a-z0-9]{10,32}$/;

type PlacementReader = {
  call<T>(
    service: "organizations",
    action: "DescribeOrganization",
    input: Record<string, never>,
    output: z.ZodType<T>,
  ): Promise<T>;
};

export async function readOrganizationPlacement(aws: PlacementReader, hub: string): Promise<HubPlacement> {
  try {
    const org = await aws.call("organizations", "DescribeOrganization", {}, Org);
    const management = org.Organization?.MasterAccountId;
    if (management === undefined || !HUB_ACCOUNT.test(management)) {
      return { kind: "unread", why: "DescribeOrganization returned no valid management account." };
    }
    return hub === management
      ? { kind: "management", orgId: org.Organization?.Id }
      : { kind: "member", orgId: org.Organization?.Id };
  } catch (e) {
    const code = codeOf(e);
    return code === "AWSOrganizationsNotInUseException"
      ? { kind: "standalone" }
      : {
          kind: "unread",
          ...(code === "AccessDenied" || code === "AccessDeniedException" ? { denied: true } : {}),
          why: `organizations:DescribeOrganization answered ${code}, so the organization was not read.`,
        };
  }
}

/** Preserve the installed billing setting only for an explicitly single-account hub. */
export async function readHubPlacement(aws: AwsCaller, account: string) {
  const placement = await readOrganizationPlacement(aws, account);
  if (placement.kind !== "unread" || !placement.denied) return placement;
  const hub = await describeOneStack(aws, STACK_NAMES.hub, true).catch(() => null);
  if (
    hub?.StackName !== STACK_NAMES.hub ||
    /^arn:aws:cloudformation:[a-z0-9-]+:(\d{12}):stack\/wardensec-hub\/[^/]+$/.exec(hub.StackId ?? "")?.[1] !==
      account ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(hub.StackStatus ?? "")
  )
    return placement;
  const parameter = (key: string) => {
    const rows = hub.Parameters?.filter((p) => p.ParameterKey === key);
    return rows?.length === 1 ? rows[0]?.ParameterValue : undefined;
  };
  if (parameter("OrgId") !== "") return placement;
  const management = parameter("ManagementAccount");
  if (management !== "true" && management !== "false") return placement;
  return { kind: management === "true" ? "management" : "member" } as const;
}

export const ECS_WATCH_SCOPE = "ECS hosting supports watching one AWS account in this release.";
export const EKS_MEMBER_REQUIRED = "For organization-wide watching, run setup in a member account on EKS.";

export type SetupPlacement =
  | {
      ok: true;
      /** The organization the Watch scope binds ("" for this-account scope). */
      orgId: string;
      /** The organization this account belongs to, whatever the Watch scope ("" when none was read). */
      identityOrgId: string;
      lines: readonly string[];
      management?: boolean;
    }
  | { ok: false; lines: readonly string[] };

function stop(reason: string, fix: string): SetupPlacement {
  return { ok: false, lines: [reason, fix, "Nothing was changed in AWS."] };
}

export function scopeHostingRefusal(hosting: "eks" | "ecs", scope: WatchScope): string | null {
  return hosting === "ecs" && scope === "organization" ? `${ECS_WATCH_SCOPE} ${EKS_MEMBER_REQUIRED}` : null;
}

export async function setupHubPlacement(
  aws: AwsCaller,
  account: string,
  scope: WatchScope,
  expectedOrgId?: string,
): Promise<SetupPlacement> {
  const placement = await readOrganizationPlacement(aws, account);
  if (scope === "this-account") {
    return {
      ok: true,
      orgId: "",
      identityOrgId:
        (placement.kind === "member" || placement.kind === "management") &&
        placement.orgId !== undefined &&
        ORG_ID.test(placement.orgId)
          ? placement.orgId
          : "",
      ...(placement.kind === "unread" ? {} : { management: placement.kind === "management" }),
      lines:
        placement.kind === "management"
          ? [
              "This install will watch only this account. To set up organization-wide watching, start a new install in a member account on EKS.",
            ]
          : [],
    };
  }
  switch (placement.kind) {
    case "management":
      return stop(
        `Account ${account} is the organization's management account. A service control policy cannot guard it.`,
        EKS_MEMBER_REQUIRED,
      );
    case "standalone":
      return stop(`Account ${account} does not belong to an AWS organization.`, EKS_MEMBER_REQUIRED);
    case "unread":
      return orgUnread(placement.why);
    case "member": {
      const id = placement.orgId;
      if (id === undefined || !ORG_ID.test(id))
        return orgUnread("DescribeOrganization returned no valid organization ID.");
      if (expectedOrgId !== undefined && id !== expectedOrgId) {
        return stop("Your organization changed since this plan was read.", "Read and approve a new setup plan.");
      }
      return {
        ok: true,
        orgId: id,
        identityOrgId: id,
        management: false,
        lines: [
          `Account ${account} is a member of ${id} and meets the placement requirement for organization-wide watching on EKS.`,
          `The hub operator runs warden handoff org in the hub account. The management account administrator runs \`${releaseCommand("org", undefined, [account, "<ou-id>"], "<release>")}\` with the intended OU IDs before applying wardensec-org there. ${ROOT_TRUST_HINT}`,
          "That separate readiness check counts directly attached policies. The limit is five of each type per target.",
          "Settings shows read results, including denied reads, for the accounts the scan resolved.",
        ],
      };
    }
  }
}

function orgUnread(detail: string): SetupPlacement {
  return stop(
    `Warden could not read your organization. ${detail}`,
    "Use a session that can run organizations:DescribeOrganization in the hub account and retry.",
  );
}

/**
 * The command's arguments as the launcher passes them: one hub account id, then distinct OU ids; or `--admin-door`
 * alone, the organisation's door (admin-door.ts), which is not this read-only command.
 */
export function orgArgs(
  args: readonly string[],
): { hub: string; ous: string[] } | { adminDoor: true } | { error: string } {
  if (args.includes("--admin-door")) {
    return args.length === 1 ? { adminDoor: true } : { error: "--admin-door takes no account or OU id" };
  }
  const [hub, ...ous] = args;
  if (hub === undefined || !HUB_ACCOUNT.test(hub)) return { error: "org needs the hub's 12-digit account id first" };
  if (ous.length > MAX_OUS) return { error: `org counts at most ${MAX_OUS} OUs in one run` };
  for (const ou of ous) if (!OU_ID.test(ou)) return { error: "each target after the hub's account id is an OU id" };
  if (new Set(ous).size !== ous.length) return { error: "an OU is named twice" };
  return { hub, ous };
}

async function memberAccounts(aws: AwsCaller): Promise<Set<string>> {
  const out = new Set<string>();
  let token: string | undefined;
  for (let page = 0; page < MAX_ACCOUNT_PAGES; page += 1) {
    const r: z.infer<typeof AccountsPage> = await aws.call(
      "organizations",
      "ListAccounts",
      token === undefined ? {} : { NextToken: token },
      AccountsPage,
    );
    for (const a of r.Accounts ?? []) if (a.Id !== undefined && orgAccountState(a) === "ACTIVE") out.add(a.Id);
    if (r.NextToken === undefined) return out;
    token = r.NextToken;
  }
  throw new Error(`ListAccounts did not finish in ${MAX_ACCOUNT_PAGES} pages`);
}

function countLines(plan: AttachmentPlan, what = "service control policies", limit = SCP_DIRECT_LIMIT): string[] {
  if (!plan.ok) {
    return plan.refused.flatMap((t) => [
      `  ${t.id} (${t.kind === "ou" ? "OU" : "account"})  would carry ${t.total} directly attached ${what}; the limit is ${limit}.`,
      `    attached now   ${t.attached.join(", ")}`,
      `    wardensec-org adds   ${t.adding.join(", ")}`,
    ]);
  }
  return plan.targets.map(
    (t) =>
      `  ${t.id} (${t.kind === "ou" ? "OU" : "account"})  ${t.attached} attached, adds ${t.adding.length === 0 ? "nothing" : t.adding.join(", ")}: ${t.total} of ${limit}`,
  );
}

function readinessLines(r: OrgReadiness): string[] {
  return [
    ...r.disabledTypes.map(
      (t) =>
        `  ${t} is not enabled at root ${r.rootId}: aws organizations enable-policy-type --root-id ${r.rootId} --policy-type ${t}`,
    ),
    ...(r.stackSetsAccess
      ? []
      : [
          "  CloudFormation StackSets has no trusted access to the organization, so the member StackSet cannot be made: aws cloudformation activate-organizations-access",
        ]),
  ];
}

/** The read-only org tree: the session card, the hub check and A15's count. Nothing is written anywhere. */
export async function orgEntry(d: OrgEntryDeps): Promise<OrgEntryResult> {
  const card = [
    `warden org: read only. Nothing in AWS is changed and no change set is made.`,
    `ACCOUNT  ${d.account}, as ${d.arn}`,
    ...orgSessionLines(await orgSessionPower(d.aws, d.arn)),
    "",
  ];
  const no = (why: string): OrgEntryResult => ({ ok: false, lines: [...card, `${why} Nothing was changed.`] });

  const placement = await readOrganizationPlacement(d.aws, d.hub);
  if (placement.kind === "standalone") {
    return no(
      "This account is in no organization, so there is no organization policy to count: the org stack runs in the hub's own account for the Watchdog only.",
    );
  }
  if (placement.kind === "unread") return no(placement.why);
  if (placement.kind === "management") {
    return no(
      `${d.hub} is this organization's management account. The hub must be a member account: no service control policy binds the management account.`,
    );
  }
  let members: Set<string>;
  try {
    members = await memberAccounts(d.aws);
  } catch (e) {
    return no(`The organization's accounts were not read (${codeOf(e)}), so ${d.hub} was not checked.`);
  }
  if (!members.has(d.hub)) return no(`${d.hub} is not an active member account of this organization.`);

  let ready: OrgReadiness;
  try {
    ready = await readOrgReadiness(d.aws);
  } catch (e) {
    return no(`The organization's root and trusted services were not read (${codeOf(e)}), so nothing was counted.`);
  }
  const hubLine = `HUB  ${d.hub}, a member of this organization, not its management account.`;
  const missing = readinessLines(ready);
  if (missing.length > 0) {
    return {
      ok: false,
      lines: [
        ...card,
        hubLine,
        "wardensec-org would fail when created: it attaches both policy types and makes a service-managed StackSet.",
        "Run each as the organization's administrator, then run this again:",
        ...missing,
        "Nothing was changed.",
      ],
    };
  }

  let plan: AttachmentPlan;
  let rcp: AttachmentPlan;
  try {
    plan = await planOrgTargets(d.aws, { hub: d.hub, ous: d.ous });
    rcp = await planOrgTargets(d.aws, { hub: d.hub, ous: d.ous }, "RESOURCE_CONTROL_POLICY");
  } catch (e) {
    return no(`A target's attached policies were not read (${codeOf(e)}), so nothing was counted.`);
  }
  const lines = [
    ...card,
    hubLine,
    `COUNT  service control policies attached directly to each target, with what wardensec-org would add:`,
    ...countLines(plan),
    `COUNT  resource control policies attached directly to each target, with what wardensec-org would add:`,
    ...countLines(rcp, "resource control policies", RCP_DIRECT_LIMIT),
    "",
    ...STACKSET_BREAKS,
    "",
    ...(await orgResourcePolicyLines(d.aws)),
    "",
  ];
  if (!plan.ok || !rcp.ok) {
    return {
      ok: false,
      lines: [
        ...lines,
        "A target would pass Organizations' limit, so wardensec-org cannot be applied to it as it is.",
        "For an OU, put the accounts Warden watches in a new OU nested under it and name that OU: policies on the parent still apply there.",
        "For an account, detach a policy you made. Do not detach a guardrail that AWS Control Tower attached: that puts the OU in drift.",
        "Nothing was changed.",
      ],
    };
  }
  return {
    ok: true,
    lines: [
      ...lines,
      "Every target fits. Applying wardensec-org is your own step in this account, in the CloudFormation console:",
      `HubAccountId ${d.hub}, TargetOus ${d.ous.length === 0 ? "(none named)" : d.ous.join(",")}. MemberAccountFilter and`,
      "MemberAccounts follow the approvers' signed scope.accounts; when it widens, re-apply wardensec-org with the new",
      "MemberAccounts, because the hub's gate cannot reach this account. FlowLogBucket is the hub stack's own (empty",
      "without the flow-log sensor): the guard lets the scanner read that bucket, through Athena, and no other; re-apply",
      "wardensec-org when it changes. Nothing was changed.",
    ],
  };
}
