import type { z } from "zod";
import { simulateResults } from "../defend/path-simulation.js";
import {
  IAM_WRITE_ACTIONS,
  STACKSET_ADMIN_ROLE_ACTIONS,
  STACKSET_CALL_ACTIONS,
  stacksetAdminRole,
} from "../defend/who-can-change.js";
import { IDLE_STALE_SECONDS } from "../install/deploy-window.js";
import { deployRoleArnOf } from "../install/deploy-window-fuse.js";
import { STACK_EXECUTION } from "../model/stack-execution.generated.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";

// Who else can change Warden.

/** The read call this list makes; install's ReadOnlyAws satisfies it. */
export interface SimulateAws {
  call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>): Promise<T>;
}

export const CHANGE_KINDS = [
  "administrator",
  "stacks",
  "stacksets",
  "functions",
  "deploy_role",
  "roles",
  "buckets",
] as const;
export type ChangeKind = (typeof CHANGE_KINDS)[number];

export interface ChangeAsk {
  readonly kind: ChangeKind;
  readonly actions: readonly string[];
  readonly resources: (at: Where) => readonly string[];
}

export interface Where {
  readonly deployRoleSuffix?: "V2";
  readonly partition: string;
  readonly region: string;
  readonly account: string;
}

/** What each kind of change is, asked of IAM on Warden's own names. */
export const CHANGE_ASKS: readonly ChangeAsk[] = Object.freeze([
  // IAM write anywhere: whoever holds it can grant itself everything below. That is what an administrator is here.
  { kind: "administrator", actions: IAM_WRITE_ACTIONS, resources: () => ["*"] },
  {
    kind: "stacks",
    actions: [
      "cloudformation:UpdateStack",
      "cloudformation:CreateChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:DeleteStack",
      "cloudformation:SetStackPolicy",
    ],
    resources: (at) => [`arn:${at.partition}:cloudformation:${at.region}:${at.account}:stack/wardensec-*/*`],
  },
  // A StackSet of the hub reaches every held account's execution role through the administration role, so whoever
  // may drive one, or change, pass or assume that role, changes what runs there. Two asks, one per resource.
  {
    kind: "stacksets",
    actions: STACKSET_CALL_ACTIONS,
    resources: (at) => [`arn:${at.partition}:cloudformation:${at.region}:${at.account}:stackset/*`],
  },
  { kind: "stacksets", actions: STACKSET_ADMIN_ROLE_ACTIONS, resources: (at) => [stacksetAdminRole(at)] },
  {
    kind: "functions",
    actions: [
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:PublishVersion",
      "lambda:UpdateAlias",
      "lambda:CreateAlias",
      "lambda:DeleteFunction",
    ],
    resources: (at) => [`arn:${at.partition}:lambda:${at.region}:${at.account}:function:wardensec-*`],
  },
  {
    kind: "deploy_role",
    actions: ["iam:PassRole"],
    resources: (at) => [deployRoleArnOf(at)],
  },
  {
    kind: "roles",
    actions: [
      "iam:PutRolePolicy",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:PutRolePermissionsBoundary",
      "iam:DeleteRolePermissionsBoundary",
    ],
    resources: (at) => [
      `arn:${at.partition}:iam::${at.account}:role/Wardensec-*`,
      `arn:${at.partition}:iam::${at.account}:role/wardensec-pod-scanner`,
      `arn:${at.partition}:iam::${at.account}:role/wardensec-pod-console`,
    ],
  },
  {
    kind: "roles",
    actions: ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy"],
    resources: (at) => [
      `arn:${at.partition}:iam::${at.account}:policy/wardensec-pod-boundary-scanner`,
      `arn:${at.partition}:iam::${at.account}:policy/wardensec-pod-boundary-console`,
    ],
  },
  {
    kind: "buckets",
    actions: ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy"],
    resources: (at) => [`arn:${at.partition}:s3:::wardensec-*`],
  },
]);

export interface ChangePrincipal {
  readonly arn: string;
  /** What IAM allows it, by kind, in CHANGE_KINDS order. */
  readonly kinds: readonly ChangeKind[];
}

export interface WhoCanChangeWarden {
  readonly principals: readonly ChangePrincipal[];
  /** Principals IAM would not simulate: each may hold any of it. */
  readonly unread: readonly string[];
}

/** An IAM or STS principal ARN: the only thing the simulator is asked about. */
export const IAM_PRINCIPAL_ARN = /^arn:aws[a-z-]*:(?:iam|sts)::[0-9]{12}:[A-Za-z0-9+=,.@_/:-]{1,512}$/;
const ARN = IAM_PRINCIPAL_ARN;
const MAX_PRINCIPALS = 2000;

/** Whether IAM's simulator allows `arn` any of `actions` on any of `resources`; a refusal to answer throws. */
export async function simulateAllowed(
  aws: SimulateAws,
  arn: string,
  actions: readonly string[],
  resources: readonly string[],
): Promise<boolean> {
  const results = await simulateResults(aws, {
    PolicySourceArn: arn,
    ActionNames: [...actions],
    ResourceArns: [...resources],
  });
  return results.some((e) => e.EvalDecision === "allowed");
}

/** Simulated over each principal; a principal that is not an IAM ARN, or that IAM will not answer for, is unread. */
export async function whoCanChangeWarden(
  aws: SimulateAws,
  principals: readonly string[],
  at: Where,
): Promise<WhoCanChangeWarden> {
  const out: ChangePrincipal[] = [];
  const unread: string[] = [];
  const all = [...new Set(principals)].sort();
  for (const [i, arn] of all.entries()) {
    if (i >= MAX_PRINCIPALS || !ARN.test(arn)) {
      unread.push(arn);
      continue;
    }
    try {
      const kinds: ChangeKind[] = [];
      for (const ask of CHANGE_ASKS) {
        const allowed = await simulateAllowed(aws, arn, ask.actions, ask.resources(at));
        if (allowed && !kinds.includes(ask.kind)) kinds.push(ask.kind);
      }
      if (kinds.length > 0) out.push({ arn, kinds });
    } catch {
      unread.push(arn);
    }
  }
  return { principals: out, unread };
}

const KIND_WORDS: Readonly<Record<ChangeKind, string>> = Object.freeze({
  administrator: "administrators",
  stacks: "principals allowed to update stacks named wardensec-*",
  stacksets:
    "principals allowed to drive Warden's StackSets, or to change, pass or assume its StackSets administration role",
  functions: "principals allowed to change wardensec-* functions",
  deploy_role: "principals allowed to pass Wardensec-Deploy",
  roles: "principals allowed to edit Wardensec-* roles",
  buckets: "principals allowed to change Warden buckets' policies",
});

/**
 * Wardensec-Deploy, the stacks' service role, holds no grant at rest: a deploy window attaches its policies for one
 * operation and detaches them once nothing marked is in progress. In parts, so a page can lead with the first and fold
 * the rest; DEPLOY_WINDOW_WORDS joins them wherever a stack operator's power is listed in full.
 */
export const DEPLOY_WINDOW_PARTS = Object.freeze({
  lead: "Wardensec-Deploy holds no grant at rest. The stack execution table shows which stacks use it.",
  opens:
    "The applier opens a deploy window when it applies a signed change. The approved setup session opens one for bootstrap operations before founding. Retirement opens one to delete Warden's own stacks during signed removal. The standing installer role cannot open a window.",
  closes: `A window closes when its operation completes, and at most 15 minutes after an apply. An attached window pages (wardensec-gate-deploy-window-stale) once no live operation has held it for ${IDLE_STALE_SECONDS === 3600 ? "an hour" : `${IDLE_STALE_SECONDS / 3600} hours`}.`,
  stop: "Sign the console closure with warden edge stop and its reopening with warden edge start. The administrator removes the console endpoint with warden edge remove.",
  left: "What is left: an IAM administrator can open a window by hand, and it pages; a CloudFormation request on a stack bound to Wardensec-Deploy can use that role's grants while a window is open, so allow those CloudFormation calls on wardensec-* stacks to administrators alone, and each such call that AWS accepts pages at the call (wardensec-watch-stack-calls); a call outside a window changes nothing but can leave its stack UPDATE_ROLLBACK_FAILED until the applier continues the rollback; and a refactor of a stack created in the last 15 minutes, which has no stack policy yet, is not refused; it pages.",
  /** The short form a page shows before the fold. */
  short: "A deploy window attaches its policies for one operation and detaches them when it completes.",
});
const P = DEPLOY_WINDOW_PARTS;
export const DEPLOY_WINDOW_WORDS = [P.lead, P.opens, P.closes, P.stop, P.left].join(" ");

/** The organisation's time-boxed administrator access. */
export const DEPLOY_WINDOW_ORG_WORDS = `In an organization the install policy admits the applier for signed console switches. To remove the console endpoint, an administrator of the management account runs ${releaseCommand("org", undefined, ["--admin-door"], "<release>")}, which opens administrator access for two hours. While that access is open any principal of Warden's account may change wardensec-hub, wardensec-gate and wardensec-edge and delete wardensec-edge and wardensec-address through a window, each call paging. ${ROOT_TRUST_HINT}`;

export const WHO_CAN_CHANGE_WORDS = Object.freeze({
  lede: "In this account these principals can still change Warden directly",
  caught: "Each such change is caught by self-drift and paged.",
  root: "the account's root user",
  unread: "Not read, so each may also",
  not_read: "Who can change Warden has not been read yet: the next full scheduled check reads it.",
  // Where nothing on this install reads the list: said plainly, never promised for a later check.
  not_made:
    "This release does not list by name who else can change Warden. Your administrators can, and anyone allowed to update its stacks or functions.",
  window: `${DEPLOY_WINDOW_WORDS} ${DEPLOY_WINDOW_ORG_WORDS}`,
  kinds: KIND_WORDS,
});

/** Principals by kind, administrators first; each principal under the first kind it holds. */
export function changeGroups(r: WhoCanChangeWarden): { kind: ChangeKind; words: string; arns: string[] }[] {
  return CHANGE_KINDS.map((kind) => ({
    kind,
    words: KIND_WORDS[kind],
    arns: r.principals.filter((p) => p.kinds[0] === kind).map((p) => p.arn),
  })).filter((g) => g.arns.length > 0);
}

/** The deploy role holds these grants by design (tools/deploy-policy.ts), so the list says whose it is. */
export const DEPLOY_ROLE_WORDS =
  "the deploy role: CloudFormation's own, for stacks bound to that role, with only the calls the released templates need and no grant outside a deploy window";

/** The row as lines: the sentence, then each group, then what was not read. Principal names are data. */
export function whoCanChangeLines(
  r: WhoCanChangeWarden,
  at?: Pick<Where, "partition" | "account" | "deployRoleSuffix">,
): string[] {
  const installed = at && deployRoleArnOf(at);
  const named = (arn: string) => (arn === installed ? `${arn} (${DEPLOY_ROLE_WORDS})` : arn);
  const groups = changeGroups(r).map((g) =>
    g.kind === "deploy_role"
      ? {
          ...g,
          words: installed
            ? "principals allowed to pass " + installed.split("/")[1]
            : "principals allowed to pass the deploy role",
        }
      : g,
  );
  return [
    `${WHO_CAN_CHANGE_WORDS.lede}: ${WHO_CAN_CHANGE_WORDS.root}${groups.length === 0 ? "" : `; ${groups.map((g) => g.words).join("; ")}`}.`,
    ...groups.map((g) => `${g.words}: ${g.arns.map(named).join(", ")}`),
    ...(r.unread.length === 0 ? [] : [`${WHO_CAN_CHANGE_WORDS.unread}: ${r.unread.join(", ")}`]),
    WHO_CAN_CHANGE_WORDS.window,
    WHO_CAN_CHANGE_WORDS.caught,
  ];
}

/** The stored read, taken strictly: ARNs and kinds from the closed list only; anything else is not a read. */
export function parseWhoCanChange(v: unknown): WhoCanChangeWarden | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  if (!Array.isArray(o.principals) || !Array.isArray(o.unread) || Object.keys(o).length !== 2) return null;
  const principals: ChangePrincipal[] = [];
  for (const p of o.principals.slice(0, MAX_PRINCIPALS)) {
    if (typeof p !== "object" || p === null) return null;
    const { arn, kinds } = p as Record<string, unknown>;
    if (typeof arn !== "string" || !ARN.test(arn) || !Array.isArray(kinds) || kinds.length === 0) return null;
    if (!kinds.every((k) => (CHANGE_KINDS as readonly unknown[]).includes(k))) return null;
    principals.push({ arn, kinds: kinds as ChangeKind[] });
  }
  const unread = o.unread.filter((u): u is string => typeof u === "string" && u.length <= 600).slice(0, MAX_PRINCIPALS);
  return { principals, unread };
}

export { STACK_EXECUTION };

export function stackExecutionFor(template: string, hosting: "ecs" | "eks" = "eks") {
  const file =
    template === "wardensec-base-deploy.yaml" && hosting === "ecs" ? "wardensec-base-deploy-ecs.yaml" : template;
  const row = STACK_EXECUTION.stacks.find((entry) => entry.template === file);
  if (row === undefined) throw new Error(`No execution authority for ${file}`);
  return row;
}

export const STACK_EXECUTION_TOKEN = "{{STACK_EXECUTION}}";

export function deployWindowPolicyWords(hosting: "ecs" | "eks"): string {
  const policies = STACK_EXECUTION.windowPolicies[hosting];
  const grants = policies.filter((name) => !name.includes("-Defend-"));
  const defend = policies.filter((name) => name.includes("-Defend-"));
  return `At rest, ${STACK_EXECUTION.deployRole} has no grants. An approved deploy window attaches ${grants.join(", ")} for the operation. When Defend is enabled, the window also attaches ${defend.join(", ")}. The window detaches the grants when the operation settles.`;
}

export function stackExecutionMarkdown(hosting: "ecs" | "eks"): string {
  const rows = STACK_EXECUTION.stacks.filter(({ template }) => {
    if (hosting === "ecs") {
      return !["wardensec-cluster.yaml", "wardensec-defend-cluster.yaml", "wardensec-base-deploy.yaml"].includes(
        template,
      );
    }
    return template !== "wardensec-ecs.yaml" && template !== "wardensec-base-deploy-ecs.yaml";
  });
  return [
    deployWindowPolicyWords(hosting),
    "",
    "| Stack | CloudFormation execution | Authorized recovery |",
    "|---|---|---|",
    ...rows.map(({ stack, role, recovery }) => `| \`${stack}\` | ${role} | ${recovery} |`),
  ].join("\n");
}
