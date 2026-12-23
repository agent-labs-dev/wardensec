import { z } from "zod";
import { isNotFound } from "../aws.js";
import { callAllListed } from "../aws-call.js";
import { clip, fixOf, githubRepository, needsOf, type RowDeps, rowResult, tryLink } from "../context.js";
import { INSTALL_SECTIONS, installStep, R7 } from "../copy.js";
import { executionRoleQuickCreateUrl, installDocUrl, stackSetUrl } from "../links.js";
import type { CheckResult, InstallCheck, InstallContext } from "./types.js";

// R7. Accounts to read (INSTALL Step 11).

export const SPOKE_STACK_SET = "wardensec-spoke";

const DescribeStackSetOutput = z.object({ StackSet: z.object({ Status: z.string().optional() }).optional() });
const ListStackInstancesOutput = z.object({
  Summaries: z
    .array(
      z.object({
        Account: z.string().optional(),
        Status: z.string().optional(),
        StatusReason: z.string().optional(),
        StackInstanceStatus: z.object({ DetailedStatus: z.string().optional() }).optional(),
      }),
    )
    .optional(),
});
const ListAccountsOutput = z.object({
  Accounts: z.array(z.object({ Id: z.string().optional(), Name: z.string().optional() })).optional(),
});

export function r07Accounts(deps: RowDeps): InstallCheck {
  return { id: "R7", needs: needsOf("R7"), phase: 1, run: (ctx) => checkAccounts(deps, ctx) };
}

async function accountNames(ctx: InstallContext): Promise<Map<string, string>> {
  try {
    // Every page: an organization of more than twenty accounts names the rest too.
    const out = await callAllListed(
      ctx.aws,
      "organizations",
      "ListAccounts",
      { MaxResults: 20 },
      ListAccountsOutput,
      "Accounts",
    );
    return new Map((out.Accounts ?? []).flatMap((a) => (a.Id && a.Name ? [[a.Id, clip(a.Name, 50)] as const] : [])));
  } catch {
    return new Map();
  }
}

async function checkAccounts(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const repo = await githubRepository(ctx);
  const step = installStep(INSTALL_SECTIONS.spokes);
  const docLink =
    repo === null
      ? tryLink(() => stackSetUrl({ region: s.region, name: SPOKE_STACK_SET }))
      : installDocUrl(INSTALL_SECTIONS.spokes);
  const followFix = fixOf(R7.followStep(step), docLink);
  try {
    await ctx.aws.call("cloudformation", "DescribeStackSet", { StackSetName: SPOKE_STACK_SET }, DescribeStackSetOutput);
  } catch (e) {
    if (isNotFound(e, "StackSetNotFoundException")) {
      return rowResult(ctx, "R7", "needs_you", R7.noStackSet, [], followFix);
    }
    throw e;
  }
  const [instances, names] = await Promise.all([
    // Every page: the hub's own instance is not among the first hundred of a larger set.
    callAllListed(
      ctx.aws,
      "cloudformation",
      "ListStackInstances",
      { StackSetName: SPOKE_STACK_SET, MaxResults: 100 },
      ListStackInstancesOutput,
      "Summaries",
    ),
    accountNames(ctx),
  ]);
  const summaries = instances.Summaries ?? [];
  const label = (account: string) => {
    const name = names.get(account);
    return name === undefined ? account : `${name} (${account})`;
  };
  if (!summaries.some((i) => i.Account === s.account)) {
    return rowResult(ctx, "R7", "problem", R7.hubMissing(label(s.account)), [], followFix);
  }
  for (const instance of summaries) {
    if (instance.Status === "CURRENT") continue;
    const account = instance.Account ?? "unknown";
    const detailed = instance.StackInstanceStatus?.DetailedStatus ?? "";
    if (detailed === "RUNNING" || detailed === "PENDING") {
      return rowResult(ctx, "R7", "waiting", R7.running(label(account)), [], fixOf(R7.runningFix));
    }
    const status = instance.Status ?? "UNKNOWN";
    const reason = clip(instance.StatusReason ?? "", 200);
    if (reason.includes("AWSCloudFormationStackSetExecutionRole")) {
      const link = tryLink(() => executionRoleQuickCreateUrl({ region: s.region, administratorAccount: s.account }));
      return rowResult(
        ctx,
        "R7",
        "problem",
        R7.outdatedExecutionRole(label(account), status, reason),
        [],
        fixOf(R7.executionRoleFix(account), link),
      );
    }
    return rowResult(ctx, "R7", "problem", R7.instanceStatus(label(account), status, reason), [], followFix);
  }
  return rowResult(ctx, "R7", "done", R7.done(summaries.length), [
    { label: R7.instancesLabel, value: summaries.map((i) => label(i.Account ?? "unknown")).join(", ") },
  ]);
}
