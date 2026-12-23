import { z } from "zod";
import { RETIRING_PREVIEW_INCOMPLETE, replacementUnverified } from "../../footprint/uninstall-words.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { RELEASE_STACK } from "../../install/contract.js";
import { inProgress, WindowDiagnostic } from "../../install/deploy-window.js";
import { type HeldWait, inCreateWindow, inOperationWindow } from "../../install/deploy-window-caller.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { readRemovalStack } from "../../install/stack-removal.js";
import { type BootstrapStack, type Described, describe, firstFailure, STACK_POLLS, templateRefusal } from "../a02.js";
import type { ChangeRow } from "../changeset.js";
import { readChangeSet } from "../gate-client.js";
import { stackDrift } from "../go.js";
import { installOf, outputs, params, type StoppedDeps } from "./kept.js";
import { ChangedChild, type StoppedDeletes, shown } from "./remove-stack.js";

const CreateOut = z.object({ Id: z.string().optional(), StackId: z.string() });
export const RETIRING_CHANGES = ["ChartRepository", "ImageRepository"] as const;
/**
 * The release store set to Retiring yes as Wardensec-Deploy, inside a window: on its own template when that declares
 * Retiring, otherwise on the release's verified one. Refused unless AWS would modify the two repositories in place
 * and nothing else. Null when it holds Retiring yes.
 */
export async function preparePinnedReleaseStore(
  d: StoppedDeps,
  id: string,
  scope: RemovalScope,
  parameters: Readonly<Record<string, string>>,
  verifyIdentity?: () => Promise<void>,
): Promise<string | null> {
  const approved = await readRemovalStack(d.aws, scope, RELEASE_STACK, id);
  if (approved === null) return "the approved release store could not be read";
  const s = await describe(d.aws, id, true);
  if (
    s?.StackId !== id ||
    s.RoleARN !== approved.RoleARN ||
    s.StackStatus !== approved.StackStatus ||
    outputs(s).ReleaseBucketName !== `wardensec-release-${scope.account}-${scope.install}`
  )
    return "the approved release store or its bucket binding changed";
  return retire(d, s, parameters, verifyIdentity);
}

const completeChangeRows = z.object({ Changes: z.array(z.object({ ResourceChange: z.object({}) })).optional() });

/** Preserve the preview reader's cursor and reject a page with an unidentified change before it flattens the rows. */
function retiringPreview(aws: AwsCaller): AwsCaller {
  return {
    call(service, action, input, output, opts) {
      if (service !== "cloudformation" || action !== "DescribeChangeSet")
        throw new Error("unexpected release preview operation");
      return aws.call(
        "cloudformation",
        "DescribeChangeSet",
        {
          ChangeSetName: input.ChangeSetName,
          NextToken: input.NextToken,
        },
        output.refine((page) => completeChangeRows.safeParse(page).success),
        opts,
      );
    },
  };
}

export async function retire(
  d: StoppedDeps,
  s: Described,
  parameters: Readonly<Record<string, string>>,
  verifyIdentity?: () => Promise<void>,
  observeStatus?: (status: string | undefined) => void,
  batch?: StoppedDeletes,
): Promise<string | null> {
  const stackId = s.StackId;
  if (stackId === undefined) return "the release stack has no verified identity";
  const live = params(s);
  // Only Wardensec-Deploy may empty the repositories.
  const partition = /^arn:(aws[a-z-]*):cloudformation:/.exec(stackId)?.[1] ?? "aws";
  const suffix = live.DeployRoleSuffix === "V2" && d.window.roleGeneration === "2" ? "V2" : "";
  const role = `arn:${partition}:iam::${d.account}:role/Wardensec-Deploy${suffix}`;
  if (live.Retiring === "yes") {
    return s.RoleARN === role && !inProgress(s.StackStatus ?? "")
      ? null
      : "the Retiring update has not settled under the approved deploy role";
  }
  let template: { UsePreviousTemplate: true } | { TemplateBody: string } = { UsePreviousTemplate: true };
  if (!("Retiring" in live)) {
    const file = `${RELEASE_STACK}.yaml`;
    const bytes = d.release?.read(file) ?? null;
    const bad = d.release === null || bytes === null ? null : templateRefusal(RELEASE_STACK, d.release.verified, bytes);
    if (d.release === null || bytes === null || bad !== null) {
      return `its template declares no Retiring, and the release setup last ran gives no verified ${file} that does. Run warden uninstall again: it fetches and verifies that release's files first`;
    }
    template = { TemplateBody: Buffer.from(bytes).toString("utf8") };
  }
  const name = `wd-retiring-${live.InstallId ?? "install"}`;
  const verified =
    live.DeployRoleSuffix === suffix ? { ...parameters, DeployRoleSuffix: "previous stack value" } : parameters;
  const approved = Object.entries(verified);
  const keys = approved.filter(([, source]) => source === "previous stack value").map(([name]) => name);
  const expected = Object.fromEntries(
    approved.map(([name, source]) => [name, source === "previous stack value" ? (live[name] ?? "") : source]),
  );
  if (keys.some((name) => live[name] === undefined) || Object.keys(live).some((name) => !Object.hasOwn(verified, name)))
    return "the release stack parameters do not match the approved update";
  const make = async () => {
    await verifyIdentity?.();
    const made = await d.aws.call(
      "cloudformation",
      "CreateChangeSet",
      {
        StackName: stackId,
        ChangeSetName: name,
        ChangeSetType: "UPDATE",
        ClientToken: name,
        ...template,
        RoleARN: role,
        Capabilities: ["CAPABILITY_NAMED_IAM"],
        Description: "wardensec release store retiring",
        Parameters: [
          ...keys.sort().map((k) => ({ ParameterKey: k, UsePreviousValue: true })),
          { ParameterKey: "Retiring", ParameterValue: "yes" },
        ],
      },
      CreateOut,
    );
    if (made.StackId !== stackId) throw new ChangedChild("the release change set named another stack");
    const id = made.Id ?? "";
    return { id, read: id === "" ? null : await readChangeSet({ ...d, aws: retiringPreview(d.aws) }, id) };
  };
  let made: Awaited<
    ReturnType<typeof inCreateWindow<{ id: string; read: Awaited<ReturnType<typeof readChangeSet>> | null }>>
  >;
  try {
    made = batch ? await batch.proposal(make) : await inCreateWindow(d.window, () => make());
  } catch (e) {
    if (
      e instanceof z.ZodError ||
      (e instanceof AwsCallError && e.action === "DescribeChangeSet" && e.code === "InvalidResponse")
    )
      return RETIRING_PREVIEW_INCOMPLETE;
    if (e instanceof AwsCallError) return `CloudFormation refused its Retiring update (${codeOf(e)})`;
    throw e;
  }
  if (!made.ok) return `the deploy window did not open (${made.code})`;
  const { id, read } = made.value;
  if (read === null || !read.ok || read.described.StackId !== stackId)
    return "CloudFormation did not make its Retiring update's change set on the approved stack";
  if (read.described.Status !== "CREATE_COMPLETE" || read.rows.length === 0) return RETIRING_PREVIEW_INCOMPLETE;
  const bad = read.rows.filter(
    (r: ChangeRow) =>
      r.action !== "Modify" ||
      r.resourceType !== "AWS::ECR::Repository" ||
      r.replacement !== "False" ||
      !(RETIRING_CHANGES as readonly string[]).includes(r.logicalId),
  );
  if (bad.length > 0) {
    const unverified = bad.find(
      (row) => row.replacement !== "False" && RETIRING_CHANGES.some((id) => id === row.logicalId),
    );
    if (unverified) return replacementUnverified(unverified.logicalId);
    return `its Retiring update would ${bad.map((r) => `${r.action.toLowerCase()} ${r.logicalId}`).join(", ")}; it may only modify ${RETIRING_CHANGES.join(" and ")} in place. Change set ${name} is left unexecuted`;
  }
  const preview: Record<string, string> = Object.create(null);
  for (const p of read.described.Parameters ?? []) {
    const value = p.UsePreviousValue ? live[p.ParameterKey] : p.ParameterValue;
    if (value === undefined || Object.hasOwn(preview, p.ParameterKey))
      return "the release change set parameters could not be read";
    preview[p.ParameterKey] = value;
  }
  if (
    stackDrift({ id: RELEASE_STACK, committed: expected, derived: [] }, { parameters: preview }, new Map(), () => null)
      .length
  )
    return "the release change set parameters differ from the approved update";
  const ref = { region: d.region, stack: RELEASE_STACK, token: name, exact: { owner: live.InstallId ?? "", stackId } };
  const execute = (start: () => Promise<void>, wait: HeldWait<Described | null>) =>
    batch
      ? batch.run(ref, start, wait, d.sleep)
      : inOperationWindow(d.window, ref, start, wait, d.sleep, true, { reconcile: false });
  const ran = await execute(
    async () => {
      const exact = await describe(d.aws, stackId as BootstrapStack);
      if (exact?.StackId !== stackId || exact.RoleARN !== s.RoleARN || installOf(exact) !== live.InstallId)
        throw new ChangedChild("the release stack changed before Retiring");
      await verifyIdentity?.();
      await d.aws.call(
        "cloudformation",
        "ExecuteChangeSet",
        { ChangeSetName: id, StackName: stackId, ClientRequestToken: name },
        z.unknown(),
      );
    },
    async (sleep: StoppedDeps["sleep"]) => {
      let now: Described | null = null;
      for (let poll = 0; poll < STACK_POLLS; poll++) {
        now = await describe(d.aws, stackId as BootstrapStack);
        observeStatus?.(now?.StackStatus);
        if (!inProgress(now?.StackStatus ?? "")) break;
        await sleep(d.pollMs ?? 5000);
      }
      return { value: now, settled: now?.StackId === stackId && !inProgress(now.StackStatus ?? "") };
    },
  );
  if (!ran.ok) return `the deploy window did not open (${ran.code})`;
  const after = ran.value;
  if (after?.StackId === stackId && after.StackStatus === "UPDATE_COMPLETE" && params(after).Retiring === "yes")
    return null;
  const first = await firstFailure(d.aws, stackId, name);
  return `its Retiring update left it ${shown(after?.StackStatus ?? "")}${first === null ? "" : `; the first failure: ${first}`}`;
}

/**
 * Why the release store's retirement stopped, in words that name the cause: the removal's own check or the deploy
 * window's (its message), or the AWS call and its code; never the bare class name of an error.
 */
export function retireFailure(error: unknown): string {
  if (error instanceof ChangedChild || error instanceof WindowDiagnostic) return error.message.replace(/\.$/, "");
  const call = error instanceof AwsCallError ? `${error.service}:${error.action} answered ` : "";
  return `the approved release stack could not be verified (${call}${codeOf(error)})`;
}
