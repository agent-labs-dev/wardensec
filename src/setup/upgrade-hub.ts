import { createHash } from "node:crypto";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import { releaseCommand } from "../release/command.js";
import { type CanonLine, canonMatches, type FileLine } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";
import { awsFailureLines } from "./aws-failure-words.js";
import type { UpgradeGate } from "./dispatch-surface.js";
import { settledTransitionStack } from "./gate-transition.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { type MoveIo, moveRefusalLines } from "./upgrade.js";
import {
  formatStackWaitDetail,
  HUB_ALARM_CHANGES,
  observeValue,
  verifyHubChangeSet,
  waitForUpgradeStack,
} from "./upgrade-observe.js";

export type UpgradeHub = {
  readonly aws: AwsCaller;
  readonly installId: string;
  readonly file: FileLine;
  readonly canon: CanonLine;
};

export type HubMove = {
  readonly planSha256?: string;
  readonly card: readonly string[];
  apply(): Promise<boolean>;
  discard(): Promise<unknown>;
};

/** Review the hub before moving code so a refused or rolled-back alarm update leaves the current gate serving. */
export async function planUpgradeHub(m: {
  readonly hub?: UpgradeHub;
  readonly reads: ReadOnlyAws;
  readonly hosting: "eks" | "ecs";
  readonly io: MoveIo;
  readonly planOnly: boolean;
  readonly release: VerifiedRelease;
  readonly gate: UpgradeGate;
}): Promise<HubMove | null> {
  const {
    hub,
    reads,
    hosting,
    io,
    planOnly,
    release,
    gate: { port },
  } = m;
  const unchanged = { card: [], apply: async () => true, discard: async () => undefined };
  if (hub === undefined) return unchanged;
  const name = STACK_NAMES.hub;
  const upgradeCmd = releaseCommand("upgrade", undefined, [], release.text.release);
  const fail = (code: string, detail: string) => {
    io.out([`${code}: ${detail}`]);
    return null;
  };
  const awsStop = (error: AwsCallError) => {
    io.out(awsFailureLines(name, error, { command: "upgrade", resume: `\`${upgradeCmd}\`` }));
  };
  const readHub = () => readStack(reads, name, undefined, { conclusive: true });
  const onRelease = async (id: string) => {
    const out = await observeValue(
      "stack_status",
      `${name} template`,
      () =>
        hub.aws.call(
          "cloudformation",
          "GetTemplate",
          { StackName: id, TemplateStage: "Original" },
          z.object({ TemplateBody: z.string() }),
        ),
      io,
      upgradeCmd,
    );
    return out.ok && canonMatches(hub.file.name, Buffer.from(out.value.TemplateBody), hub.canon);
  };
  const { stack: before, failure: beforeFailure } = await waitForUpgradeStack(readHub, name, io, upgradeCmd);
  const retry = "Rerun the same upgrade command after the hub stack settles.";
  if (beforeFailure !== null) {
    io.out([formatSetupRefusal("HUB_DEPLOY_NOT_SETTLED", "PREFLIGHT", formatStackWaitDetail(name, beforeFailure))]);
    return null;
  }
  if (
    before?.parameters.InstallId !== hub.installId ||
    before.parameters.Hosting !== hosting ||
    !settledTransitionStack(before.status)
  )
    return fail(
      raiseSetupRefusal("HUB_STACK_UNVERIFIED", "PREFLIGHT"),
      "Check the hub stack's install ID, hosting and CloudFormation events before retrying.",
    );
  if (await onRelease(before.id)) return unchanged;
  const result = await port
    .planStack("hub", release.release_sha256, planOnly)
    .catch((error: unknown) => (error instanceof AwsCallError ? error : null));
  if (result instanceof AwsCallError) {
    awsStop(result);
    return null;
  }
  if (!result?.ok) {
    io.out(moveRefusalLines("upgrade", release.text.release, result?.refusals ?? [], "plan", io.sourceProfile));
    return fail(
      raiseSetupRefusal("HUB_PLAN_UNVERIFIED", "PREFLIGHT"),
      "Check the hub stack and rerun the same upgrade command.",
    );
  }
  const { plan } = result;
  const discard = () =>
    planOnly ? Promise.resolve() : (port.discardStack?.(plan.plan_sha256).catch(() => null) ?? Promise.resolve());
  const binding = plan.stackBinding;
  const sameParams = (live: Readonly<Record<string, string>>) =>
    binding !== undefined &&
    Object.keys(binding.parameters).length === Object.keys(live).length &&
    Object.entries(live).every(
      ([key, value]) => binding.parameters[key] === createHash("sha256").update(value).digest("hex"),
    );
  const changes = binding?.changes ?? [];
  const exactChangeSet = () =>
    verifyHubChangeSet({
      aws: hub.aws,
      arn: binding?.changeSetArn,
      stackId: before.id,
      changes,
      name,
      io,
      upgradeCmd,
    });
  const refusePlan = async (reason: string) => {
    await discard();
    if (plan.blockers.length)
      io.out(moveRefusalLines("upgrade", release.text.release, plan.blockers, "plan", io.sourceProfile));
    return fail(raiseSetupRefusal("HUB_PLAN_UNVERIFIED", "PREFLIGHT"), `${reason} Check the plan with Warden support.`);
  };
  if (!plan.executable) return refusePlan("The hub plan is not executable.");
  if (!plan.changed) return refusePlan("The hub plan contains no change.");
  if (plan.needs.length !== 0) return refusePlan("The hub plan still has unmet approval requirements.");
  if (binding?.release !== release.release_sha256)
    return refusePlan("The hub plan does not identify the requested release.");
  if (binding.template !== hub.file.sha256) return refusePlan("The hub template differs from the verified release.");
  if (!sameParams(before.parameters)) return refusePlan("The hub parameters differ from the current stack.");
  if (changes.length === 0 || changes.some((line) => !HUB_ALARM_CHANGES.has(line)))
    return refusePlan("The hub changes must update only the silence alarms in place.");
  if (!planOnly && !(await exactChangeSet()))
    return refusePlan("The CloudFormation change set could not be verified against the hub plan.");
  return {
    planSha256: plan.plan_sha256,
    card: [
      `${name} -> ${release.text.release} (${release.release_sha256.slice(0, 12)})`,
      "Update how the silence alarms handle missing heartbeats.",
      ...changes,
    ],
    discard,
    async apply() {
      const currentObs = await observeValue("stack_status", `${name} stack`, readHub, io, upgradeCmd);
      const current = currentObs.ok ? currentObs.value : null;
      if (
        current?.id !== before.id ||
        !settledTransitionStack(current.status) ||
        !sameParams(current.parameters) ||
        !(await exactChangeSet())
      ) {
        await discard();
        fail(
          raiseSetupRefusal("HUB_PLAN_STALE", "APPROVED"),
          "The hub changed after review. Rerun the same upgrade command to review it again.",
        );
        return false;
      }
      const applied = await port
        .applyStack(plan.plan_sha256)
        .catch((error: unknown) => (error instanceof AwsCallError ? error : null));
      if (applied instanceof AwsCallError) {
        awsStop(applied);
        return false;
      }
      if (!applied?.ok) {
        io.out(moveRefusalLines("upgrade", release.text.release, applied?.refusals ?? [], "apply", io.sourceProfile));
        fail(raiseSetupRefusal("HUB_APPLY_UNVERIFIED", "APPROVED"), `Check the hub's CloudFormation events. ${retry}`);
        return false;
      }
      const { stack: after, failure: afterFailure } = await waitForUpgradeStack(readHub, name, io, upgradeCmd);
      if (
        afterFailure === null &&
        after?.id === before.id &&
        after.status === "UPDATE_COMPLETE" &&
        sameParams(after.parameters) &&
        (await onRelease(after.id))
      )
        return true;
      if (afterFailure !== null) {
        io.out([formatSetupRefusal("HUB_DEPLOY_NOT_SETTLED", "APPROVED", formatStackWaitDetail(name, afterFailure))]);
      } else {
        fail(
          raiseSetupRefusal("HUB_UPDATE_UNVERIFIED", "APPROVED"),
          after?.status === "UPDATE_ROLLBACK_FAILED"
            ? "CloudFormation could not roll the hub back. Ask your AWS administrator to complete the rollback before retrying."
            : `Check the hub's CloudFormation events for a rollback or failed update. ${retry}`,
        );
      }
      return false;
    },
  };
}
