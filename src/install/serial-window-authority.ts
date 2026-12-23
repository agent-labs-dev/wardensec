import { createHash } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import type { StackRecord } from "./context.js";
import { isPinnedS3Version, STACK_NAMES } from "./contract.js";
import { deployRoleArnOf, WindowJournalHold } from "./deploy-window.js";
import type { SerialWindowAuthority, SerialWindowBlobs } from "./journal-window-port.js";
import { windowContext } from "./window-context.js";
import type { SerialBinding, SerialHead } from "./window-journal.js";

export const serialDigest = (fields: readonly string[]): string =>
  createHash("sha256").update(canon(fields)).digest("hex");

export function serialRunId(plan: string): string {
  if (!/^[a-f0-9]{64}$/.test(plan)) throw new WindowJournalHold("The deployment approval digest is unreadable.");
  return `${plan.slice(0, 8)}-${plan.slice(8, 12)}-4${plan.slice(13, 16)}-8${plan.slice(17, 20)}-${plan.slice(20, 32)}`;
}

export function serialRoleArn(account: string, partition: string): string {
  return deployRoleArnOf({ account, partition, deployRoleSuffix: "V2" });
}

export { deployRoleArnOf };

/** The adapter supplies fresh approval and credential evidence from the actor's ordinary entry point. */
export function verifiedSerialWindowAuthority(deps: {
  readonly head: SerialHead;
  readonly execution: string;
  readonly nextRun?: Pick<SerialBinding, "run" | "plan">;
  readonly blobs: SerialWindowBlobs;
  readonly readPhysicalRole: () => Promise<string>;
  readonly readApproval: (binding: SerialBinding) => Promise<{ issued: number; expires: number }>;
}): SerialWindowAuthority {
  return {
    head: deps.head,
    execution: deps.execution,
    ...(deps.nextRun ? { nextRun: deps.nextRun } : {}),
    blobs: deps.blobs,
    async verify(binding) {
      const admitted = deps.head.state;
      if (
        binding.owner !== deps.execution ||
        binding.run !== (deps.nextRun?.run ?? admitted.run) ||
        binding.plan !== (deps.nextRun?.plan ?? admitted.plan) ||
        binding.scope !== admitted.scope ||
        binding.role !== admitted.role ||
        binding.role !== (await windowContext.exit(deps.readPhysicalRole))
      )
        throw new WindowJournalHold("The serial deploy journal no longer names the approved physical deploy role.");
      const signIn = await windowContext.exit(() => deps.readApproval(binding));
      if (
        !Number.isSafeInteger(signIn.issued) ||
        !Number.isSafeInteger(signIn.expires) ||
        signIn.issued < 0 ||
        signIn.expires <= signIn.issued
      )
        throw new WindowJournalHold("The sign-in window cannot be verified.");
      return signIn;
    },
  };
}

export type SerialEstate = {
  readonly account: string;
  readonly partition: string;
  readonly region: string;
  readonly install: string;
};

export function serialEstateDigest(scope: SerialEstate): string {
  return serialDigest([scope.partition, scope.account, scope.region, scope.install]);
}

export function serialRoleIntent(scope: SerialEstate): string {
  return serialDigest(["2", serialRoleArn(scope.account, scope.partition), serialEstateDigest(scope)]);
}

export function serialPhysicalRole(arn: string, id: string): string {
  return serialDigest(["2", arn, id]);
}

const settled = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]);

export function serialAdmissionVersion(base: StackRecord, scope: SerialEstate): string | null {
  const arn = serialRoleArn(scope.account, scope.partition);
  const version = base.parameters.DeployJournalVersion;
  if (!version && base.outputs.DeployRoleArn !== arn) return null;
  if (
    !isPinnedS3Version(version) ||
    base.roleArn !== undefined ||
    !settled.has(base.status) ||
    !base.id.startsWith(
      `arn:${scope.partition}:cloudformation:${scope.region}:${scope.account}:stack/${STACK_NAMES.base}/`,
    ) ||
    base.parameters.InstallId !== scope.install ||
    base.outputs.DeployRoleArn !== arn
  )
    throw new WindowJournalHold(
      "The base stack does not verify the fresh deploy role and its initial journal version.",
    );
  return version;
}
