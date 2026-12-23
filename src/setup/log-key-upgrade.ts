import { inRegion } from "../install/aws.js";
import type { AwsCaller } from "../install/aws-call.js";
import { SIGN_IN_STACK } from "../install/contract.js";
import { logPropertyUpdate } from "../install/log-encryption.js";
import { releaseCommand } from "../release/command.js";
import type { ChangeRow } from "./changeset.js";
import { type Described, describeOneStack } from "./stack-reads.js";

export function logKeyUpgradeRequired(release: string): string {
  const command = releaseCommand("base-update", undefined, [], release);
  return `The installation's log encryption key could not be read. An administrator must complete ${command}, then rerun the upgrade.`;
}

export function installKeyArn(value: string | undefined, stackId: string | undefined): string | undefined {
  const scope = /^arn:(aws):cloudformation:([a-z0-9-]+):([0-9]{12}):stack\//.exec(stackId ?? "");
  const arn = /^arn:(aws):kms:([a-z0-9-]+):([0-9]{12}):key\/[a-f0-9-]{36}$/.exec(value ?? "");
  return scope && arn && scope.slice(1).every((part, i) => part === arn[i + 1]) ? value : undefined;
}

export function stackOutput(stack: Described | undefined | null, key: string): string | undefined {
  const rows = stack?.Outputs?.filter(({ OutputKey }) => OutputKey === key);
  return rows?.length === 1 ? rows[0]?.OutputValue : undefined;
}

export function logKeyArn(signIn: Described | null): string | undefined {
  return installKeyArn(stackOutput(signIn, "LogsKeyArn"), signIn?.StackId);
}

export async function readInstallLogSettings(
  aws: AwsCaller,
  account: string,
  region: string,
  installId: string,
): Promise<{ key: string; auditor: string } | undefined> {
  const signIn = await describeOneStack(inRegion(aws, region), SIGN_IN_STACK, true).catch(() => null);
  if (
    !signIn?.StackId?.startsWith(`arn:aws:cloudformation:${region}:${account}:stack/${SIGN_IN_STACK}/`) ||
    signIn.RoleARN !== undefined ||
    !["UPDATE_COMPLETE", "CREATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(signIn.StackStatus ?? "") ||
    !signIn.Parameters?.some((p) => p.ParameterKey === "InstallId" && p.ParameterValue === installId)
  )
    return undefined;
  const key = logKeyArn(signIn);
  if (!key) return undefined;
  const arn = stackOutput(signIn, "AuditorRoleArn");
  const prefix = `arn:aws:iam::${account}:role/`;
  const auditor = arn?.startsWith(prefix) ? arn.slice(prefix.length) : "";
  if (
    (arn !== undefined && !/^[\w+=,.@-]{1,64}$/.test(auditor)) ||
    (signIn.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "OperatorRoles" && ParameterValue === "create",
    ) &&
      auditor === "")
  )
    return undefined;
  return { key, auditor };
}

export function logEncryptionUpdate(row: ChangeRow, logicalId: string, tagsOnly = false): boolean {
  return (
    row.logicalId === logicalId &&
    row.resourceType === "AWS::Logs::LogGroup" &&
    row.action === "Modify" &&
    row.replacement === "False" &&
    !!row.targets?.length &&
    row.targets.every(({ Attribute, Name, Path }) =>
      logPropertyUpdate({ attribute: Attribute, name: Name, path: Path }, tagsOnly),
    )
  );
}
