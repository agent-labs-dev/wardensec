import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { isPinnedS3Version, RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../install/contract.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { fileMatches } from "../release/files.js";
import { installImageRepositoryUri, usesInstallImage } from "../release/image-source.js";
import type { ReleaseText } from "../release/text.js";
import { GATE_TEMPLATE, GATE_ZIP } from "./a02.js";
import { a03Plan, type ReleaseDirPort, readStoredIndex } from "./a03.js";
import { performedPlanSha256 } from "./performed.js";
import { type Described, describeOneStack } from "./stack-reads.js";

// Both the template and the task renderer set Linux and X86_64 on every Fargate task.
export const ECS_IMAGE_REQUIRED =
  "ECS setup requires a signed Linux x86-64 (linux/amd64) image for the installation repository.";
export const hasEcsImage = (release: ReleaseText): boolean =>
  usesInstallImage(release) && Object.hasOwn(release.image.platforms, "linux/amd64");

const original = z.object({ TemplateBody: z.string() });
const refused = (detail: string) => ({ ok: false as const, detail });
const output = (s: Described, key: string) => s.Outputs?.find((o) => o.OutputKey === key)?.OutputValue;
const param = (s: Described, key: string) => s.Parameters?.find((p) => p.ParameterKey === key)?.ParameterValue;

/**
 * ECS A03's scope: the base, the sealed release store and the one install service, wardensec-gate, made by A02 for ECS
 * hosting (Hosting=ecs, no cluster), each on this release's signed template.
 */
export async function ecsStockScope(
  aws: AwsCaller,
  dir: ReleaseDirPort,
  account: string,
  region: string,
  caller: string,
) {
  const prefix = `arn:aws:sts::${account}:assumed-role/Wardensec-Installer/wardensec-install-`;
  if (!caller.startsWith(prefix) || !/^\d+$/.test(caller.slice(prefix.length)))
    return refused("This step requires the scoped installer session after the release store has been sealed.");
  const verified = dir.release.verified;
  if (!hasEcsImage(verified.text)) return refused(ECS_IMAGE_REQUIRED);
  const sha = (name: string) => verified.text.files.find((f) => f.name === name)?.sha256 ?? "";
  const zip = sha(GATE_ZIP);
  const gateTemplate = sha(GATE_TEMPLATE);
  const names = [STACK_NAMES.base, RELEASE_STACK, STACK_NAMES.gate] as const;
  const [base, store, gate] = await Promise.all(names.map((name) => describeOneStack(aws, name)));
  if (!base || !store || !gate)
    return refused("The ECS base, sealed release store and install service must exist before setup can proceed.");
  const installId = output(base, "InstallId") ?? "";
  const bucket = `wardensec-release-${account}-${installId}`;
  const serial = isPinnedS3Version(param(base, "DeployJournalVersion"));
  const deployRole = `arn:aws:iam::${account}:role/Wardensec-Deploy${serial ? "V2" : ""}`;
  if (serial) {
    const foundation = await describeOneStack(aws, RELEASE_FOUNDATION_STACK);
    if (
      !foundation ||
      foundation.RoleARN !== undefined ||
      output(foundation, "ReleaseBucketName") !== bucket ||
      param(foundation, "InstallId") !== installId ||
      param(foundation, "ReleaseCustodyStage") !== "stocked"
    )
      return refused("The protected release foundation has not been sealed for ECS stock.");
  }
  if (
    !INSTALL_ID_PATTERN.test(installId) ||
    zip === "" ||
    gateTemplate === "" ||
    output(base, "ReleaseBucketName") !== bucket ||
    output(store, "ReleaseBucketName") !== bucket ||
    output(base, "ImageRepositoryUri") !== installImageRepositoryUri(account, region, installId) ||
    output(base, "DeployRoleArn") !== deployRole ||
    output(base, "InstallerRoleArn") !== `arn:aws:iam::${account}:role/Wardensec-Installer` ||
    store.RoleARN !== deployRole ||
    gate.RoleARN !== deployRole ||
    param(base, "NodeRoleArn") !== "" ||
    param(store, "NodeRoleArn") !== "" ||
    param(store, "InstallId") !== installId ||
    param(store, "BootstrapPrincipalArn") !== "" ||
    param(store, "Retiring") !== "no" ||
    param(store, "GateTemplateSha256") !== gateTemplate ||
    param(store, "GateZipSha256") !== zip ||
    param(gate, "Hosting") !== "ecs" ||
    param(gate, "ClusterName") !== "" ||
    param(gate, "InstallId") !== installId ||
    param(gate, "ReleaseBucket") !== bucket ||
    param(gate, "GateZipSha256") !== zip ||
    !isPinnedS3Version(param(gate, "GateZipVersion")) ||
    output(gate, "GateFunctionArn") !== `arn:aws:lambda:${region}:${account}:function:${STACK_NAMES.gate}:live`
  )
    return refused("The installed ECS install service, repository or sealed store differs from the selected release.");
  const stackIds: string[] = [];
  for (const [name, stack, bytes] of [
    [names[0], base, dir.release.read(`${names[0]}.yaml`)],
    [names[1], store, dir.release.read(`${names[1]}.yaml`)],
    [names[2], gate, dir.release.read(GATE_TEMPLATE)],
  ] as const) {
    const id = stack.StackId;
    const arnPrefix = `arn:aws:cloudformation:${region}:${account}:stack/${name}/`;
    if (
      id === undefined ||
      !id.startsWith(arnPrefix) ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id.slice(arnPrefix.length)) ||
      !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(stack.StackStatus ?? "") ||
      bytes === null
    )
      return refused(`${name} has no settled stack identity.`);
    const line = verified.text.files.find((f) => f.name === `${name}.yaml`);
    if (line === undefined || !fileMatches(line.name, bytes, line))
      return refused(`${name} has no matching signed release file.`);
    const body = await aws.call(
      "cloudformation",
      "GetTemplate",
      { StackName: id, TemplateStage: "Original" },
      original,
    );
    if (!Buffer.from(body.TemplateBody).equals(bytes))
      return refused(`${name} differs from the signed installation template.`);
    stackIds.push(id);
  }
  return { ok: true as const, bucket, installId, stackIds, gateZipVersion: param(gate, "GateZipVersion") ?? "" };
}

export async function ecsStockPlan(
  aws: AwsCaller,
  dir: ReleaseDirPort,
  account: string,
  region: string,
  caller: string,
) {
  const scope = await ecsStockScope(aws, dir, account, region, caller);
  if (!scope.ok) return scope;
  const { bucket, installId, stackIds, gateZipVersion } = scope;
  const index = await readStoredIndex(aws, bucket, account);
  if (!index.ok) return refused(index.unread);
  const plan = a03Plan(dir, bucket, index.stored, installId);
  if (!plan.ok) return refused(plan.unread);
  const sha = performedPlanSha256({
    act: "A03",
    release_sha256: dir.release.verified.release_sha256,
    account,
    region,
    watch_scope: "this-account",
    organization_id: "",
    changes: {
      hosting: "ecs",
      installId,
      stackIds,
      gateZipVersion,
      index: index.stored,
      stock: plan.changes,
    },
  });
  return { ok: true as const, sha, lines: plan.lines, bucket, installId, stored: index.stored, changes: plan.changes };
}
