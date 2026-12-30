import { join } from "node:path";
import { z } from "zod";
import { stackSetOf } from "../../footprint/expected.js";
import { isAwsPlace } from "../../footprint/record.js";
import type { PlanStep, UninstallPlan } from "../../footprint/uninstall-plan.js";
import { attemptKey, confirmationSummary } from "../../gate/retire/freeze-attempt.js";
import { RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import { readPinDecision } from "../../gate/retire/pins.js";
import { AwsCallError, type AwsCaller, callAllPages } from "../../install/aws-call.js";
import { readStack } from "../../install/context.js";
import { RELEASE_STACK, STACK_NAMES } from "../../install/contract.js";
import {
  allWindowPolicies,
  DEPLOY_ROLE_NAME,
  fuseLast,
  isFusePolicy,
  nonFuseAttachments,
  SERIAL_DEPLOY_ROLE_NAME,
  WindowDiagnostic,
  WindowJournalHold,
  type WindowPort,
  windowDeployRoleName,
} from "../../install/deploy-window.js";
import { callerWindowPort } from "../../install/deploy-window-caller.js";
import { hostedZoneId } from "../../install/dns-records.js";
import { taskFamilyOf } from "../../install/ecs-teardown.js";
import { changedStackResource, type RemovalEvidence } from "../../install/removal-evidence.js";
import { type RemovalScope, type RemovalTargets, removalRegion, removalToken } from "../../install/removal-target.js";
import {
  type Credentials,
  pendingKeyDeletion,
  type RetainedInput,
  retainedIdentityKey,
  taggedWith,
} from "../../install/retained.js";
import { needsContinuity, retainedIdentity } from "../../install/retained-identity.js";
import {
  MAX_MANIFEST_BYTES,
  type RetirementManifest,
  retirementManifestKey,
  retirementSubmission,
} from "../../install/retirement-manifest.js";
import { readDeployRole, readRemovalStack, readStackEvidence, removalCompleted } from "../../install/stack-removal.js";
import { callerWindowJournal } from "../../install/window-journal-caller.js";
import { redactString } from "../../redact/log-text.js";
import type { SetupAws } from "../aws.js";
import { recoverInstallerWindow } from "../recover-window.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { UninstallEntryDeps, UninstallEntryResult } from "../uninstall-entry.js";
import { ORIGINAL_MACHINE } from "../uninstall-words.js";
import { windowCommandDoor } from "../window-status.js";
import { approvalFile, PreviousApprovalVersion } from "./local-approval.js";
import { isMemberStackSetStep, memberStackSetsLeft } from "./member-stacksets.js";
import { nodeNamesIo } from "./names.js";
import { ADMINISTRATOR_REMOVAL_GUIDE } from "./read-report.js";
import { recoverStoppedSerialWindow } from "./serial-removal.js";
import type { RemovalSession } from "./session-end.js";
import type { StoppedDeps, StoppedResult } from "./stopped-plan.js";
import { UNINSTALL_STACKS } from "./targets.js";
import { EARLIER_PREVIEW, hasWindowProtocol } from "./window-freeze.js";

/**
 * A fresh install's window is on role/Wardensec-DeployV2 under its protocol-3 journal; Wardensec-Deploy does not exist
 * there, so the generation the scope proved picks the port, never the caller's default.
 */
async function serialRecoveryPort(d: StoppedDeps, scope: RemovalScope): Promise<WindowPort> {
  const base = await readStack(d.aws, STACK_NAMES.base, scope.region, { conclusive: true });
  const port =
    base && base.status !== "DELETE_COMPLETE"
      ? (
          await windowCommandDoor({
            aws: d.aws,
            account: scope.account,
            partition: scope.partition,
            region: scope.region,
            base,
            now: d.window.now,
            sleep: d.window.sleep,
            ...(d.window.settling ? { settling: d.window.settling } : {}),
          })
        ).raw
      : callerWindowPort({
          aws: d.aws,
          account: scope.account,
          partition: scope.partition,
          roleGeneration: "2",
          now: d.window.now,
          sleep: d.window.sleep,
          random: d.window.random,
          ...(d.window.settling ? { settling: d.window.settling } : {}),
        });
  if (port.roleGeneration !== "2" || (base && base.parameters.InstallId !== scope.install))
    throw new WindowJournalHold(
      `${STACK_NAMES.base} does not verify install ${scope.install}'s role/${SERIAL_DEPLOY_ROLE_NAME}, which this removal approved. No AWS change was made. Check that stack, then run warden uninstall.`,
    );
  return port;
}

export async function recoverStoppedWindow(d: StoppedDeps, scope: RemovalScope, recoverySession: string) {
  if (scope.deployRoleSuffix === "V2") {
    const window = await serialRecoveryPort(d, scope);
    await recoverStoppedSerialWindow({ ...d, window, recoveringSession: recoverySession }, scope);
    return;
  }
  const tags = await d.window.roleTags();
  const candidate = Object.entries(tags).some(
    ([k, v]) => k.startsWith("wardensec:window:stack:") && v.startsWith(`${d.region} ${STACK_NAMES.cluster} `),
  );
  const journal = callerWindowJournal(d.aws, scope.account, scope.install, scope.region);
  const before = await journal.read();
  if (candidate || before?.state.pending) {
    const names = d.names;
    if (!names?.files.writeNew) throw new Error("The recovery receipt cannot be recorded.");
    const writeReceipt = names.files.writeNew.bind(names.files);
    if (!before?.state.frozen) {
      const now = d.now ?? Date.now;
      const confirm = async (message: string, revision: string) => {
        const dir = join(names.dir, scope.install);
        const file = join(dir, `legacy-sender-ended-${revision}.json`);
        const legacy = z.object({
          actor: z.string().min(1),
          at: z.number().int().positive(),
          confirmation: z.literal("ENDED"),
        });
        const stored = names.files.read(file);
        if (stored !== null) return legacy.safeParse(JSON.parse(stored)).success;
        d.print([message]);
        if ((await d.ask("Type ENDED to confirm the originating process has ended: ")).trim() !== "ENDED") return false;
        names.files.mkdir(dir);
        writeReceipt(file, JSON.stringify({ actor: recoverySession, at: now(), confirmation: "ENDED" }));
        return true;
      };
      await recoverInstallerWindow(
        d.window,
        journal,
        recoverySession,
        (lines) => {
          names.files.mkdir(join(names.dir, scope.install));
          writeReceipt(join(names.dir, scope.install, `deploy-window-recovery-${now()}.json`), JSON.stringify(lines));
          d.print(lines);
        },
        confirm,
      );
    }
  }
}

/** A fresh install's recovery names its own next step; an AWS refusal is fixed by allowing that call, not by recovery. */
export function recoveryStopped(d: StoppedDeps, scope: RemovalScope, error: unknown): StoppedResult {
  const role = scope.deployRoleSuffix === "V2" ? SERIAL_DEPLOY_ROLE_NAME : windowDeployRoleName(d.window);
  const stop = (lines: string[]): StoppedResult => {
    d.print(lines);
    return { state: "unconfirmed", detail: lines[0] ?? "" };
  };
  if (error instanceof AwsCallError) {
    const of = error.service === "iam" ? "for" : "while checking the deploy window of";
    const refused = `${error.service}:${error.action} answered ${error.code} ${of} role/${role}.`;
    if (/^(List|Get|Describe)/.test(error.action))
      return stop([refused, "Restore that read and run warden uninstall."]);
    return stop([refused, "Allow that call for this session and run warden uninstall."]);
  }
  if (error instanceof WindowDiagnostic && scope.deployRoleSuffix === "V2") return stop([error.message]);
  if (error instanceof WindowDiagnostic)
    return stop([
      error.message,
      "Run warden setup recover --window in the administrator session before retrying uninstall.",
    ]);
  const why = error instanceof Error ? error.message : "unreadable evidence";
  return stop([
    `The installer deploy window on role/${role} could not be checked: ${why}`,
    "Resolve that and run warden uninstall.",
  ]);
}

export const SnapshotBody = z.object({ ContentLength: z.number().optional(), Body: z.unknown() });

export const SnapshotVersions = z.object({
  IsTruncated: z.boolean(),
  Versions: z.array(z.object({ Key: z.string().min(1), VersionId: z.string().min(1) })).optional(),
  DeleteMarkers: z.array(z.object({ Key: z.string().min(1), VersionId: z.string().min(1) })).optional(),
});

export function manifestVersion(pages: readonly z.infer<typeof SnapshotVersions>[], key: string) {
  const versions = pages.flatMap((p) => p.Versions ?? []).filter((v) => v.Key === key);
  const markers = pages.flatMap((p) => p.DeleteMarkers ?? []).filter((m) => m.Key === key);
  if (versions.length === 0 && markers.length === 0) return null;
  const version = versions[0]?.VersionId;
  if (versions.length !== 1 || markers.length > 0 || version === undefined)
    throw new Error("the pinned stack set is not one write-once object");
  return version;
}

export async function manifestText(got: z.infer<typeof SnapshotBody>, maxBytes: number): Promise<string> {
  const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
  if (
    got.ContentLength === undefined ||
    got.ContentLength > maxBytes ||
    body === null ||
    typeof body !== "object" ||
    typeof body.transformToByteArray !== "function"
  )
    throw new Error("the pinned stack set could not be read");
  const bytes = (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
  if (bytes.length !== got.ContentLength) throw new Error("the pinned stack set was cut short");
  return Buffer.from(bytes).toString("utf8");
}

/** After the hub goes the administrator reads the same service-owned record at its original address. */
export async function confirmedSessionReport(
  admin: AwsCaller,
  scope: RemovalScope,
  run: string,
  expected: { ref: string; id: string },
) {
  const result = await admin.call(
    "s3",
    "GetObject",
    {
      Bucket: `wardensec-state-${scope.account}-${scope.install}`,
      ExpectedBucketOwner: scope.account,
      Key: attemptKey(scope.install, run),
    },
    SnapshotBody,
  );
  const body = result.Body as { transformToByteArray?: () => Promise<Uint8Array> } | null;
  if (!result.ContentLength || result.ContentLength > 1024 * 1024 || typeof body?.transformToByteArray !== "function")
    throw new Error("unreadable removal summary");
  const bytes = await body.transformToByteArray();
  if (bytes.length !== result.ContentLength) throw new Error("incomplete removal summary");
  return confirmationSummary(bytes, expected);
}

/** Ends a run whose session is over with its one paragraph; null while AWS still accepts the session. */
export async function sessionStopped(
  d: UninstallEntryDeps,
  session: RemovalSession,
  signedUntil: number | null,
  stop: Parameters<RemovalSession["stopped"]>[0] = {},
): Promise<UninstallEntryResult | null> {
  const said = await session.stopped(stop, signedUntil);
  if (said === null) return null;
  d.print([said]);
  return { exit: 1, code: raiseSetupRefusal("UNINSTALL_SESSION_EXPIRED", "APPROVED") };
}

export async function protocolRefusal(
  d: UninstallEntryDeps,
  session: RemovalSession,
): Promise<UninstallEntryResult | null> {
  let gateVersion: Awaited<ReturnType<typeof readStack>>;
  try {
    gateVersion = await readStack(d.readOnly, STACK_NAMES.gate, d.region, { conclusive: true });
  } catch {
    const ended = await sessionStopped(d, session, null);
    if (ended) return ended;
    d.print(["The install service's deployment journal protocol could not be verified. No removal write was sent."]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  if (
    gateVersion &&
    gateVersion.status !== "DELETE_COMPLETE" &&
    !["1", "3"].includes(gateVersion.outputs.DeployWindowProtocol ?? "")
  ) {
    d.print([EARLIER_PREVIEW]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  const gateInstall = gateVersion?.parameters.InstallId;
  if (d.journalDir && gateInstall && /^[a-z2-7]{8}$/.test(gateInstall)) {
    const raw = (d.namesIo ?? nodeNamesIo()).read(approvalFile(d.journalDir, gateInstall));
    if (raw !== null && !hasWindowProtocol(raw)) {
      let earlier: string[] = [];
      try {
        if (JSON.parse(raw).v === 1) earlier = [new PreviousApprovalVersion().message];
      } catch {
        /* An unread approval cannot authorize a write. */
      }
      d.print([...earlier, EARLIER_PREVIEW]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
  }
  return null;
}

function operand(value: string): string | undefined {
  if (/^[A-Za-z0-9/][A-Za-z0-9._:/@+=-]{0,511}$/.test(value) && redactString(value) === value) return value;
  return undefined;
}

export function unconfirmedSteps(plan: UninstallPlan, done: (n: number) => boolean) {
  return plan.steps
    .filter((step) => step.by !== "keeper" && !done(step.n))
    .map((step) => {
      const target = !step.quarantined && (operand(step.id ?? "") || operand(stackSetOf(step.target) ?? step.target));
      const label = target || `step ${step.n} (identifier withheld)`;
      const command =
        step.action === "after_uninstall_proof" ? "warden footprint --after-uninstall" : "warden uninstall";
      return `Completion unconfirmed for ${label}. After a fresh signature takes effect, run \`${command}\`.`;
    });
}

async function manualZone(id: string, aws: string, reads: RetainedInput): Promise<readonly string[]> {
  const keep = `The saved Route 53 deletion for ${id} could not be verified. Keep the zone for administrator review.`;
  const journal = reads.dnsChanges;
  if (!journal) return [keep];
  const zone = hostedZoneId(id);
  const changes = new Set<string>();
  try {
    const snapshot = await reads.validation?.();
    const receipts = [journal("delete-validation", zone)];
    if (snapshot?.owned) receipts.push(journal("delete-validation", [zone, snapshot.records]));
    for (const receipt of receipts) {
      const change = receipt.id();
      if (!receipt.requested()) {
        if (change !== null) return [keep];
      } else if (change === null) {
        if (!receipt.absentAfterWait()) return [keep];
      } else {
        const safe = operand(change);
        if (safe === undefined) return [keep];
        changes.add(safe);
      }
    }
  } catch {
    return [keep];
  }
  return [
    `The DNS zone ${id} may still stand. Read its name with \`${aws} route53 get-hosted-zone --id ${id} --query HostedZone.Name\`, and keep it while your parent DNS delegates that name.`,
    "Each of the parent domain's name servers must answer with no NS record for it: `dig +norecurse @<parent name server> <zone name> NS`, once the old NS lifetime has passed.",
    ...[...changes].map(
      (change) => `Confirm the saved change is INSYNC with \`${aws} route53 get-change --id ${change}\`.`,
    ),
    `Take a fresh listing with \`${aws} route53 list-resource-record-sets --hosted-zone-id ${zone}\` and confirm it contains only its default SOA and NS records.`,
    `Then delete the empty zone with \`${aws} route53 delete-hosted-zone --id ${id}\`.`,
  ];
}

async function manualStep(
  step: PlanStep,
  scope: RemovalScope,
  targets: RemovalTargets,
  reads: RetainedInput,
  now: () => number,
): Promise<readonly string[]> {
  const id = step.quarantined ? undefined : operand(step.id ?? "");
  const region =
    step.place !== null && isAwsPlace(step.place) && step.place.region !== "global" ? step.place.region : scope.region;
  const aws = `aws --region ${region}`;
  if (step.action === "after_uninstall_proof") return [PROOF_LINE];
  const inspect = `Step ${step.n} (${step.action}) is unconfirmed. Run \`warden footprint --after-uninstall\` to inspect what remains.`;
  if (id === undefined) return [inspect];
  if (step.action === "delete_trail")
    return [
      `The recorded trail is ${id}. Check its continuity with \`${aws} cloudtrail get-trail --name ${id}\` before deciding whether to keep it.`,
    ];
  if (step.action === "turn_off_deletion_protection") {
    if (step.target === "Alb")
      return [
        `Inspect protection on ${id} with \`${aws} elbv2 describe-load-balancer-attributes --load-balancer-arn ${id}\`.`,
      ];
    if (step.target === "UserPool")
      return [
        `Inspect protection and verification settings on ${id} with \`${aws} cognito-idp describe-user-pool --user-pool-id ${id}\`.`,
      ];
  }
  if (step.kind && (needsContinuity(step.kind) || step.kind === "AWS::KMS::Key")) {
    try {
      const live = await retainedIdentity(reads, step.kind, id, region, scope.install);
      if (live === null) return [];
      const approved = reads.identities?.get(
        retainedIdentityKey(
          step.kind,
          id,
          step.place && isAwsPlace(step.place) ? step.place.region : region,
          scope.install,
        ),
      );
      if (live !== approved) return [`${id} could not be matched to its approved identity. ${inspect}`];
      if (step.kind === "AWS::KMS::Key") {
        const kms = await reads.signed("kms", "TrentService", region);
        const date = await pendingKeyDeletion(kms, live, now);
        if (date !== null)
          return [
            `AWS has scheduled ${live} for deletion on ${new Date(date).toISOString()}. Check with \`${aws} kms describe-key --key-id ${live}\`.`,
          ];
      }
    } catch {
      return [`The current identity or state of ${id} could not be read. ${inspect}`];
    }
  }
  let command: string | undefined;
  switch (step.kind) {
    case "AWS::S3::Bucket":
      return [
        `${id} may still contain versions. Inspect them with \`${aws} s3api list-object-versions --bucket ${id} --expected-bucket-owner ${scope.account}\`.`,
        `After verifying its contents, empty its versions and delete markers with \`${aws} s3api list-object-versions --bucket ${id} --expected-bucket-owner ${scope.account} --output json | jq -c '[.Versions[]?, .DeleteMarkers[]?] | .[] | {Key, VersionId}' | while IFS= read -r item; do ${aws} s3api delete-object --bucket ${id} --expected-bucket-owner ${scope.account} --cli-input-json "$item" || break; done\`.`,
        ...(step.action === "empty_before_delete"
          ? []
          : [
              `Delete the empty bucket with \`${aws} s3api delete-bucket --bucket ${id} --expected-bucket-owner ${scope.account}\`.`,
            ]),
      ];
    case "AWS::KMS::Key":
      command = `kms schedule-key-deletion --key-id ${id} --pending-window-in-days 30`;
      break;
    case "AWS::KMS::Alias":
      command = `kms delete-alias --alias-name ${id}`;
      break;
    case "AWS::Route53::HostedZone":
      return manualZone(id, aws, reads);
    case "AWS::Cognito::UserPool":
      command = `cognito-idp delete-user-pool --user-pool-id ${id}`;
      break;
    case "AWS::Logs::LogGroup":
      if (id === `/wardensec/ledger/${scope.install}`) {
        return [
          `Removal of ${id} is unconfirmed. After verifying it still belongs to this install, disable deletion protection with \`${aws} logs put-log-group-deletion-protection --log-group-identifier ${id} --no-deletion-protection-enabled\`.`,
          `Then delete the log group with \`${aws} logs delete-log-group --log-group-name ${id}\`.`,
        ];
      }
      command = `logs delete-log-group --log-group-name ${id}`;
      break;
    case "AWS::ECR::Repository": {
      const release = targets[RELEASE_STACK];
      if (release == null) return [`The release stack for repository ${id} was not recorded. ${inspect}`];
      return [
        `Repository ${id} may still contain images. Check with \`${aws} ecr describe-images --registry-id ${scope.account} --repository-name ${id}\`.`,
        `The repository policy allows only Wardensec-Deploy to remove ${id}. An AWS administrator must authorize that CloudFormation role before preparing and deleting ${release}.`,
        `Using the verified release stack, set Retiring=yes with \`${aws} cloudformation update-stack --stack-name ${release} --use-previous-template --capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=InstallId,UsePreviousValue=true ParameterKey=BootstrapPrincipalArn,UsePreviousValue=true ParameterKey=GateZipSha256,UsePreviousValue=true ParameterKey=GateTemplateSha256,UsePreviousValue=true ParameterKey=NodeRoleArn,UsePreviousValue=true ParameterKey=Retiring,ParameterValue=yes\`.`,
        `Wait for the release store update with \`${aws} cloudformation wait stack-update-complete --stack-name ${release}\`.`,
      ];
    }
    case "AWS::ECS::TaskDefinition": {
      const family = taskFamilyOf(id, scope.account, region);
      if (!family) return [inspect];
      const revisions = [...(reads.identities ?? [])].filter(
        ([arn, approval]) =>
          approval === "approved" && operand(arn) && taskFamilyOf(arn, scope.account, region) === family,
      );
      return [
        `Inspect ${family} with \`${aws} ecs list-task-definitions --family-prefix ${family} --status INACTIVE\`.`,
        ...revisions.map(
          ([arn]) =>
            `If ${arn} is still inactive and owned by this install, run \`${aws} ecs delete-task-definitions --task-definitions ${arn}\`.`,
        ),
      ];
    }
  }
  return command === undefined
    ? [inspect]
    : [`Removal of ${id} is unconfirmed. After verifying it still belongs to this install, run \`${aws} ${command}\`.`];
}

export const EXPIRED_INTRO = (account: string) => [
  "The signed removal window ended. The hub is gone, so Warden cannot obtain a fresh approval. Warden started no further AWS changes after the window ended.",
  `Use an AWS administrator session in account ${account} to inspect the remaining plan and complete it manually.`,
  ADMINISTRATOR_REMOVAL_GUIDE,
];
const PROOF_LINE = "Run warden footprint --after-uninstall to check what remains.";

export async function expiredAfterHub(...args: Parameters<typeof expiredAfterHubReport>): Promise<string[]> {
  return (await expiredAfterHubReport(...args)).lines;
}

/**
 * The administrator's printed detaches for the window policies still attached, in the one detach order every detach
 * site uses: the grants first and each hosting's fuse last, so a recovery stopped part way never leaves a grant unfused.
 */
export function deployPolicyDetachLines(
  windowPolicies: readonly string[],
  attached: readonly string[],
  role: string,
): { open: string[]; lines: string[] } {
  const open = fuseLast(windowPolicies).filter((arn) => attached.includes(arn));
  return {
    open,
    lines: open.map((arn) =>
      isFusePolicy(arn)
        ? `Deploy fuse policy ${arn} is still attached. Only after stack operations settle, no deploy window is active, every non-fuse grant detach succeeds, \`aws iam list-attached-role-policies --role-name ${role}\` confirms zero managed policies other than the known fuse remain attached, and \`aws iam list-role-policies --role-name ${role}\` confirms zero inline policies remain, run \`aws iam detach-role-policy --role-name ${role} --policy-arn ${arn}\`.`
        : `Deploy policy ${arn} is still attached. Once stack operations settle and no deploy window is active, run \`aws iam detach-role-policy --role-name ${role} --policy-arn ${arn}\`.`,
    ),
  };
}

/** The window-ended report, with what is still open: empty when only the closing readback is left. */
export async function expiredAfterHubReport(
  aws: AwsCaller,
  scope: RemovalScope,
  targets: RemovalTargets,
  plan: UninstallPlan,
  done: (n: number) => boolean,
  evidence: RemovalEvidence,
  reads: RetainedInput,
  now: () => number,
  removalRef?: string,
): Promise<{ lines: string[]; open: string[] }> {
  const role = `${DEPLOY_ROLE_NAME}${scope.deployRoleSuffix ?? ""}`;
  const lines = EXPIRED_INTRO(scope.account);
  // What is still open, as data: each unfinished removal step that has something to say, and the Deploy role's
  // leftovers. The closing readback is no removal.
  const open: string[] = [];
  const stepLines = async (step: UninstallPlan["steps"][number]): Promise<string[]> => {
    const out: string[] = [];
    if (step.action !== "delete_stack") {
      out.push(...(await manualStep(step, scope, targets, reads, now)));
      return out;
    }
    const id = targets[step.target];
    if (id == null) {
      if (!(step.target in targets) && operand(step.target))
        out.push(
          `The stack ${step.target} has no recorded ARN. Inspect it in its owning account with \`aws --region ${removalRegion(step.target, scope.region)} cloudformation describe-stacks --stack-name ${step.target}\`.`,
        );
      return out;
    }
    const region = removalRegion(step.target, scope.region);
    const stack = await readRemovalStack(aws, scope, step.target, id).catch(() => null);
    const cli = `aws --region ${region} cloudformation`;
    if (stack?.StackStatus === "DELETE_COMPLETE") {
      if (
        !(await removalCompleted(aws, scope, step.target, id, removalToken(id, scope.install, removalRef)).catch(
          () => false,
        ))
      )
        out.push(
          `CloudFormation reports ${id} deleted. Check its events with \`${cli} describe-stack-events --stack-name ${id}\`.`,
        );
      return out;
    }
    if (stack === null || stack.StackStatus === "DELETE_IN_PROGRESS") {
      out.push(`Deletion of ${id} is unconfirmed. Check it with \`${cli} describe-stacks --stack-name ${id}\`.`);
      return out;
    }
    const approved = evidence.stacks[step.target];
    const live = await readStackEvidence(aws, scope, step.target, id).catch(() => null);
    const changed = approved && live ? changedStackResource(approved, live) : undefined;
    if (!approved || !live || changed !== undefined) {
      const reason =
        changed === undefined
          ? "Its approved resources could not be verified."
          : `Resource ${changed} changed since approval.`;
      out.push(`${id} was kept. ${reason} Inspect it with \`${cli} list-stack-resources --stack-name ${id}\`.`);
      return out;
    }
    if (stack.EnableTerminationProtection)
      out.push(
        `Turn off protection on ${id} with \`${cli} update-termination-protection --no-enable-termination-protection --stack-name ${id}\`.`,
      );
    if (stack.RoleARN) {
      out.push(
        `Before deleting ${id}, verify its existing CloudFormation role with \`aws iam get-role --role-name ${role}\`. Its RoleId must still be ${evidence.roleId} and the role must be authorized to delete this stack's resources.`,
      );
    }
    out.push(
      `After verifying the stack still belongs to this install, run \`${cli} delete-stack --stack-name ${id}\`.`,
    );
    return out;
  };
  for (const set of await memberStackSetsLeft(aws, plan.steps, scope)) {
    lines.push(...set.lines);
    open.push(...set.steps.map((n) => `step ${n}`));
  }
  for (const step of plan.steps) {
    if (step.by === "keeper" || isMemberStackSetStep(step) || done(step.n)) continue;
    const said = await stepLines(step);
    lines.push(...said);
    if (said.length > 0 && step.action !== "after_uninstall_proof") open.push(`step ${step.n}`);
  }
  // The gate's closer can already be gone when an administrator's final release-store window expires.
  try {
    await readDeployRole(aws, scope, evidence.roleId);
    const window = callerWindowPort({
      aws,
      account: scope.account,
      partition: scope.partition,
      ...(scope.deployRoleSuffix === "V2" ? { roleGeneration: "2" as const } : {}),
    });
    const policies = await nonFuseAttachments(window, await window.attachedPolicies());
    const left = deployPolicyDetachLines(allWindowPolicies(window.policyArns), policies, role);
    open.push(...left.open);
    lines.push(...left.lines);
  } catch {
    open.push("deploy role");
    lines.push(
      `The original Deploy role's remaining policies could not be confirmed. Check its identity with \`aws iam get-role --role-name ${role}\` and its policies with \`aws iam list-attached-role-policies --role-name ${role}\`.`,
    );
  }
  return { lines, open };
}

export function authorityGeneration(scope: RemovalScope, bucket: string): number | undefined {
  const generation = new RegExp(`^wardensec-authority-${scope.account}-${scope.install}-g([0-9]{1,4})$`).exec(
    bucket,
  )?.[1];
  return generation === undefined ? undefined : Number(generation);
}

async function readPinnedObject(aws: SetupAws, scope: RemovalScope, bucket: string, key: string, maxBytes: number) {
  const at = { Bucket: bucket, ExpectedBucketOwner: scope.account };
  const pages = await callAllPages(aws, "s3", "ListObjectVersions", { ...at, Prefix: key }, SnapshotVersions);
  const version = manifestVersion(pages, key);
  if (version === null) return null;
  const got = await aws.call("s3", "GetObject", { ...at, Key: key, VersionId: version }, SnapshotBody);
  return manifestText(got, maxBytes);
}

export async function submittedByGate(
  aws: SetupAws,
  scope: RemovalScope,
  bucket: string,
  ref: string,
  name: string,
  id: string,
  token: string,
): Promise<boolean> {
  if (authorityGeneration(scope, bucket) === undefined) return false;
  const receipt = retirementSubmission(ref, name, id, token);
  const text = await readPinnedObject(aws, scope, bucket, receipt.key, Buffer.byteLength(receipt.body));
  return text === receipt.body;
}

/** Recover this signed decommission's manifest by its sole immutable version. */
export async function pinnedManifest(
  aws: SetupAws,
  outputs: Readonly<Record<string, string>>,
  scope: RemovalScope,
  ref: string | null,
): Promise<RetirementManifest | null> {
  if (ref === null) return null;
  const key = retirementManifestKey(ref);
  const bucket = (outputs.AuthorityBucketName ?? "").trim();
  if (bucket === "") return null;
  if (authorityGeneration(scope, bucket) === undefined)
    throw new Error("the hub names another install's signed-records bucket");
  const text = await readPinnedObject(aws, scope, bucket, key, MAX_MANIFEST_BYTES);
  return text === null ? null : readPinDecision(text, scope, RETIRE_STACK_ORDER);
}

export async function reportMissingHub(
  d: UninstallEntryDeps,
  credentials: () => Promise<Credentials>,
): Promise<UninstallEntryResult> {
  const remaining: string[] = [];
  for (const name of UNINSTALL_STACKS.filter((name) => name !== STACK_NAMES.hub)) {
    try {
      if (await readStack(d.readOnly, name, removalRegion(name, d.region), { conclusive: true })) remaining.push(name);
    } catch {
      remaining.push(`${name} (could not be verified)`);
    }
  }
  const tagged = await taggedWith({ region: d.region, credentials, transport: d.transport }, "wardensec:install");
  d.print([
    "Uninstall: not read. The hub is absent and this machine has no approved removal to resume.",
    `Observed at ${new Date(d.now()).toISOString()}.`,
    ...remaining,
    ...(tagged === null
      ? ["The remaining tagged resources could not be read."]
      : [
          `The regional tag index returned ${tagged.length} tagged resources. Their ownership and removal status are unverified.`,
          ...tagged.slice(0, 8).map(
            (row) =>
              `  ‹${redactString(row.arn.slice(0, 2048))
                .replace(/[^A-Za-z0-9._:/@+=-]/g, "?")
                .slice(0, 256)}›`,
          ),
          ...(tagged.length > 8 ? ["Showing the first 8."] : []),
        ]),
    "Nothing was removed.",
    ORIGINAL_MACHINE,
    ADMINISTRATOR_REMOVAL_GUIDE,
  ]);
  return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
}
