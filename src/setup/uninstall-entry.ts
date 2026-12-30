import type { FoldState } from "../authority/kernel/fold.js";
import { removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import type { Transport } from "../awslite/http.js";
import { FOOTPRINT_WORDS } from "../cli/words.js";
import { UNINSTALL_WORDS } from "../console/words/uninstall.js";
import { ORG_POLICIES_STAY, organizationEndLines } from "../footprint/organization-words.js";
import { defendStacksAbsent, neverEnabledDefend, readPlanHolds } from "../footprint/plan-holds.js";
import { FootprintReadError, footprintReadReason, newestInventory } from "../footprint/read.js";
import { type InstallInventory, parseInventory } from "../footprint/record.js";
import { RETIRE_PREVIEW_REFRESH_MS } from "../footprint/retire-preview.js";
import { type RestorationReceipt, readRetainedAuthority, SURVIVOR_READS } from "../footprint/survivor-report.js";
import { decommissionRunId } from "../footprint/uninstall-id.js";
import { replaceChartInventory, withChartInventory } from "../footprint/uninstall-kube.js";
import {
  organizationOf,
  staysText,
  type UninstallPlan,
  uninstallPlanLines,
  uninstallPlanText,
} from "../footprint/uninstall-plan.js";
import { readProgress } from "../footprint/uninstall-progress.js";
import { ProgressWriteError } from "../footprint/uninstall-progress-write.js";
import { summaryLine } from "../gate/retire/freeze-attempt.js";
import { RETIRE_STACK_ORDER } from "../gate/retire/index.js";
import { type AwsCaller, type CredentialSnapshot, runtimeAwsCaller, type SdkLoader } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { readStack } from "../install/context.js";
import { edgeLogBucketName, RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../install/contract.js";
import { DEPLOY_ROLE_NAME, WindowDiagnostic } from "../install/deploy-window.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import { fenceArn } from "../install/fence-policy.js";
import { KUBE_CLUSTER } from "../install/kube/identity.js";
import { localWindowWrites } from "../install/local-window-writes.js";
import {
  checkRemovalWindow,
  guardedRemovalWindow,
  RemovalWindowEnded,
  removalCaller,
} from "../install/removal-evidence.js";
import { removalRead } from "../install/removal-reconcile.js";
import {
  REMOVAL_STACK_MISMATCH,
  RemovalStackMismatch,
  signedRunRef,
  signedStackTargets,
  stackBindingLine,
  stackPhase,
  stackRows,
  verifyStackBinding,
} from "../install/removal-stack-binding.js";
import {
  isDefendClusterStack,
  type RemovalScope,
  type RemovalTargets,
  removalArn,
  removalToken,
  withRemovalStacks,
} from "../install/removal-target.js";
import { signedClientOf } from "../install/retained.js";
import { readFenceAttachments } from "../install/retained-identity.js";
import type { RetirementManifest } from "../install/retirement-manifest.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import {
  readDeployRole,
  readRemovalStack,
  readStackEvidence,
  removalCompleted,
  stackEventAttributed,
} from "../install/stack-removal.js";
import { trailFactsOf, UNINSTALL_ACTIONS, uninstallPortsOf } from "../install/uninstall-ports.js";
import {
  readValidationRecords,
  removalDelegationNotice,
  type ValidationSnapshot,
} from "../install/validation-records.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { redactString } from "../redact/log-text.js";
import { removalInForce } from "../verifier/removal.js";
import { DefendStore } from "../verifier/store.js";
import { authoritySnapshot, foldAuthority, hubRelease, setupLedgerSources } from "./a17-walk.js";
import { type AdoptedIo, recordAdoption } from "./adopted.js";
import type { SetupAws } from "./aws.js";
import { recordCleanup } from "./cleanup-receipt.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import { installOfStateBucket } from "./footprint.js";
import { frozenClusterCheck } from "./frozen-cluster.js";
import type { LocalRelease } from "./gate-client.js";
import { windowSettlingLines } from "./go-output.js";
import { raiseSetupRefusal } from "./refusal.js";
import type { ReleaseChoice } from "./release-choice.js";
import type { ReleaseDirBytes } from "./release-dir.js";
import { removalWaitSession, type SessionRenewPort } from "./session-renew.js";
import { baselineCommitted, generationProblem, SharedEvidenceError, sharedProblem } from "./shared-baseline.js";
import { reviewShared, sharedRemoval } from "./shared-restoration.js";
import { decoyGuard } from "./uninstall/decoys.js";
import { defendReferences } from "./uninstall/defend.js";
import { ASK_AGAIN_MS, confirmUninstall, executeUninstall, STACKS_WAIT_MS } from "./uninstall/execute.js";
import { expiredSearch } from "./uninstall/expired-search.js";
import { removeExpiredSignedStorage } from "./uninstall/expired-storage.js";
import { frontDoorRemovalOf } from "./uninstall/front-door.js";
import { removalStatusOf, type UninstallCommandResult, uninstallCommand } from "./uninstall/index.js";
import { oncePerMinute } from "./uninstall/live.js";
import {
  approvalFile,
  batchRecorder,
  endingNoticeReceipt,
  localApproval,
  PreviousApprovalVersion,
  recordRemovalStarted,
  writerFence,
} from "./uninstall/local-approval.js";
import {
  type NamesIo,
  nameAccepted,
  namesOfPlan,
  namesWriteFault,
  nodeNamesIo,
  pruneNamesWithRetry,
  writeNamesWithRetry,
} from "./uninstall/names.js";
import { receiptRecorder } from "./uninstall/progress.js";
import {
  ADMINISTRATOR_REMOVAL_GUIDE,
  independentInventory,
  issuedPreview,
  localPreview,
  planStackTargets,
  readSurvivors,
  removalCommand,
  renderRemovalReport,
  reportReads,
  stackReadFault,
  stackRemovalInventory,
} from "./uninstall/read-report.js";
import { previewStack } from "./uninstall/remove-stack.js";
import {
  serialAdminRemovalWindow,
  serialWindowHeldAfterRelease,
  settleRetirementWindow,
  signedRetirement,
  verifySignedSettleGuard,
  windowDiagnosticMessage,
} from "./uninstall/serial-removal.js";
import { type RemovalSession, removalSession, SLOW_STACKS, withRemovalSession } from "./uninstall/session-end.js";
import { preparePinnedReleaseStore, STOPPED_ACTIONS, type StoppedDeps, stoppedUninstall } from "./uninstall/stopped.js";
import { targetsJournal } from "./uninstall/targets.js";
import {
  EARLIER_PREVIEW,
  serialFoundationRemoval,
  signedReleaseVersions,
  signedRemovalWindow,
} from "./uninstall/window-freeze.js";
import {
  authorityGeneration,
  confirmedSessionReport,
  expiredAfterHub,
  expiredAfterHubReport,
  pinnedManifest,
  protocolRefusal,
  reportMissingHub,
  sessionStopped,
  submittedByGate,
  unconfirmedSteps,
} from "./uninstall/window-stop.js";
import {
  type RecordOperation,
  stateReadFault,
  UninstallGateUnread,
  UninstallUpgrade,
  uninstallCredentials,
  uninstallGate,
} from "./uninstall-gate.js";
import {
  CONTINUING_HUB_DELETE,
  HUB_DELETE_UNREAD,
  HUB_REMOVED_GOING_ON,
  hubDeleteEnded,
  isInstallerUnread,
  RUN_AGAIN_AFTER_HUB,
  signedRemovalSentence,
  stacksDeleting,
  stoppedWaitingAfter,
  UNINSTALL_KUBERNETES_UNREAD,
  windowEndedWhileHubDeletes,
} from "./uninstall-words.js";
import type { UpgradeStatus } from "./upgrade.js";

// `warden uninstall` (wiring audit 2, B5): command tree over its real readers and ports, under the account
// administrator's own session.

export { uninstallCredentials } from "./uninstall-gate.js";

const LAPTOP_TIMEOUT_MS = 20_000;
const CONSOLE_HOST = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Exit code of `warden uninstall --stopped` when the install turned out to have its first signature and this machine recorded the adoption: the launcher then runs the signed uninstall on the adopted release in the same call. */
export const UNINSTALL_ADOPTED_EXIT = 76;

export interface UninstallEntryResult {
  readonly approvalExplained?: true;
  readonly exit: 0 | 1 | typeof UNINSTALL_ADOPTED_EXIT;
  readonly code: UninstallCommandResult["code"];
}

export interface UninstallEntryDeps extends Pick<Parameters<typeof executeUninstall>[0], "administratorGroups"> {
  readonly stoppedBaseline?: { readonly install: string; readonly sha256: string };
  readonly restorationReceipt?: RestorationReceipt;
  readonly aws: SetupAws;
  readonly readOnly: ReadOnlyAws;
  readonly loader?: SdkLoader;
  readonly credentials?: CredentialSnapshot | undefined;
  /** The transport the awslite calls take (the retire's Invoke, the tag search, KMS, Logs); absent, HTTPS. */
  readonly transport?: Transport;
  readonly region: string;
  readonly account: string;
  readonly partition: string;
  readonly caller: string;
  readonly ask: (prompt: string) => Promise<string>;
  readonly confirmInstall?: string;
  readonly skipRestoration?: boolean;
  readonly preview?: boolean;
  readonly port?: SessionRenewPort;
  readonly print: (lines: readonly string[]) => void;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  /** When the administrator's session ends, as the launcher or the credential chain gave it; null or absent: unknown. */
  readonly sessionEnds?: Date | null;
  readonly serialSessionIssued?: number;
  /**
   * Present when the launcher found no adopted release on this machine: only an install that never reached genesis is
   * removed, by src/setup/uninstall/stopped.ts, with the release setup last ran (null when its directory did not verify).
   */
  readonly stopped?: {
    readonly release: LocalRelease | null;
    readonly bytes?: ReleaseDirBytes;
    readonly choice?: ReleaseChoice;
  };
  /** The authority fold; absent, setup's own (setupA17Reads). Tests hand it a ledger they signed. */
  readonly fold?: () => Promise<{ readonly state: FoldState } | { readonly unread: string }>;
  /** The install service's `status` (readGateStatus): the stopped install's source for "no first signature", since this session cannot read the ledger. */
  readonly gateStatus?: StoppedDeps["gateStatus"];
  readonly journalDir?: string;
  readonly namesIo?: NamesIo;
  readonly adoptedIo?: AdoptedIo;
  /** The install service's `status` (the one `warden refresh` records the adoption from). Absent: no way to ask. */
  readonly adoptionStatus?: () => Promise<UpgradeStatus>;
  readonly wait?: boolean;
  readonly waitPollMs?: number;
  /** An IAM user's MFA sign-in, from the launcher: when it began and the installer trust's window for it. */
  readonly mfa?: { readonly startedMs: number; readonly windowSeconds: number };
}

/** The decommission in force for the adopted release: its body hash, or null when none is. */
export function decommissionInForce(state: FoldState): string | null {
  return removalInForce(state)?.body_sha256 ?? null;
}

/** Read-only operations shared by the administrator's post-install commands. */
export async function installedRecords(
  operation: RecordOperation,
  d: Pick<
    UninstallEntryDeps,
    "aws" | "readOnly" | "account" | "caller" | "partition" | "region" | "now" | "loader" | "transport" | "credentials"
  >,
) {
  const hub = await readStack(d.readOnly, STACK_NAMES.hub, d.region, { conclusive: true }).catch((e: unknown) => {
    throw new FootprintReadError(
      `cloudformation:DescribeStacks for ${STACK_NAMES.hub} failed (${footprintReadReason(e)}). Use a session that can describe the hub stack.`,
      { cause: e },
    );
  });
  if (!hub) {
    const base =
      operation === "inventory" || operation === "plan"
        ? await readStack(d.readOnly, STACK_NAMES.base, d.region, { conclusive: true }).catch((e: unknown) => {
            throw new FootprintReadError(
              `cloudformation:DescribeStacks for ${STACK_NAMES.base} failed (${footprintReadReason(e)}). Restore that read and run warden footprint.`,
              { cause: e },
            );
          })
        : null;
    const basePresent = base !== null && base.status !== "DELETE_COMPLETE";
    if (basePresent) {
      const install = base.parameters.InstallId ?? "";
      if (!INSTALL_ID_PATTERN.test(install) || !removalArn(base.id, STACK_NAMES.base, { ...d, install }))
        throw new FootprintReadError(
          "The setup stack could not be verified. Check the account and Region and run warden footprint.",
        );
    }
    throw new FootprintReadError(`No Warden hub stack in account ${d.account}, Region ${d.region}.`, {
      code: raiseSetupRefusal("FOOTPRINT_NO_HUB", "APPROVED"),
      basePresent,
    });
  }
  const bucket = hub.outputs.StateBucketName ?? "";
  const install = installOfStateBucket(bucket);
  if (
    install === null ||
    hub.parameters.InstallId !== install ||
    !removalArn(hub.id, STACK_NAMES.hub, { ...d, install }) ||
    bucket !== `wardensec-state-${d.account}-${install}`
  )
    throw new FootprintReadError("The hub stack does not identify a verified Warden state bucket.");
  const gate = uninstallGate(d, install, operation, operation === "plan" ? hub.outputs.AuthorityBucketName : undefined);
  const authority = () => {
    const bucket = hub.outputs.AuthorityBucketName ?? "";
    const generation = authorityGeneration({ ...d, install }, bucket);
    if (generation === undefined) throw new Error("The hub's signed-records bucket could not be read.");
    return { sources: setupLedgerSources(gate.authority, bucket, d.account), bucket, generation };
  };
  const snapshot = async () => {
    const { sources, bucket, generation } = authority();
    const release =
      hub.parameters.ReleaseBucket === `wardensec-release-${d.account}-${install}`
        ? hub.parameters
        : { ...hub.parameters, ReleaseBucket: "" };
    return await authoritySnapshot(
      sources,
      { bucket, generation, account: d.account },
      hubRelease(d.aws, release, d.account),
    );
  };
  const ledger = new DefendStore({ s3: gate.holds, bucket, instance: install });
  return {
    hub,
    edgeLogBucket: edgeLogBucketName(d.account, install),
    authority,
    async inventory() {
      const raw = await newestInventory(gate.inventory)();
      if (raw === null) return null;
      const record = parseInventory(raw);
      if (record?.install_id !== install)
        throw new FootprintReadError(
          "The newest inventory does not match the hub's install identity or inventory format. Open Install › Footprint, which reads it with the installed release.",
        );
      return record;
    },
    ledger,
    snapshot,
    async plan(inv: InstallInventory) {
      const read = await snapshot().catch(() => null);
      const state = read && "state" in read ? read.state : null;
      const defend = state === null ? null : await readPlanHolds(state, ledger, inv).catch(() => null);
      const reader = runtimeAwsCaller({
        region: d.region,
        credentials: d.credentials,
        loader: d.loader,
        allow: [
          ["cloudformation", "DescribeStacks"],
          ["cloudformation", "DescribeChangeSet"],
          ["cloudformation", "ListChangeSets"],
          ["cloudformation", "ListStackResources"],
        ],
        timeoutMs: LAPTOP_TIMEOUT_MS,
      });
      const address = { account: d.account, partition: d.partition, region: d.region, install };
      const stackTargets = await planStackTargets(reader, address, hub.roleArn, inv, state, previewStack).catch(
        (cause) => {
          throw new FootprintReadError(FOOTPRINT_WORDS.removalStacksUnread, { cause });
        },
      );
      if (stackTargets === null || stackTargets[STACK_NAMES.hub] !== hub.id) {
        throw new FootprintReadError(FOOTPRINT_WORDS.removalStacksUnread);
      }
      return uninstallPlanLines(inv, { defend, stackTargets, ...organizationOf(hub.parameters) });
    },
  };
}

export function frontDoorRemoval(d: UninstallEntryDeps) {
  return frontDoorRemovalOf(d, installedRecords, LAPTOP_TIMEOUT_MS);
}

async function consoleAddressOf(d: Pick<UninstallEntryDeps, "readOnly">): Promise<string | null> {
  const edge = await readStack(d.readOnly, STACK_NAMES.edge).catch(() => null);
  const host = (edge?.parameters.ConsoleHostname ?? "").trim();
  return CONSOLE_HOST.test(host) ? `https://${host}/uninstall` : null;
}

/** The stopped path's dependencies over this session: the administrator in the install's Region, the global one and any audit Region. */
export function stoppedDepsOf(d: UninstallEntryDeps, release: LocalRelease | null): StoppedDeps {
  const adminIn = (region: string) =>
    runtimeAwsCaller({
      region,
      credentials: d.credentials,
      allow: STOPPED_ACTIONS,
      ...(d.loader === undefined ? {} : { loader: d.loader }),
      timeoutMs: LAPTOP_TIMEOUT_MS,
      retryRead: (read) => removalRead(d.sleep, read),
    });
  const admin = adminIn(d.region);
  const regionalAdmins = new Map<string, AwsCaller>([[d.region, admin]]);
  const regionalAws = (region: string): AwsCaller | null => {
    const existing = regionalAdmins.get(region);
    if (existing !== undefined) return existing;
    try {
      const created = adminIn(region);
      regionalAdmins.set(region, created);
      return created;
    } catch {
      return null;
    }
  };
  const gates = new Map<string, ReturnType<typeof uninstallGate>>();
  const gateFor = (install: string) => {
    const existing = gates.get(install);
    if (existing) return existing;
    const gate = uninstallGate(d, install, "uninstall");
    gates.set(install, gate);
    return gate;
  };
  const fold =
    d.fold ??
    (async () => {
      const hub = await readStack(d.readOnly, STACK_NAMES.hub);
      const install = hub?.parameters.InstallId ?? "";
      const scope = { account: d.account, partition: d.partition, region: d.region, install };
      if (hub === null || !/^[a-z2-7]{8}$/.test(install) || !removalArn(hub.id, STACK_NAMES.hub, scope))
        return { unread: "the hub's install identity was not read" };
      const bucket = (hub.outputs.AuthorityBucketName ?? "").trim();
      const generation = authorityGeneration(scope, bucket);
      if (generation === undefined) return { unread: "the hub's signed-records bucket was not read" };
      const installer = gateFor(install).authority;
      return foldAuthority(
        setupLedgerSources(installer, bucket, d.account),
        { bucket, generation, account: d.account },
        hubRelease(d.aws, hub.parameters, d.account),
      );
    });
  const globalAdmin = d.region === GLOBAL_REGION ? undefined : (regionalAws(GLOBAL_REGION) ?? undefined);
  return {
    aws: admin,
    stoppedBaseline: d.stoppedBaseline,
    ...(d.credentials?.sessionToken && d.sessionEnds
      ? {
          serialSession: {
            ...(d.serialSessionIssued === undefined && d.mfa === undefined
              ? {}
              : { issued: d.serialSessionIssued ?? d.mfa?.startedMs }),
            expires: d.sessionEnds.getTime(),
          },
        }
      : {}),
    ...(globalAdmin === undefined ? {} : { globalAws: globalAdmin }),
    regionalAws,
    recoveringSession: d.caller,
    window: callerWindowPort({
      aws: admin,
      account: d.account,
      partition: d.partition,
      now: d.now,
      sleep: d.sleep,
      ...(d.journalDir
        ? {
            settling: (until: number) => d.print(windowSettlingLines(until)),
            recordWrite: localWindowWrites(d.journalDir, d.account, d.partition, d.namesIo),
          }
        : {}),
    }),
    credentials: uninstallCredentials(d),
    ...(d.transport === undefined ? {} : { transport: d.transport }),
    ...(d.stopped?.choice === undefined ? {} : { releaseChoice: d.stopped.choice }),
    ...(d.journalDir === undefined ? {} : { names: { dir: d.journalDir, files: d.namesIo ?? nodeNamesIo() } }),
    now: d.now,
    region: d.region,
    account: d.account,
    partition: d.partition,
    release,
    fold,
    spoolLocked: (install) => gateFor(install).spoolLocked(),
    verifyFrozenCluster: frozenClusterCheck(admin, d),
    stopUnsigned: (install, hub, receipts) => gateFor(install).stopUnsigned(hub, receipts),
    ...(d.gateStatus === undefined ? {} : { gateStatus: d.gateStatus }),
    ask: d.ask,
    ...(d.confirmInstall === undefined ? {} : { confirmInstall: d.confirmInstall }),
    ...(d.preview ? { preview: true } : {}),
    print: d.print,
    sleep: d.sleep,
  };
}

async function stoppedEntry(d: UninstallEntryDeps, release: LocalRelease | null): Promise<UninstallEntryResult> {
  const r = await stoppedUninstall(stoppedDepsOf(d, release));
  if (r.state === "genesis") {
    // The first signature is written: the removal is the signed one, on the adopted release. This machine records which
    // release that is (what `warden refresh` records) and the launcher runs it in the same call.
    let seen: UpgradeStatus | null = null;
    const ask = d.adoptionStatus;
    const recorded =
      ask !== undefined &&
      d.journalDir !== undefined &&
      (await recordAdoption(
        async () => {
          seen = await ask();
          return seen;
        },
        d.journalDir,
        d.now(),
        d.adoptedIo,
      ));
    const adopted = (seen as UpgradeStatus | null)?.adopted ?? null;
    if (recorded && adopted !== null) {
      d.print([
        `This install has its first signature. Its adopted release is ${adopted.version} (${adopted.release_sha256.slice(0, 12)}); this machine has recorded it and runs the signed uninstall on that release now.`,
      ]);
      return { exit: UNINSTALL_ADOPTED_EXIT, code: null };
    }
    d.print(
      renderRemovalReport("R0", {
        path: "stopped",
        prerequisite:
          "This install has its first signature, so its uninstall is the signed one, but this machine could not read which release it adopted: run `warden refresh`, then `warden uninstall`. Nothing was changed.",
        noChangesVerified: true,
        command: removalCommand({ refreshFirst: true }),
      }),
    );
    return { exit: 1, code: null };
  }
  if (r.state === "removed") recordCleanup(d, d.namesIo ?? nodeNamesIo());
  return { exit: r.state === "removed" || r.state === "nothing" ? 0 : 1, code: null };
}

/**
 * The removal after the hub's stack is gone, from this machine's journal: a re-run, or (`goingOn`) the run whose stacks
 * step saw the hub removed, which goes on with the approval its person typed and every check a re-run makes.
 */
async function resumeAfterHub(
  d: UninstallEntryDeps,
  admin: AwsCaller,
  dir: string,
  session: RemovalSession,
  /** The id was typed in this process: this run saw the hub removed, or (`continuing`) waited for it. */
  goingOn = false,
  continuing = !goingOn,
  /**
   * From the run that goes on in the same process: `own` when
   * it asked for every delete so far itself (approved in this process, not continuing an earlier run's).
   */
  run: { readonly own?: boolean } = {},
): Promise<UninstallEntryResult | null> {
  const io = d.namesIo ?? nodeNamesIo();
  let signedUntil: number | null = null;
  try {
    const candidates = io.dirs(dir).filter((id) => /^[a-z2-7]{8}$/.test(id) && io.read(approvalFile(dir, id)) !== null);
    if (!candidates.length && goingOn) throw new Error("missing local approval");
    if (!candidates.length) return null;
    if (candidates.length !== 1) throw new Error("ambiguous journal");
    let scope: RemovalScope = {
      account: d.account,
      region: d.region,
      partition: d.partition,
      install: candidates[0] as string,
    };
    if (d.confirmInstall !== undefined && d.confirmInstall !== scope.install) {
      d.print(["--confirm-install does not match this install's id. Nothing was removed."]);
      return { exit: 1, code: null };
    }
    const targets = targetsJournal(io, dir, scope).read();
    if (targets?.[RELEASE_FOUNDATION_STACK]) scope = { ...scope, deployRoleSuffix: "V2" };
    // Opened once the scope names its deploy role generation, so each receipt records the approval's whole scope.
    const journal = targetsJournal(io, dir, scope);
    const hub = targets?.[STACK_NAMES.hub];
    if (
      !targets ||
      !hub ||
      (await readRemovalStack(admin, scope, STACK_NAMES.hub, hub))?.StackStatus !== "DELETE_COMPLETE"
    )
      throw new Error("hub removal unproved");
    const local = localApproval(io, dir, scope, targets);
    const saved = local.read();
    if (saved && saved.windowProtocol !== 1) {
      d.print([EARLIER_PREVIEW]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    if (!saved?.binding) throw new RemovalStackMismatch("The local approval has no signed stack binding");
    const incompatible = await protocolRefusal(d, session);
    if (incompatible) return incompatible;
    const binding = saved.binding;
    if (
      !(await removalCompleted(
        admin,
        scope,
        STACK_NAMES.hub,
        hub,
        removalToken(hub, scope.install, binding.tokenRef),
        binding.from,
        saved.until_ms,
      ))
    )
      throw new Error("hub removal unproved");
    signedUntil = saved.until_ms;
    const receipt = (n: number) => local.step(saved.run, n);
    const retireOrder = withRemovalStacks(RETIRE_STACK_ORDER, targets);
    const first = saved.plan.steps.find(
      (s) => s.action === "delete_stack" && s.by === "retire" && retireOrder.includes(s.target),
    );
    const expired = async (): Promise<UninstallEntryResult> => {
      // What remains is read from AWS: a session that is over reads none of it.
      const ended = await sessionStopped(d, session, saved.until_ms);
      if (ended) return ended;
      const left = await expiredAfterHubReport(
        admin,
        scope,
        targets,
        saved.plan,
        (n) => receipt(n).result() !== null,
        saved.evidence,
        {
          ...scope,
          admin,
          identities: new Map(saved.identities),
          dnsChanges: dnsChangeJournal(dir, io),
          validation: () => saved.validation,
          signed: signedClientOf({ credentials: uninstallCredentials(d), transport: d.transport }),
        },
        d.now,
        binding.tokenRef,
      );
      // Every removal step settled (the closing readback is no removal): what the signed removal kept under lock goes
      // only once every version's lock has ended.
      if (left.open.length === 0) {
        const search = await expiredSearch(d, session, admin, scope, saved);
        if ("stop" in search) return search.stop;
        const state = saved.inventory.rows.find((r) => r.kind === "AWS::S3::Bucket" && r.name === "StateBucket")?.id;
        const authority = binding.authority;
        // The stopped removal's administrator caller: the same session, allowed the lock reads its expiry cleanup uses.
        const aws = stoppedDepsOf(d, null).aws;
        const args = { aws, scope, authority, state, io, dir, now: d.now(), print: d.print, ask: d.ask };
        const kept = await removeExpiredSignedStorage(args);
        if (search.organization !== undefined) d.print(organizationEndLines(search.organization));
        return kept === "removed"
          ? { exit: 0, code: null }
          : {
              exit: 1,
              code: kept === "unread" ? raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") : null,
            };
      }
      d.print([...left.lines, ...(saved.plan.handoff === undefined ? [] : [ORG_POLICIES_STAY])]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED") };
    };
    if (d.now() >= saved.until_ms) return await expired();
    if (!first) throw new Error("earlier phases unproved");
    const live = (await independentInventory(admin, scope, false, targets)).targets;
    if (!live) throw new RemovalStackMismatch("The live stack inventory could not be read");
    const submitted = (name: string, id: string, token: string) =>
      stackPhase(name) === "administrator"
        ? Promise.resolve(journal.submitted(name, id, token))
        : submittedByGate(admin, scope, binding.authority, binding.ref, name, id, token).catch(() => false);
    await verifyStackBinding(targets, live, scope, binding.digest, async (name, id) => {
      const token = removalToken(id, scope.install, binding.tokenRef);
      return (
        (await submitted(name, id, token)) &&
        (await removalCompleted(admin, scope, name, id, token, binding.from, saved.until_ms).catch(() => false))
      );
    });
    if (goingOn) d.print([HUB_REMOVED_GOING_ON]);
    else {
      const short = session.outlasts([], true);
      d.print([
        "The approved hub deletion was confirmed. Resuming the original removal plan.",
        ...uninstallPlanText(saved.plan),
        ...(short ? ["", short] : []),
      ]);
      if (
        !(await confirmUninstall(
          d.ask,
          scope.install,
          d.confirmInstall,
          `To finish this removal, type its id: ${scope.install}`,
        ))
      )
        return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_APPROVED", "APPROVED") };
      if (d.now() >= saved.until_ms) return await expired();
    }
    const shared = await sharedRemoval(d, scope, hub, binding);
    if (shared?.notice) d.print([shared.notice]);
    const authorityFacts = await readRetainedAuthority(survivorReader(d), scope, binding.authority, d.now);
    const beforeWrite = () => checkRemovalWindow(d.now(), saved.until_ms);
    const signedAdmin = removalCaller(admin, beforeWrite);
    const verifyDeployRole = async () => {
      await readDeployRole(admin, scope, saved.evidence.roleId);
      beforeWrite();
    };
    const stopped = stoppedDepsOf(d, null);
    const legacyWindow = guardedRemovalWindow(
      session.watch(
        signedRemovalWindow(
          callerWindowPort({
            aws: signedAdmin,
            ...scope,
            now: d.now,
            sleep: d.sleep,
            settling: (until: number) => d.print(windowSettlingLines(until)),
            recordWrite: localWindowWrites(dir, d.account, d.partition, d.namesIo),
          }),
          signedAdmin,
          scope,
          targets[RELEASE_STACK],
          () => saved.run,
          { dir, files: io },
          !saved.freezeRelease,
        ),
      ),
      verifyDeployRole,
    );
    const fresh = scope.deployRoleSuffix === "V2";
    const retirement = () => ({ ref: binding.ref, until: saved.until_ms });
    const window = fresh
      ? serialAdminRemovalWindow(legacyWindow, signedAdmin, scope, d, () => saved.run, beforeWrite, retirement)
      : legacyWindow;
    const confirmAttempt = async () => {
      await confirmedSessionReport(admin, scope, saved.run, local.confirmedAttempt(saved.run));
    };
    const base = uninstallPortsOf({
      ...scope,
      admin: signedAdmin,
      window,
      beforeWrite,
      ...(fresh
        ? {
            freshFoundation: serialFoundationRemoval({
              aws: signedAdmin,
              scope,
              targets,
              local: { dir, files: io },
              run: () => saved.run,
              window,
              sleep: d.sleep,
              beforeWrite,
            }),
          }
        : {}),
      releaseVersions: (bucket) =>
        !fresh && saved.freezeRelease
          ? signedReleaseVersions(signedAdmin, scope, targets[RELEASE_STACK], saved.run, { dir, files: io }, bucket)
          : undefined,
      removalEvidence: () => saved.evidence,
      verifyDeployRole,
      credentials: uninstallCredentials(d),
      transport: d.transport,
      retire: () => Promise.reject(new Error("the hub was removed")),
      decommissionRef: null,
      inventory: saved.inventory,
      organization: saved.plan.handoff !== undefined,
      targets,
      afterHub: true,
      confirmAdminDelete: confirmAttempt,
      validation: () => saved.validation,
      approvalRun: saved.run,
      removalRef: binding.tokenRef,
      stateVersion: () => local.stateVersion(saved.run),
      identities: new Map(saved.identities),
      recordBatch: batchRecorder(io, dir),
      dnsChanges: dnsChangeJournal(dir, io),
      hub: { outputs: { StateBucketName: `wardensec-state-${scope.account}-${scope.install}` }, parameters: {} },
      recordCompletion: journal.record,
      recordSubmission: journal.submit,
      verifySubmission: submitted,
      prepareReleaseStore: (id, verify, parameters) =>
        preparePinnedReleaseStore(
          { ...stopped, aws: removalCaller(stopped.aws, beforeWrite), window },
          id,
          scope,
          parameters,
          verify,
        ),
      report: (line) => d.print([line]),
      now: d.now,
      sleep: d.sleep,
    });
    // Read before anything below changes the account: while the guards hold, AWS refuses the window's own close too.
    const held = await base.organizationHold();
    if (held !== null) {
      d.print([held]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED") };
    }
    if (
      fresh &&
      (live[STACK_NAMES.runtime] ||
        live[STACK_NAMES.gate] ||
        live[RELEASE_STACK] ||
        (await serialWindowHeldAfterRelease(signedAdmin, scope, Boolean(live[STACK_NAMES.base]))))
    ) {
      await settleRetirementWindow(
        signedAdmin,
        scope,
        window,
        binding.ref,
        {
          region: scope.region,
          stack: STACK_NAMES.hub,
          token: removalToken(hub, scope.install, binding.tokenRef),
          exact: { stackId: hub, owner: scope.install },
        },
        () =>
          verifySignedSettleGuard({
            run: saved.run,
            plan: binding.ref,
            tokenRef: binding.tokenRef,
            roleId: saved.evidence.roleId,
            readLocal: () => local.read(),
            confirmAttempt,
            sessionToken: d.credentials?.sessionToken,
            sessionEndsMs: d.sessionEnds?.getTime(),
            now: d.now,
            verifyDeployRole,
            message: "The original signed removal approval or administrator session changed.",
          }),
        d.print,
        {
          targets,
          tokenRef: binding.tokenRef,
          from: binding.from,
          until: saved.until_ms,
          roleId: saved.evidence.roleId,
          submitted: journal.submitted,
        },
      );
    } else if (!fresh && goingOn && run.own === true) {
      const closed = await base.closeOwnWindow();
      if (closed !== null) d.print([closed]);
    }
    const r = await executeUninstall(
      {
        ...base,
        ...(d.administratorGroups === undefined ? {} : { administratorGroups: d.administratorGroups }),
        sessionEnded: (stop) => session.stopped(stop, saved.until_ms),
        completedStep: (n) => receipt(n).result(),
        sessionEndsAt: d.sessionEnds?.getTime(),
        removalEndsAt: () => saved.until_ms,
        namespaceInventory: () => local.namespace(saved.run),
        async run(step, deferWait) {
          if (step.n < first.n || step.phase !== "stacks") return { failed: "PhaseNotApproved" };
          const hold = await shared?.guard(step);
          if (hold) return hold;
          const out = await base.run(step, deferWait);
          if (typeof out === "string") receipt(step.n).record(out);
          return out;
        },
      },
      {
        print: d.print,
        plan: saved.plan,
        inventory: saved.inventory,
        uninstall_id: saved.run,
        approved: true,
        decommission_in_force: true,
        continuing,
      },
    );
    if (d.now() >= saved.until_ms && !r.ok) return await expired();
    const summary = r.ok
      ? await confirmedSessionReport(admin, scope, saved.run, local.confirmedAttempt(saved.run))
      : undefined;
    d.print(
      r.ok
        ? [
            ...r.lines,
            ...(await readSurvivors(survivorReader(d), d, scope, saved.inventory, hub, true, saved.validation, shared)),
            ...authorityFacts,
            "Uninstall finished.",
            ...(summary ? [summary] : []),
            ...staysText(saved.plan, saved.inventory, {
              ...(r.search === undefined ? {} : { search: r.search }),
              ...(r.organization === undefined ? {} : { organization: r.organization }),
              namespace: r.progress?.namespace ?? null,
              validation: saved.validation ? [] : null,
            }),
            ...(r.stays ?? []),
          ]
        : // A run that stopped ends on why it stopped.
          [...authorityFacts, ...r.lines],
    );
    if (r.ok) recordCleanup(d, io);
    return { exit: r.ok ? 0 : 1, code: r.code };
  } catch (error) {
    const ended = await sessionStopped(d, session, signedUntil);
    if (ended) return ended;
    if (error instanceof WindowDiagnostic) {
      d.print([windowDiagnosticMessage(error)]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    if (error instanceof SharedEvidenceError) {
      d.print([sharedProblem(error)]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    if (error instanceof RemovalStackMismatch) {
      d.print([`${REMOVAL_STACK_MISMATCH}: ${error.message}`]);
      return { exit: 1, code: raiseSetupRefusal(REMOVAL_STACK_MISMATCH, "APPROVED") };
    }
    d.print([
      ...(error instanceof PreviousApprovalVersion ? [error.message, EARLIER_PREVIEW] : []),
      "The original approval, earlier steps, or exact hub deletion could not be verified. Run `warden footprint --after-uninstall` to inspect the remaining resources.",
    ]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
}

/**
 * A later run while the hub's own delete still runs: the install service reads and writes nothing then (the hub's
 * roles go first), so this run reads the hub's stack itself, as the run that asked for the delete does, and goes on
 * after it with the approval this machine holds. Null when this machine holds no approval of that very delete.
 */
async function resumeWhileHubDeletes(
  d: UninstallEntryDeps,
  admin: AwsCaller,
  dir: string,
  scope: RemovalScope,
  hub: string,
  session: RemovalSession,
): Promise<UninstallEntryResult | null> {
  const io = d.namesIo ?? nodeNamesIo();
  let saved: ReturnType<ReturnType<typeof localApproval>["read"]>;
  try {
    const targets = targetsJournal(io, dir, scope).read();
    if (targets?.[STACK_NAMES.hub] !== hub) return null;
    saved = localApproval(io, dir, scope, targets).read();
    if (!saved?.binding) return null;
    const token = removalToken(hub, scope.install, saved.binding.tokenRef);
    if (
      !(await stackEventAttributed(
        admin,
        scope,
        STACK_NAMES.hub,
        hub,
        token,
        "DELETE_IN_PROGRESS",
        saved.binding.from,
        saved.until_ms,
      ))
    )
      return null;
  } catch {
    // The command's own reads say what could not be verified.
    return null;
  }
  const until = saved.until_ms;
  const windowEnded = (): UninstallEntryResult => {
    d.print([windowEndedWhileHubDeletes(until)]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED") };
  };
  if (d.now() >= until) return windowEnded();
  const short = session.outlasts([STACK_NAMES.hub], true);
  d.print([CONTINUING_HUB_DELETE, ...uninstallPlanText(saved.plan), ...(short ? ["", short] : [])]);
  if (
    !(await confirmUninstall(
      d.ask,
      scope.install,
      d.confirmInstall,
      `To finish this removal, type its id: ${scope.install}`,
    ))
  )
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_APPROVED", "APPROVED") };
  const step = saved.plan.steps.find((s) => s.action === "delete_stack" && s.target === STACK_NAMES.hub);
  const stop = { ...(step ? { running: [step], stacks: "deleting" as const } : {}), plan: saved.plan };
  const started = d.now();
  const say = oncePerMinute(d.print, d.now);
  for (;;) {
    let status: string | undefined;
    try {
      status = (await readRemovalStack(admin, scope, STACK_NAMES.hub, hub))?.StackStatus;
    } catch {
      const ended = await sessionStopped(d, session, until, stop);
      if (ended) return ended;
      d.print([HUB_DELETE_UNREAD]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
    }
    if (status === "DELETE_COMPLETE") break;
    if (status !== "DELETE_IN_PROGRESS") {
      d.print([hubDeleteEnded(status ?? "", scope.region, hub)]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED") };
    }
    if (d.now() >= until) return windowEnded();
    if (d.now() - started >= STACKS_WAIT_MS) {
      d.print([stoppedWaitingAfter(STACKS_WAIT_MS), RUN_AGAIN_AFTER_HUB]);
      return { exit: 1, code: raiseSetupRefusal("UNINSTALL_STEP_FAILED", "APPROVED") };
    }
    say(stacksDeleting([STACK_NAMES.hub]));
    await d.sleep(ASK_AGAIN_MS);
  }
  return (
    (await resumeAfterHub(d, admin, dir, session, true, true)) ?? {
      exit: 1,
      code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED"),
    }
  );
}

export async function uninstallEntry(d: UninstallEntryDeps): Promise<UninstallEntryResult> {
  if (d.stopped !== undefined) return stoppedEntry(d, d.stopped.release);
  const session = removalSession({ aws: d.aws, endsAt: d.sessionEnds ?? null, now: d.now });
  try {
    return await withRemovalSession(
      d.credentials?.sessionToken ? d.sessionEnds?.getTime() : undefined,
      d.now,
      (message) => d.print([message]),
      () => signedEntry(d, session),
    );
  } catch (error) {
    const ended = await sessionStopped(d, session, null);
    if (ended) return ended;
    throw error;
  }
}

function survivorReader(d: UninstallEntryDeps) {
  return runtimeAwsCaller({
    region: d.region,
    credentials: d.credentials,
    allow: [...SURVIVOR_READS, ["iam", "ListPolicies"]],
    ...(d.loader === undefined ? {} : { loader: d.loader }),
    timeoutMs: LAPTOP_TIMEOUT_MS,
  });
}

async function signedEntry(d: UninstallEntryDeps, session: RemovalSession): Promise<UninstallEntryResult> {
  const admin = runtimeAwsCaller({
    region: d.region,
    credentials: d.credentials,
    allow: [
      ...UNINSTALL_ACTIONS,
      ["cloudformation", "ListChangeSets"],
      ["s3", "GetBucketVersioning"],
      ["s3", "GetObjectLockConfiguration"],
    ],
    ...(d.loader === undefined ? {} : { loader: d.loader }),
    timeoutMs: LAPTOP_TIMEOUT_MS,
    retryRead: (read) => removalRead(d.sleep, read),
  });
  const faults = new Set<string>();
  let hub: Awaited<ReturnType<typeof readStack>> = null;
  try {
    hub = await removalRead(d.sleep, () => readStack(d.readOnly, STACK_NAMES.hub, d.region, { conclusive: true }));
  } catch (e) {
    faults.add(stackReadFault(d, STACK_NAMES.hub, e));
  }
  if (!d.preview && hub === null && faults.size === 0 && d.journalDir !== undefined) {
    const finished = await resumeAfterHub(d, admin, d.journalDir, session);
    if (finished !== null) return finished;
  }
  if (hub === null && faults.size === 0) {
    const ended = await sessionStopped(d, session, null);
    if (ended) return ended;
    return reportMissingHub(d, uninstallCredentials(d));
  }
  const install = hub?.parameters.InstallId ?? "";
  const address = { account: d.account, partition: d.partition, region: d.region, install };
  const place: RemovalScope =
    hub?.roleArn === deployRoleArnOf({ ...address, deployRoleSuffix: "V2" })
      ? { ...address, deployRoleSuffix: "V2" }
      : address;
  let scope: RemovalScope | null = null;
  if (hub !== null && /^[a-z2-7]{8}$/.test(install) && removalArn(hub.id, STACK_NAMES.hub, place)) {
    try {
      await readRemovalStack(admin, place, STACK_NAMES.hub, hub.id);
      scope = place;
    } catch (e) {
      faults.add(stackReadFault(d, hub.id, e));
    }
  }
  let inventoryRead = "not read";
  let ledgerRead = "not read";
  let holdsRead = "not read";
  let failedStackInventory: readonly string[] | undefined;
  const unreadReport = async () => [
    `Scanner inventory: ${inventoryRead}. Signed decommission ledger: ${ledgerRead}. Defend holds: ${holdsRead}.`,
    ...faults,
    ...(failedStackInventory ?? (await independentInventory(admin, scope, true)).lines),
    "Kubernetes objects, resources outside these stacks, retention deadlines and remaining costs were not verified.",
    "This attempt started no removal. Earlier removal could not be verified.",
    ADMINISTRATOR_REMOVAL_GUIDE,
  ];
  const notRead = async (signedUntil: number | null = null): Promise<UninstallEntryResult> => {
    const ended = await sessionStopped(d, session, signedUntil);
    if (ended) return ended;
    d.print(["Uninstall: not read.", ...(await unreadReport())]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  };
  if (hub === null || scope === null) return notRead();
  if (d.confirmInstall !== undefined && d.confirmInstall !== scope.install) {
    d.print(["--confirm-install does not match this install's id. Nothing was removed."]);
    return { exit: 1, code: null };
  }
  const owned = scope;
  const currentHub = hub;
  if (!d.preview && hub.status === "DELETE_IN_PROGRESS" && d.journalDir !== undefined) {
    const going = await resumeWhileHubDeletes(d, admin, d.journalDir, owned, hub.id, session);
    if (going !== null) return going;
  }
  const aws = reportReads(d.aws, owned, faults);
  const gate = uninstallGate(d, owned.install, "uninstall");
  const installer = gate.authority;
  const bucket = (hub.outputs.StateBucketName ?? "").trim();
  const readInventory = async (): Promise<InstallInventory | null> => {
    inventoryRead = "not read";
    if (bucket !== `wardensec-state-${owned.account}-${owned.install}`) {
      faults.add("The hub's StateBucketName does not match this account and install.");
      return null;
    }
    try {
      const inv = parseInventory(await newestInventory(gate.inventory)());
      if (inv?.install_id === owned.install) {
        inventoryRead = `read from ${bucket} (scan at ${inv.at})`;
        return inv;
      }
      faults.add("The state bucket returned no complete, valid scanner inventory for this install.");
    } catch (e) {
      faults.add(stateReadFault(e, owned.partition, bucket, `The scanner inventory in ${bucket} could not be read.`));
    }
    return null;
  };
  const authority = (hub.outputs.AuthorityBucketName ?? "").trim();
  const generation = authorityGeneration(owned, authority);
  const unsupported = generationProblem(generation);
  if (unsupported) {
    d.print([unsupported]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  const parameters = hub.parameters;
  const releaseParams =
    parameters.ReleaseBucket === `wardensec-release-${owned.account}-${owned.install}`
      ? parameters
      : { ...parameters, ReleaseBucket: "" };
  let baselineRequired = false;
  const fold = async () => {
    if (d.fold !== undefined) return d.fold();
    if (generation === undefined)
      return { unread: "the hub's AuthorityBucketName does not match this account and install" };
    const ledgerFaults = new Set<string>();
    const result = await authoritySnapshot(
      setupLedgerSources(reportReads(installer, owned, ledgerFaults), authority, owned.account),
      { bucket: authority, generation, account: owned.account },
      hubRelease(aws, releaseParams, owned.account),
    );
    if ("snapshot" in result) {
      const seq = removalInForce(result.state)?.seq;
      baselineRequired = seq != null && baselineCommitted(result.snapshot.input.hub, seq, result.state.chain.get(seq));
    }
    for (const fault of ledgerFaults) faults.add(fault);
    return "state" in result && ledgerFaults.size > 0
      ? { unread: "some signed records or commitments could not be read" }
      : result;
  };
  let checkedState: FoldState | null = null;
  const stateNow = async (): Promise<FoldState | null> => {
    const f = await fold().catch(() => ({ unread: "the fold failed" }) as const);
    ledgerRead = "unread" in f ? `not read (${f.unread})` : "read";
    checkedState = "state" in f ? f.state : null;
    return checkedState;
  };
  if (bucket !== `wardensec-state-${owned.account}-${owned.install}`) return notRead();
  const checkReferences = async (targets: RemovalTargets | undefined) => {
    const id = targets?.[STACK_NAMES.defend];
    if (!id) return null;
    const result = await defendReferences(admin, owned, id);
    return result.ok ? null : result;
  };
  const scanned = await readInventory();
  const independent =
    !d.preview && scanned === null ? await independentInventory(admin, owned, true, undefined, previewStack) : null;
  if (independent?.targets === null) {
    failedStackInventory = independent.lines;
    return notRead();
  }
  const first = await stateNow();
  if (first === null) return notRead();
  const signed = removalInForce(first);
  const clusterHints = { inventory: scanned, clusters: first.defend.on?.scope.clusters ?? [] };
  const prior = signed?.stack_targets && Object.fromEntries(signed.stack_targets.map(([name, , , id]) => [name, id]));
  const decoys = decoyGuard(d, uninstallCredentials(d), owned, faults, notRead, admin, currentHub.id);
  const liveStacks =
    independent && !clusterHints.clusters.length && !signed?.stack_targets?.some(([name]) => isDefendClusterStack(name))
      ? independent
      : await independentInventory(admin, owned, independent !== null, prior, previewStack, clusterHints);
  if (d.preview) {
    try {
      const release = first.trust.adopted?.release_sha256;
      if (!liveStacks.targets || release === undefined) {
        failedStackInventory = liveStacks.lines;
        return notRead();
      }
      const references = await checkReferences(liveStacks.targets);
      if (references) {
        d.print(references.lines);
        if (references.code === "DefendNetworkUnread")
          return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
      }
      const receipt = await gate.refreshPreview(JSON.stringify(liveStacks.targets), release);
      reviewShared(d, owned.install);
      await decoys.preview(first);
      return issuedPreview(d, liveStacks, receipt.expires);
    } catch {
      if (liveStacks.regionalReviews?.length) return localPreview(d, liveStacks);
      faults.add("The install service could not issue a fresh removal preview receipt.");
      return notRead();
    }
  }
  const incompatible = (await decoys.refusal(first)) ?? (await protocolRefusal(d, session));
  if (incompatible) return incompatible;
  const io = d.namesIo ?? nodeNamesIo();
  const journal = d.journalDir === undefined ? null : targetsJournal(io, d.journalDir, owned);
  let targets: RemovalTargets | undefined;
  const manifestRef = signed?.body_sha256 ?? null;
  let manifest: RetirementManifest | null = null;

  if (journal !== null) {
    try {
      // A re-run keeps the IDs originally approved, including the gate's pinned set on another machine.
      manifest = await pinnedManifest(installer, hub.outputs, owned, manifestRef);
      targets = signed ? signedStackTargets(signed, owned) : (liveStacks.targets ?? undefined);
      if (targets === undefined) throw new Error("the live stack inventory could not be read");
    } catch (e) {
      if (e instanceof RemovalStackMismatch) {
        const release = first.trust.adopted?.release_sha256;
        if (liveStacks.targets !== null && release !== undefined)
          await gate.preview(JSON.stringify(liveStacks.targets), release).catch(() => undefined);
        d.print([`${REMOVAL_STACK_MISMATCH}: ${e.message}`]);
        return { exit: 1, code: raiseSetupRefusal(REMOVAL_STACK_MISMATCH, "APPROVED") };
      }
      if (isInstallerUnread(e)) faults.add(e.message);
      faults.add("The exact stack identities for this removal could not be bound to its approval.");
      return notRead();
    }
  }
  const local = targets && d.journalDir ? localApproval(io, d.journalDir, owned, targets) : null;
  let saved: ReturnType<NonNullable<typeof local>["read"]>;
  try {
    saved = local?.read() ?? null;
  } catch (error) {
    faults.add(
      error instanceof PreviousApprovalVersion ? error.message : "The original approval could not be verified.",
    );
    return notRead();
  }
  const runId = () => {
    const record = checkedState === null ? undefined : removalInForce(checkedState);
    return record === undefined ? "" : decommissionRunId(record);
  };
  if (saved && saved.windowProtocol !== 1) {
    d.print([EARLIER_PREVIEW]);
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED") };
  }
  const previouslyApproved = saved?.run === runId() && (saved?.until_ms ?? 0) > d.now();
  const chartApproval = previouslyApproved ? saved : null;
  // Once an approval asks for the organization's policies, every later run does, one signed afresh too: the member
  // stacks that showed the organization may be gone by then, whatever the hub names.
  const organization = saved?.plan.handoff === undefined ? organizationOf(hub.parameters) : { organization: true };
  const hosting = hub.parameters.Hosting;
  const cluster = hub.parameters.ClusterName ?? "";
  const chartInventory = async (inv: InstallInventory): Promise<InstallInventory | null> => {
    // Older hub templates omitted Hosting in some reads; a named cluster still needs live Kubernetes evidence.
    if (hosting === "ecs" && cluster === "") return inv;
    try {
      if (!KUBE_CLUSTER.test(cluster)) throw new Error();
      const approved = chartApproval?.plan.steps.filter((step) => step.phase === "kubernetes") ?? [];
      if (chartApproval && approved.length === 0) throw new Error();
      if (chartApproval) return replaceChartInventory(inv, chartApproval.inventory);
      const snapshot = await gate.kubernetes();
      if (
        snapshot.cluster !== `arn:${owned.partition}:eks:${owned.region}:${owned.account}:cluster/${cluster}` ||
        snapshot.release !== checkedState?.trust.adopted?.release_sha256
      )
        throw new Error();
      const gateStack = await readStack(d.readOnly, STACK_NAMES.gate, d.region, { conclusive: true });
      if (!gateStack) throw new Error("The installation service stack could not be verified.");
      const recorded = gateStack.parameters.BootstrapObjectUIDs;
      if (recorded) {
        const pins: unknown = JSON.parse(recorded);
        if (!pins || typeof pins !== "object" || Array.isArray(pins)) throw new Error("Invalid bootstrap identities.");
        for (const obj of snapshot.objects) {
          const key = [obj.kind, obj.namespace ?? "", obj.name].join("/");
          if (obj.uid !== null && Object.hasOwn(pins, key) && Reflect.get(pins, key) !== obj.uid)
            throw new Error("A bootstrap object has been replaced.");
        }
      }
      return withChartInventory(inv, cluster, snapshot.objects);
    } catch (error) {
      faults.add(UNINSTALL_KUBERNETES_UNREAD);
      if (error instanceof UninstallUpgrade || (error instanceof UninstallGateUnread && error.request === undefined))
        faults.add(error.message);
      return null;
    }
  };
  const verifyStackFallback = async (state: FoldState | null) => {
    if (
      state === null ||
      targets === undefined ||
      state.install?.instance_id !== owned.install ||
      state.install.hub_account_id !== owned.account ||
      !neverEnabledDefend(state) ||
      !defendStacksAbsent(targets) ||
      (await readRemovalStack(admin, owned, STACK_NAMES.defend)) !== null ||
      (await readRemovalStack(admin, owned, STACK_NAMES.memberDefend)) !== null
    ) {
      faults.add("The scanner inventory is needed to account for this install's Defend resources.");
      return false;
    }
    const stack = await readRemovalStack(admin, owned, STACK_NAMES.hub, currentHub.id);
    const org = stack?.Parameters?.filter((p) => p.ParameterKey === "OrgId");
    if (org?.length !== 1 || org[0]?.ParameterValue !== "" || (await readRemovalStack(admin, owned, STACK_NAMES.org))) {
      faults.add("The scanner inventory is needed unless the install is verified to cover only this account.");
      return false;
    }
    return true;
  };
  const freshStackInventory = async (state: FoldState | null) => {
    const release = state?.trust.adopted?.version;
    if (release === undefined || targets === undefined) return null;
    try {
      if (!(await verifyStackFallback(state))) return null;
      if (chartApproval !== null) return chartApproval.inventory;
      return await stackRemovalInventory(admin, owned, targets, release, d.now(), previewStack);
    } catch {
      faults.add("The resources of the verified stacks could not all be read.");
      return null;
    }
  };
  // A scan is mutable. Keep the inventory already approved locally, or rebuild the verified stack-based
  // inventory when an in-force signature predates a complete scan. Ownership is checked separately before writes.
  const recheckStacks =
    manifestRef !== null &&
    scanned !== null &&
    scanned.unread.length > 0 &&
    scanned.unread.every((gap) => gap.source === "stack");
  const stackBased = chartApproval === null && (scanned === null || recheckStacks);
  const baseInventory = chartApproval?.inventory ?? (stackBased ? await freshStackInventory(first) : scanned);
  if (baseInventory === null) return notRead();
  const inventory = await chartInventory(baseInventory);
  if (inventory === null) return notRead();
  // The console takes the first removal signature from this preview only while it is fresh (RETIRE_PREVIEW_REFRESH_MS
  // under its age limit), so a waiting run publishes it again until the removal is signed.
  let previewAt: number | null = null;
  const publishPreview = async () => {
    const release = first.trust.adopted?.release_sha256;
    const snapshot = liveStacks.targets;
    if (snapshot === null || release === undefined) throw new Error("removal preview unavailable");
    await gate.preview(JSON.stringify(snapshot), release);
    previewAt = d.now();
  };
  if (liveStacks.targets !== null && manifestRef === null) {
    try {
      await publishPreview();
      reviewShared(d, owned.install);
    } catch {
      if (liveStacks.regionalReviews?.length) return localPreview(d, liveStacks);
      if (scanned === null) {
        faults.add("The install service could not publish the stack evidence for the first removal signature.");
        return notRead();
      }
    }
  }
  const identities = new Map(previouslyApproved ? saved?.identities : undefined);
  let evidence = previouslyApproved ? saved?.evidence : undefined;
  const record = () => (checkedState === null ? undefined : removalInForce(checkedState));
  const submitted = (name: string, id: string, token: string) => {
    const ref = record()?.body_sha256;
    if (!ref) return Promise.resolve(false);
    return stackPhase(name) === "administrator"
      ? Promise.resolve(journal?.submitted(name, id, token) === true)
      : submittedByGate(installer, owned, authority, ref, name, id, token).catch(() => false);
  };
  const verifySignedBinding = async (live: RemovalTargets | null) => {
    const approval = record();
    if (!approval || !targets || !live)
      throw new RemovalStackMismatch("The signed or live stack inventory could not be read");
    const expected = signedStackTargets(approval, owned);
    await verifyStackBinding(expected, targets, owned, approval.stack_digest, async () => false);
    await verifyStackBinding(expected, live, owned, approval.stack_digest, async (name, id) => {
      if (approval.from_ms == null || (!previouslyApproved && manifest?.targets[name] !== id)) return false;
      const token = removalToken(id, owned.install, signedRunRef(approval));
      return (
        (await submitted(name, id, token)) &&
        (await removalCompleted(admin, owned, name, id, token, approval.from_ms, approval.until_ms ?? undefined).catch(
          () => false,
        ))
      );
    });
  };
  if (signed) {
    try {
      await verifySignedBinding(liveStacks.targets);
    } catch (error) {
      if (!(error instanceof RemovalStackMismatch)) throw error;
      await publishPreview().catch(() => undefined);
      d.print([`${REMOVAL_STACK_MISMATCH}: ${error.message}`]);
      return { exit: 1, code: raiseSetupRefusal(REMOVAL_STACK_MISMATCH, "APPROVED") };
    }
  }
  const beforeWrite = () => {
    const deadline = record()?.until_ms;
    checkRemovalWindow(d.now(), deadline);
    if (previouslyApproved && saved?.until_ms !== deadline) throw new RemovalWindowEnded();
  };
  const signedAdmin = removalCaller(admin, beforeWrite);
  const verifyDeployRole = async () => {
    if (!evidence) throw new Error("the Deploy role was not approved");
    try {
      await readDeployRole(admin, owned, evidence.roleId);
    } catch (error) {
      if (!(await session.over()))
        d.print([
          `${DEPLOY_ROLE_NAME}${owned.deployRoleSuffix ?? ""} could not be matched to the approved role. Further window changes stopped. Check the role with \`aws iam get-role --role-name ${DEPLOY_ROLE_NAME}${owned.deployRoleSuffix ?? ""}\`.`,
          ADMINISTRATOR_REMOVAL_GUIDE,
        ]);
      throw error;
    }
    beforeWrite();
  };
  const signedUntil = (): number | null => record()?.until_ms ?? saved?.until_ms ?? null;
  // What Defend holds: read when the run plans, and again just before Defend's stacks are deleted (execute.ts).
  const readHolds = async () => {
    const st = await stateNow();
    holdsRead = "not read";
    if (st === null) return null;
    try {
      const holds = await readPlanHolds(
        st,
        new DefendStore({ s3: gate.holds, bucket, instance: owned.install }),
        inventory,
        targets?.[STACK_NAMES.defend] === null && targets[STACK_NAMES.memberDefend] === null
          ? {
              [STACK_NAMES.defend]: (await readRemovalStack(admin, owned, STACK_NAMES.defend))?.StackId ?? null,
              [STACK_NAMES.memberDefend]:
                (await readRemovalStack(admin, owned, STACK_NAMES.memberDefend))?.StackId ?? null,
            }
          : targets,
      );
      if (holds !== null) holdsRead = "read";
      return holds;
    } catch (e) {
      faults.add(stateReadFault(e, owned.partition, bucket, `The Defend holds in ${bucket} could not be read.`));
      return null;
    }
  };
  let validation: ValidationSnapshot | null = null;
  let shared: Awaited<ReturnType<typeof sharedRemoval>> = null;
  const ports = (inv: InstallInventory) => {
    const decommissionRef = () => (checkedState === null ? null : decommissionInForce(checkedState));
    const legacyWindow = guardedRemovalWindow(
      session.watch(
        signedRemovalWindow(
          callerWindowPort({
            aws: signedAdmin,
            ...(d.journalDir
              ? {
                  settling: (until: number) => d.print(windowSettlingLines(until)),
                  recordWrite: localWindowWrites(d.journalDir, d.account, d.partition, d.namesIo),
                }
              : {}),
            account: d.account,
            partition: d.partition,
            now: d.now,
            sleep: d.sleep,
          }),
          signedAdmin,
          owned,
          targets?.[RELEASE_STACK],
          runId,
          { dir: d.journalDir ?? "", files: io },
          previouslyApproved && !saved?.freezeRelease,
        ),
      ),
      verifyDeployRole,
    );
    const fresh = owned.deployRoleSuffix === "V2";
    const retirement = () => signedRetirement(record());
    const window = fresh
      ? serialAdminRemovalWindow(legacyWindow, signedAdmin, owned, d, runId, beforeWrite, retirement)
      : legacyWindow;
    const base = uninstallPortsOf({
      admin: signedAdmin,
      validation: () => validation,
      window,
      verifyDeployRole,
      beforeWrite,
      ...(fresh && d.journalDir && targets
        ? {
            freshFoundation: serialFoundationRemoval({
              aws: signedAdmin,
              scope: owned,
              targets,
              local: { dir: d.journalDir, files: io },
              run: runId,
              window,
              sleep: d.sleep,
              beforeWrite,
            }),
          }
        : {}),
      releaseVersions: (bucket) =>
        !fresh && d.journalDir && (!previouslyApproved || saved?.freezeRelease)
          ? signedReleaseVersions(
              signedAdmin,
              owned,
              targets?.[RELEASE_STACK],
              runId(),
              { dir: d.journalDir, files: io },
              bucket,
            )
          : undefined,
      removalEvidence: () => evidence,
      startAttempt: gate.startAttempt,
      async reportAttempt(ref, report) {
        const receipt = await gate.reportAttempt(ref, report);
        if (report) {
          if (!local) throw new Error("missing removal approval");
          local.confirmedAttempt(runId(), { ref, id: receipt.id });
        }
        return receipt;
      },
      async confirmAdminDelete() {
        if (!local) throw new Error("missing removal approval");
        await confirmedSessionReport(admin, owned, runId(), local.confirmedAttempt(runId()));
      },
      beforeRetirement: () => decoys.beforeRetirement(checkedState ?? first),
      async settleRetirement() {
        if (!fresh) return;
        const approval = record();
        if (!approval?.until_ms || approval.from_ms == null || !targets || !evidence || !local)
          throw new WindowDiagnostic("The original signed stack removal could not be verified.");
        const plan = approval.body_sha256;
        const tokenRef = signedRunRef(approval);
        const roleId = evidence.roleId;
        await settleRetirementWindow(
          signedAdmin,
          owned,
          window,
          plan,
          null,
          () =>
            verifySignedSettleGuard({
              run: runId(),
              plan,
              tokenRef,
              roleId,
              readLocal: () => local.read(),
              confirmAttempt: () => {
                if (local.confirmedAttempt(runId()).ref !== plan)
                  throw new WindowDiagnostic("The signed removal approval or administrator session changed.");
              },
              sessionToken: d.credentials?.sessionToken,
              sessionEndsMs: d.sessionEnds?.getTime(),
              now: d.now,
              verifyDeployRole,
              message: "The signed removal approval or administrator session changed.",
            }),
          d.print,
          { targets, tokenRef, from: approval.from_ms, until: approval.until_ms, roleId, submitted },
        );
      },
      retire(request) {
        // After partial cleanup a fresh inventory omits objects already gone. Keep their original UIDs
        // for dependent waits. Forward any new or replaced identity for the manifest to refuse.
        const pinned = manifest?.kube_objects;
        if (
          pinned &&
          request.decommission_ref === manifestRef &&
          request.kube_objects?.every((id) => pinned.includes(id))
        )
          return gate.retire({ ...request, kube_objects: pinned });
        return gate.retire(request);
      },
      credentials: uninstallCredentials(d),
      ...(d.transport === undefined ? {} : { transport: d.transport }),
      account: d.account,
      region: d.region,
      partition: d.partition,
      ...(targets === undefined ? {} : { targets }),
      ...(journal === null
        ? {}
        : {
            recordCompletion: journal.record,
            recordSubmission: journal.submit,
            verifySubmission: submitted,
            prepareReleaseStore: async (id, verifyIdentity, parameters) => {
              await verifyDeployRole();
              const stopped = stoppedDepsOf(d, null);
              return preparePinnedReleaseStore(
                { ...stopped, aws: removalCaller(stopped.aws, beforeWrite), window },
                id,
                owned,
                parameters,
                verifyIdentity,
              );
            },
          }),
      inventory: inv,
      hub: { outputs: currentHub.outputs, parameters: currentHub.parameters },
      report: (line) => d.print([line]),
      decommissionRef,
      removalRef: () => signedRunRef(record()),
      approvalRun: runId,
      ...(d.journalDir
        ? {
            markRemovalStarted: () => {
              beforeWrite();
              recordRemovalStarted(io, d.journalDir ?? "", d.now());
            },
          }
        : {}),
      ...(d.journalDir
        ? {
            endingNotice: {
              text: () => {
                const decision = checkedState?.decisions.find((row) => row.body_sha256 === record()?.body_sha256);
                if (!decision) return undefined;
                return `Warden is being removed from ${owned.install} by ${redactString(decision.author)}, signed ${new Date(decision.lm).toISOString()}. ${UNINSTALL_WORDS.irreversible}`;
              },
              reserve: (topic: string) => endingNoticeReceipt(io, d.journalDir ?? "", owned, runId(), topic).reserve(),
              accepted: (topic: string, messageId: string) =>
                endingNoticeReceipt(io, d.journalDir ?? "", owned, runId(), topic).accepted(messageId),
            },
          }
        : {}),
      ...(d.journalDir ? { writerFence: writerFence(io, d.journalDir, owned, runId) } : {}),
      ...(manifest?.kube_cluster === cluster
        ? {
            partialCluster:
              !chartApproval ||
              chartApproval.plan.steps.some(
                (step) => step.phase === "kubernetes" && !local?.step(chartApproval.run, step.n).result(),
              ),
          }
        : {}),
      ...organization,
      priorApproval: previouslyApproved || (saved === null && journal?.read() != null),
      stateVersion: () => local?.stateVersion(runId()),
      observeNamespace: (row) => local?.observe(runId(), row),
      dnsChanges: d.journalDir ? dnsChangeJournal(d.journalDir, io) : undefined,
      recordBatch: d.journalDir ? batchRecorder(io, d.journalDir) : undefined,
      identities,
      now: d.now,
      sleep: d.sleep,
    });
    let approvedReceipts: string | null = null;
    let hubRemoved = false;
    return Promise.resolve({
      ...base,
      ...(d.administratorGroups === undefined ? {} : { administratorGroups: d.administratorGroups }),
      ...(d.journalDir
        ? {
            recordReceipt: receiptRecorder(io, d.journalDir, () => ({
              scope: owned,
              path: "signed",
              run: runId() || `signed-${owned.install}`,
              release: checkedState?.trust.adopted?.release_sha256 ?? null,
              approval_digest: record()?.stack_digest ?? null,
              actor: d.caller,
              now: d.now,
            })),
          }
        : {}),
      completedStep: (n: number) => local?.step(runId(), n).result(),
      namespaceInventory: () => local?.namespace(runId()),
      sessionEndsAt: d.sessionEnds?.getTime(),
      removalEndsAt: () => record()?.until_ms,
      defendHolds: readHolds,
      defendReferences: async () => (await checkReferences(targets ?? liveStacks.targets ?? undefined))?.lines ?? [],
      sleep: d.sleep,
      sessionEnded: (stop: Parameters<RemovalSession["stopped"]>[0]) => session.stopped(stop, signedUntil()),
      async run(step: Parameters<typeof base.run>[0], deferWait?: Parameters<typeof base.run>[1]) {
        const hold = await shared?.guard(step);
        if (hold) return hold;
        const receipt = local?.step(runId(), step.n);
        const out = await base.run(step, deferWait);
        if (typeof out === "string") {
          const unconfirmed = await shared?.restoreBootstrap(step);
          if (unconfirmed) return unconfirmed;
          try {
            receipt?.record(out);
          } catch {
            return { failed: "LocalStepReceiptUnwritten" };
          }
        }
        return out;
      },
      async approvalEvidence(plan: Parameters<NonNullable<typeof base.approvalEvidence>>[0]) {
        if (!evidence && targets !== undefined) {
          const stacks: Record<string, Awaited<ReturnType<typeof readStackEvidence>>> = {};
          for (const [name, id] of Object.entries(targets)) {
            if (id == null) continue;
            const stack = await readRemovalStack(admin, owned, name, id);
            if (stack === null || stack.StackStatus === "DELETE_COMPLETE") {
              const pinned = manifest?.evidence.stacks[name];
              if (pinned) stacks[name] = pinned;
              continue;
            }
            stacks[name] = await readStackEvidence(admin, owned, name, id);
          }
          evidence = { roleId: await readDeployRole(admin, owned), stacks };
        }
        const lines = (await base.approvalEvidence?.(plan)) ?? [];
        const id = targets?.["wardensec-release"];
        if (!id) return lines;
        await readRemovalStack(admin, owned, "wardensec-release", id);
        const receipts = await gate.receiptPlan();
        approvedReceipts = receipts.digest;
        return [
          ...lines,
          ...Object.entries(evidence?.stacks ?? {}).map(
            ([name, proof]) =>
              `  ${name}: ${Object.keys(proof.members).length} stack resources (SHA-256 ${proof.digest}).`,
          ),
          `  Gate create receipts in wardensec-release-${owned.account}-${owned.install}: ${receipts.count} versions (SHA-256 ${receipts.digest}).`,
        ];
      },
      async writeProgress(key: string, json: string, begin?: true) {
        beforeWrite();
        const ref = decommissionRef();
        if (ref === null) throw new Error("the signed removal is no longer in force");
        if (!hubRemoved) {
          try {
            const result = await gate.writeProgress(ref, key, json, begin);
            local?.stateVersion(runId(), typeof result === "string" ? result : result.version);
            if (typeof result !== "string") {
              const prior = readProgress(result.progress);
              if (!prior) throw new ProgressWriteError(raiseSetupRefusal("RETIRE_PROGRESS_UNCHECKED", "APPROVED"));
              return prior;
            }
            return;
          } catch (e) {
            if (e instanceof ProgressWriteError) throw e;
            // Retire can delete the hub in the middle of its stacks step. Switch only after its exact
            // DELETE_COMPLETE event establishes that the protected state policy was removed.
            hubRemoved = await removalCompleted(
              admin,
              owned,
              STACK_NAMES.hub,
              currentHub.id,
              removalToken(currentHub.id, owned.install, signedRunRef(record())),
            ).catch(() => false);
            if (!hubRemoved) {
              if (e instanceof UninstallUpgrade) d.print([e.message]);
              throw e;
            }
          }
        }
        return base.writeProgress(key, json, begin);
      },
      async drainReceipts() {
        const ref = decommissionRef();
        if (ref === null) throw new Error("the signed removal is no longer in force");
        try {
          if (approvedReceipts === null) return;
          const id = targets?.["wardensec-release"];
          if (!id) throw new Error("release store not approved");
          await readRemovalStack(admin, owned, "wardensec-release", id);
          beforeWrite();
          await gate.drainReceipts(ref, approvedReceipts);
        } catch (e) {
          if (e instanceof UninstallUpgrade) d.print([e.message]);
          if (e instanceof RemovalStackMismatch) d.print([`${REMOVAL_STACK_MISMATCH}: ${e.message}`]);
          throw e;
        }
      },
    });
  };
  // The slow stacks this removal still has to delete: a later run leaves out those already gone.
  const slowLeft = async (plan: UninstallPlan): Promise<string[]> => {
    const left: string[] = [];
    for (const name of Object.keys(SLOW_STACKS)) {
      const id = targets?.[name];
      if (id === null || !plan.steps.some((s) => s.action === "delete_stack" && s.target === name)) continue;
      if (previouslyApproved && id !== undefined) {
        const stack = await readRemovalStack(admin, owned, name, id).catch(() => null);
        if (stack?.StackStatus === "DELETE_COMPLETE") continue;
      }
      left.push(name);
    }
    return left;
  };
  const cardTargets = targets ?? liveStacks.targets;
  let removalFinished = false;
  const r = await uninstallCommand({
    inventory: () => Promise.resolve(inventory),
    fenceAttachments: async () => (await readFenceAttachments(admin, fenceArn(owned))) ?? [],
    survivorReport: async (terminal) => [
      ...(await readSurvivors(survivorReader(d), d, owned, inventory, currentHub.id, terminal, validation, shared)),
      ...(terminal ? await readRetainedAuthority(survivorReader(d), owned, authority, d.now) : []),
    ],
    continuing: previouslyApproved,
    earlierSteps: previouslyApproved && saved?.earlierSteps === true,
    ...(stackBased ? { stackInventory: liveStacks.lines } : {}),
    validationRecords: async () => {
      validation = previouslyApproved
        ? (saved?.validation ?? null)
        : targets
          ? await readValidationRecords(admin, owned, targets).catch(() => null)
          : null;
      return validation?.owned ? [] : (validation?.records ?? null);
    },
    delegationNotice: () =>
      targets
        ? removalDelegationNotice(admin, owned, targets, d.now(), (zone, ttl) => {
            if (d.journalDir) batchRecorder(io, d.journalDir).resetDelegationWithdrawal?.(owned.install, zone, ttl);
          }).catch(() => [])
        : Promise.resolve([]),
    outlasts: async (plan) =>
      session.endsAt === null ? null : session.outlasts(await slowLeft(plan), previouslyApproved),
    sessionEnded: (stop) => session.stopped(stop, signedUntil()),
    refreshInventory: async () => {
      const fresh =
        record() !== undefined
          ? baseInventory
          : stackBased
            ? await freshStackInventory(checkedState)
            : await readInventory();
      return fresh === null ? null : chartInventory(fresh);
    },
    ...(targets === undefined ? {} : { stackTargets: targets }),
    ...(cardTargets === null
      ? {}
      : {
          stackBinding: (() => {
            const rows = stackRows(cardTargets, owned.region);
            return stackBindingLine(rows, removalStackDigest(rows));
          })(),
        }),
    stateNotification: currentHub.parameters.DefendEnabled === "yes",
    ...organization,
    decommission: async () => decommissionInForce(first) !== null,
    unreadReport,
    wait: d.wait === true,
    decommissionStatus: async () => {
      const st = await stateNow();
      const status = st === null ? null : removalStatusOf(st);
      if (status?.state === "none" && previewAt !== null && d.now() - previewAt >= RETIRE_PREVIEW_REFRESH_MS)
        await publishPreview().catch(() => undefined);
      return status;
    },
    now: d.now,
    sleep: d.sleep,
    ...(d.waitPollMs === undefined ? {} : { pollMs: d.waitPollMs }),
    waitSession: removalWaitSession(d),
    beforeRemoval: async (plan, input) => {
      if (
        journal === null ||
        targets === undefined ||
        d.journalDir === undefined ||
        owned.install !== plan.install_id ||
        !evidence
      )
        throw new Error("the approved uninstall snapshot is unavailable");
      await stateNow();
      await verifySignedBinding(
        (await independentInventory(admin, owned, false, targets, readRemovalStack, clusterHints)).targets,
      );
      if (stackBased && !(await verifyStackFallback(checkedState)))
        throw new Error("the stack-based plan is no longer supported by the live install");
      await verifyDeployRole();
      journal.approve(targets);
      if (!local) throw new Error("local approval unavailable");
      const approval = record();
      if (approval?.until_ms == null || approval.from_ms == null || approval.stack_digest === undefined)
        throw new RemovalWindowEnded();
      shared = await sharedRemoval(
        d,
        owned,
        currentHub.id,
        { authority, ref: approval.body_sha256 },
        {
          aws: installer,
          required: baselineRequired,
          print: d.print,
          seq: approval.seq ?? 0,
          genesis: checkedState?.install?.genesis_hash ?? "",
          cluster,
          beforeWrite() {
            if (record()?.body_sha256 !== approval.body_sha256) throw new RemovalWindowEnded();
            beforeWrite();
          },
        },
      );
      if (shared?.notice) d.print([shared.notice]);
      local.save(input, runId(), identities, approval.until_ms, evidence, d.now(), validation, {
        authority,
        digest: approval.stack_digest,
        ref: approval.body_sha256,
        from: approval.from_ms,
      });
      const rows = namesOfPlan(plan, d.region).filter((r) => nameAccepted(r, owned));
      const saved = await writeNamesWithRetry(io, d.journalDir, { ...owned, read: "", rows }, d.now(), d.sleep);
      if (saved.state !== "written") throw new Error(namesWriteFault(saved));
    },
    afterRemoval: async (plan) => {
      if (d.journalDir === undefined) return undefined;
      const result = await pruneNamesWithRetry(
        d.namesIo ?? nodeNamesIo(),
        d.journalDir,
        { install: plan.install_id, account: d.account, region: d.region },
        namesOfPlan(plan, d.region).filter((r) => r.verb === "remove"),
        d.now(),
        d.sleep,
      );
      removalFinished = result.state === "written";
      return result.state !== "written" ? namesWriteFault(result) : undefined;
    },
    defend: readHolds,
    defendReferences: async () => (await checkReferences(targets ?? liveStacks.targets ?? undefined))?.lines ?? [],
    trail: (inv) => trailFactsOf(admin, inv, owned),
    newId: runId,
    ask: d.ask,
    ...(d.confirmInstall === undefined ? {} : { confirmInstall: d.confirmInstall }),
    print: d.print,
    ports,
    consoleAddress: () => consoleAddressOf(d),
  });
  if (removalFinished && r.exit === 0) recordCleanup(d, io);
  const refAtEnd = record()?.body_sha256;
  if (gate.hasAttempt() && refAtEnd && r.code !== "UNINSTALL_AFTER_HUB")
    await gate.reportAttempt(refAtEnd, null).catch(() => undefined);
  const confirmation = gate.confirmation();
  if (r.exit === 0 && confirmation) d.print([summaryLine(confirmation.count, confirmation.at)]);
  if (r.code === "UNINSTALL_AFTER_HUB" && d.journalDir !== undefined)
    return (
      (await resumeAfterHub(d, admin, d.journalDir, session, true, false, {
        own: !previouslyApproved,
      })) ?? {
        exit: 1,
        code: raiseSetupRefusal("UNINSTALL_NOT_READ", "APPROVED"),
      }
    );
  const deadline = signedUntil();
  // A run its session ended has said so, with the window's end.
  if (r.exit !== 0 && r.code !== "UNINSTALL_SESSION_EXPIRED" && deadline !== null && d.now() >= deadline) {
    const snapshot = local?.read();
    const afterHub =
      targets &&
      snapshot &&
      (await removalCompleted(
        admin,
        owned,
        STACK_NAMES.hub,
        hub.id,
        removalToken(hub.id, owned.install, snapshot.binding?.tokenRef),
      ).catch(() => false));
    if (afterHub && targets && snapshot) {
      d.print(
        await expiredAfterHub(
          admin,
          owned,
          targets,
          snapshot.plan,
          (n) => local?.step(snapshot.run, n).result() != null,
          snapshot.evidence,
          {
            ...owned,
            admin,
            identities: new Map(snapshot.identities),
            dnsChanges: d.journalDir ? dnsChangeJournal(d.journalDir, d.namesIo) : undefined,
            validation: () => snapshot.validation,
            signed: signedClientOf({ credentials: uninstallCredentials(d), transport: d.transport }),
          },
          d.now,
          snapshot.binding?.tokenRef,
        ),
      );
    } else {
      d.print([
        "The signed removal window ended. Warden stopped starting new changes.",
        `If the original hub is available, ${signedRemovalSentence(await consoleAddressOf(d))} Then run warden uninstall.`,
        `To check the original hub, run \`aws --region ${owned.region} cloudformation describe-stacks --stack-name ${hub.id}\`.`,
        ...(snapshot ? unconfirmedSteps(snapshot.plan, (n) => local?.step(snapshot.run, n).result() != null) : []),
        ADMINISTRATOR_REMOVAL_GUIDE,
      ]);
    }
    return { exit: 1, code: raiseSetupRefusal("UNINSTALL_NOT_SIGNED", "APPROVED") };
  }
  return r;
}

export type { StepRun } from "./uninstall/execute.js";
export { namesOfPlan, removalStatusOf, serialAdminRemovalWindow, settleRetirementWindow, signedRetirement };
