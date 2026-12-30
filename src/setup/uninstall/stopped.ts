import { retire, retireFailure } from "./retire-release-store.js";
import { recoverStoppedWindow, recoveryStopped } from "./window-stop.js";

export { preparePinnedReleaseStore, RETIRING_CHANGES } from "./retire-release-store.js";

import { join } from "node:path";
import { z } from "zod";
import { recordKey } from "../../authority/kernel/record.js";
import { readRetainedAuthority, restorationReadback } from "../../footprint/survivor-report.js";
import { retiringLine, validationRecordStays } from "../../footprint/uninstall-words.js";
import { RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import { CREATE_RECEIPTS_PREFIX, receiptSet } from "../../gate/retire/uninstall.js";
import { AwsCallError, callAllListed, callAllPages } from "../../install/aws-call.js";
import { AwsWriterUnverified, freezeAwsWriters } from "../../install/aws-writer-freeze.js";
import {
  BASE_DEPLOY_STACK,
  edgeLogBucketName,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { settleLeftWindow, WindowJournalHold, windowDeployRoleName } from "../../install/deploy-window.js";
import {
  proposalBudgetMs,
  requireSetupStackBudget,
  SetupWindowSessionEnded,
  WindowCleanupError,
} from "../../install/deploy-window-caller.js";
import { freezeEcsServices, stopInstallTasks, stopScannerSchedule } from "../../install/ecs-scanner-stop.js";
import { leftWindowSettled, leftWindowWords } from "../../install/left-window-words.js";
import { memberAuditNames, memberAuditRegion, withAuditStacks } from "../../install/regional-audit.js";
import { RETIRING_PARAMETERS } from "../../install/release-parameters.js";
import { deployRoleArn } from "../../install/removal-evidence.js";
import {
  type RemovalTargets,
  removalArn,
  removalOwned,
  removalRegion,
  removalToken,
  retainCertificateRemovalToken,
} from "../../install/removal-target.js";
import {
  codeOf,
  reportStoppedStorage,
  retainedOps,
  signedClientOf,
  stoppedStoragePlan,
} from "../../install/retained.js";
import { retainedIdentity } from "../../install/retained-identity.js";
import {
  readRemovalStack,
  readStackEvidence,
  removalCompleted,
  removalResources,
  stackEventAttributed,
} from "../../install/stack-removal.js";
import type { LockedStorage } from "../../install/stopped-storage-record.js";
import {
  readValidationRecords,
  removalDelegationNotice,
  type ValidationSnapshot,
  validationSurvivors,
} from "../../install/validation-records.js";
import { WINDOW_JOURNAL_KEY } from "../../install/window-journal.js";
import { WRITER_FREEZE_MS } from "../../install/writer-freeze-limit.js";
import {
  A02_STORE_UPDATE_ESTIMATE_MS,
  type BootstrapStack,
  continueRollback,
  type Described,
  describe,
} from "../a02.js";
import { dnsChangeJournal } from "../dns-change-journal.js";
import { formatSetupRefusal } from "../refusal.js";
import { ownReleaseRefusal, recordNow } from "../release-choice.js";
import {
  CLAIM_UNCONFIRMED,
  claimConfirmed,
  drainingRelease,
  earlierStack,
  ORIGINAL_MACHINE,
  releaseVersionLine,
  removalName,
  startingStack,
  stoppedClaim,
  stoppedRemovalLines,
  UNINSTALL_UPGRADE,
  VERSIONS_UNCHECKED,
  waitingForClaim,
  waitingForUpdate,
  waitSubject,
} from "../uninstall-words.js";
import {
  type CertificateJournalEntry,
  certificatePlanLines,
  certificatesJournal,
  journalNote,
  type KeptCertificate,
  keptCertificateLines,
  readEdgeCertificate,
  settleCertificate,
} from "./console-certificate.js";
import { stoppedDecoyGuard } from "./decoys.js";
import { defendReferences } from "./defend.js";
import { edgeProtectionToken } from "./edge-load-balancer.js";
import {
  doneRemovalsLine,
  ecsAwsKeepsLines,
  installOf,
  type Kept,
  outputs,
  params,
  planRemovalsLine,
  type Removable,
  type StoppedDeps,
  type StoppedResult,
  staysLines,
  stoppedLeaves,
  waitForHub,
} from "./kept.js";
import { bucketOwner, finishLeftovers, stoppedAt, stoppedStorageReads, verifyRows } from "./leftovers.js";
import { withReminder } from "./live.js";
import {
  batchRecorder,
  journalFailure,
  nameProof,
  resourceProof,
  stoppedApproval,
  versionProof,
  writerFence,
} from "./local-approval.js";
import {
  journalReadFault,
  nameIdentity,
  namesWriteFault,
  readNames,
  retryRemovalIo,
  writeNamesWithRetry,
} from "./names.js";
import { nodeTraffic } from "./node-traffic.js";
import { podIdentityCheck } from "./pod-identity.js";
import { PASSED, sharedPrivateDns } from "./private-dns.js";
import { recordStackDeleted, stoppedReceiptLog, tryAppendReceipt, windowHeld } from "./progress.js";
import {
  ADMINISTRATOR_REMOVAL_GUIDE,
  independentInventory,
  regionalCallerReport,
  STOPPED_NO_GENESIS_DISCLOSURE,
} from "./read-report.js";
import {
  emptyApprovedRelease,
  preflightReleaseExit,
  type ReleaseExit,
  verifyReleaseBucketEmpty,
} from "./release-exit.js";
import {
  ChangedChild,
  callerFor,
  removeStack,
  StoppedDeletes,
  stoppedEstimateLines,
  stoppedReviews,
  stoppedStackLines,
  stoppedWindows,
  verifyStackChildren,
} from "./remove-stack.js";
import { checkpointRetainedRows, finishDeferredRows, orderedRetainedRows, removeRows } from "./retained-rows.js";
import { auditReviewDeletion } from "./review-removal.js";
import {
  prepareStoppedFoundation,
  retirementConfirmed,
  serialStoppedWindow,
  stoppedReleaseObjects,
  stoppedRemovalScope,
} from "./serial-removal.js";
import { withRemovalSession } from "./session-end.js";
import { emptyReview, journalRows, recordDiscoveredResources, stoppedStackLabels } from "./stopped-exceptions.js";
import { currentProtocolGate, shouldDiscloseNoGenesis } from "./stopped-plan.js";
import {
  applierRemovalBucket,
  gateGenesis,
  ledgerGenesis,
  ResourceOut,
  readKept,
  STOPPED_ORDER,
  stoppedInstallId,
} from "./stopped-read.js";
import { stoppedRetainedOps } from "./stopped-retained.js";
import { targetsJournal, UNINSTALL_STACKS } from "./targets.js";
import { EARLIER_PREVIEW, freezeRemovalWindow, serialBase } from "./window-freeze.js";

export { ecsAwsKeepsLines, type StoppedDeps, type StoppedResult } from "./kept.js";
export { STOPPED_ACTIONS, STOPPED_CALLS } from "./stopped-plan.js";
export { ledgerGenesis, lockOf, STOPPED_ORDER } from "./stopped-read.js";

// `warden uninstall` for an install that stopped before genesis: runs under the administrator's session in reverse
// order of stack creation, using a deploy window for Wardensec-Deploy stacks, stopping at the first failure.

const INSTALL_ID = /^[a-z2-7]{8}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

export type { Kept, KeptReason } from "./kept.js";
export { STOPPED_LEAVES, staysLines } from "./kept.js";

/** Removes an install that stopped before genesis, once the administrator types its install id. */
export async function stoppedUninstall(source: StoppedDeps): Promise<StoppedResult> {
  let d = source;
  const found = new Map<string, Described>();
  for (const stack of STOPPED_ORDER) {
    const aws = callerFor(d, stack);
    if (aws === null) {
      d.print(regionalCallerReport(stack));
      return { state: "unconfirmed", detail: "the Regional caller is unavailable" };
    }
    try {
      const s = await describe(aws, stack, true);
      if (s !== null && s.StackStatus !== "DELETE_COMPLETE") found.set(stack, s);
    } catch {
      d.print([`cloudformation:DescribeStacks could not read ${stack}. Restore that read and run warden uninstall.`]);
      return { state: "unconfirmed", detail: "a stack identity was not read" };
    }
  }
  const installId = stoppedInstallId(found, d.names?.files.read(join(d.names.dir, "install-id"))?.trim());
  const scope = stoppedRemovalScope(d, found, installId);
  if (scope !== null && d.confirmInstall !== undefined && d.confirmInstall !== installId) {
    d.print(["--confirm-install does not match this install's id. Nothing was removed."]);
    return { state: "not_executed" };
  }
  const administrator = async () => [
    ...(await independentInventory(d.aws, scope, true)).lines,
    ADMINISTRATOR_REMOVAL_GUIDE,
  ];
  const gate = found.get(STACK_NAMES.gate) ?? null;
  if (gate && !currentProtocolGate(gate, found, scope)) {
    d.print([EARLIER_PREVIEW]);
    return { state: "unconfirmed", detail: EARLIER_PREVIEW };
  }
  // The gate carries the genesis hash once genesis is signed; from then on the signed uninstall is the way out.
  const postHub = async () => {
    d.print(["The hub is absent.", ...(await administrator()), ORIGINAL_MACHINE, "Nothing was removed."]);
    return { state: "unconfirmed", detail: "the original removal approval is required" } as const;
  };
  if (!found.has(STACK_NAMES.hub) && (params(gate).GenesisHash ?? "") !== "") return postHub();
  if ((params(gate).GenesisHash ?? "") !== "") return { state: "genesis" };
  const own =
    d.releaseChoice === "own"
      ? ownReleaseRefusal(d.release, [params(found.get(RELEASE_STACK) ?? null), params(gate)])
      : null;
  if (own !== null) {
    d.print([own]);
    return { state: "unconfirmed", detail: "the install's own release did not make its stacks" };
  }
  if (d.releaseChoice === "now" && scope !== null)
    d.print([
      recordNow(d.names, scope.install, d.release?.verified.text.release ?? "This release", (d.now ?? Date.now)()),
    ]);
  let refusal: string | null = null;
  let validation: ValidationSnapshot | null | undefined;
  let edgeRemoved = false;
  const identities = new Map<string, string | null>();
  const recordBatch = d.names ? batchRecorder(d.names.files, d.names.dir) : undefined;
  const retainedInput = {
    resumeRemoval: "warden uninstall",
    sleep: d.sleep,
    validation: () => validation,
    edgeGone: async () => edgeRemoved,
    identities,
    recordBatch,
    dnsChanges: d.names ? dnsChangeJournal(d.names.dir, d.names.files) : undefined,
    admin: d.aws,
    signed: signedClientOf({
      credentials: d.credentials,
      ...(d.transport === undefined ? {} : { transport: d.transport }),
    }),
    account: d.account,
    region: d.region,
    partition: d.partition ?? "aws",
    refused: (what: string) => {
      refusal = what;
    },
    notice: (what: string) => d.print([what]),
    ...(d.now === undefined ? {} : { now: d.now }),
  };
  const baseOps = retainedOps(retainedInput);
  const { ops, scheduledKeys } = stoppedRetainedOps(d, retainedInput, baseOps, () => {
    refusal = null;
  });
  const last = () => refusal;
  if (found.size === 0 && d.preview) {
    d.print(["No signed install was found for a removal preview."]);
    return { state: "unconfirmed", detail: "no signed install" };
  }
  if (found.size === 0) {
    try {
      const left = await finishLeftovers(d, ops, last, identities, scheduledKeys, (snapshot) => {
        validation = snapshot;
        edgeRemoved = true;
      });
      if (left !== null) return left;
    } catch {
      d.print(["Leftover removal could not complete. Run `warden uninstall` again: it continues from what is left."]);
      return {
        state: "stopped",
        removed: [],
        at: "",
        detail: "leftover removal could not complete",
        left: [],
        kept: [],
        retained: [],
      };
    }
    d.print([`No Warden stack of an install is in ${d.region}. Nothing to remove.`, ...stoppedLeaves(false, true)]);
    return { state: "nothing" };
  }
  // The gate's GenesisHash is set only after genesis is signed; the ledger holds it from the signature on.
  let ledger = await ledgerGenesis(d.fold);
  // On an early install the installer session or authority fold may be unavailable. The install service
  // independently checks the first signature using its own role.
  if (typeof ledger === "object" && found.has(STACK_NAMES.hub)) {
    const asked = await gateGenesis(d.gateStatus);
    ledger = asked === "none" || asked === "genesis" ? asked : { unread: `${ledger.unread}; ${asked.unread}` };
  }
  if (ledger === "genesis") return { state: "genesis" };
  if (d.preview) {
    d.print(["A signed install could not be verified. Run warden uninstall to review stopped removal."]);
    return { state: "unconfirmed", detail: "no verified signed install" };
  }
  // A rerun helps only when the install service did not answer; where a local check failed, name that cause instead of
  // blaming the install service, and where the stacks themselves leave the question unanswerable, say what to review.
  const unconfirmed = async (detail: string, remedy: readonly string[]): Promise<StoppedResult> => {
    const sentence = detail.endsWith(".") ? detail : `${detail}.`;
    d.print([
      `Stopped-install removal could not proceed: ${sentence} No stack deletion was started by this attempt.`,
      ...remedy,
      ...(await administrator()),
    ]);
    return { state: "unconfirmed", detail };
  };
  const AGAIN = ["When the install service can answer again, run `warden uninstall` to recheck the install."];
  const localRetry = (cause: string): string[] => [
    `Once the cause is resolved (${cause.replace(/\.$/, "")}), run \`warden uninstall\` to recheck the install.`,
  ];
  const { named, stuck } = stoppedStackLabels(d.region);
  if (ledger !== "none" && found.has(STACK_NAMES.hub)) {
    // Without the gate stack there is no install service to ask, so the ledger can never be read from here.
    const detail = `${STACK_NAMES.hub} is in ${d.region}, and its ledger was not read (${ledger.unread})`;
    return gate === null
      ? unconfirmed(detail, stuck([...found.keys()].filter((s) => s !== STACK_NAMES.hub)))
      : unconfirmed(detail, AGAIN);
  }
  // Act stacks are removed before the gate, so a re-run never meets them without it.
  const acts = [...found.keys()].filter(
    (s) => RETIRE_STACK_ORDER.includes(s) && found.get(s)?.StackStatus !== "REVIEW_IN_PROGRESS",
  );
  if (gate === null && acts.length > 0) {
    return unconfirmed(
      `${STACK_NAMES.gate} is not in ${d.region}, yet ${acts.map(named).join(", ")} ${acts.length === 1 ? "is" : "are"}`,
      stuck(acts),
    );
  }
  const { leftGlobal, reviewShells, unownedShells, left, shellNotes, checkReviewRecord } = stoppedReviews(
    d,
    scope,
    found,
    identities,
    named,
  );
  if (scope) {
    for (const [name, row] of found) {
      const fault = await checkReviewRecord(name, row, scope);
      if (fault !== null) return unconfirmed(fault, localRetry(fault));
    }
  }
  const foreign: string[] = [];
  const foreignNamed: string[] = [];
  for (const [stack, s] of found) {
    const id = installOf(s);
    const shell = reviewShells.has(s.StackId ?? "") || s.StackStatus === "REVIEW_IN_PROGRESS";
    if (shell ? !reviewShells.has(s.StackId ?? "") : installId === undefined || id === undefined || id !== installId) {
      foreign.push(stack);
      foreignNamed.push(id !== undefined && INSTALL_ID.test(id) ? `${named(stack)} (install ${id})` : named(stack));
      found.delete(stack);
    }
  }
  if (scope === null || installId === undefined || found.size === 0) {
    d.print([
      `The Warden stacks in ${d.region} (${foreignNamed.join(", ")}) name no install id this can confirm. Nothing was changed.`,
      ...leftGlobal(foreign),
      ...shellNotes,
    ]);
    return shellNotes.length ? { state: "unconfirmed", detail: shellNotes[0] ?? "" } : { state: "nothing" };
  }
  // Regional audit stacks live in the Regions the hub's RegionalAuditRegions parameter names; absent ones are stopped.
  const auditNames = memberAuditNames(params(found.get(STACK_NAMES.hub) ?? null).RegionalAuditRegions);
  const auditFound = new Map<string, Described>();
  for (const stack of auditNames) {
    const where = removalRegion(stack, d.region);
    const aws = callerFor(d, stack);
    if (aws === null) {
      const detail = `${stack} in ${where}: the Regional caller is unavailable`;
      return unconfirmed(detail, localRetry(detail));
    }
    try {
      const s = await describe(aws, stack, true);
      if (s === null || s.StackStatus === "DELETE_COMPLETE") continue;
      const reviewFault = await checkReviewRecord(stack, s, scope);
      if (reviewFault !== null) return unconfirmed(reviewFault, localRetry(reviewFault));
      const id = installOf(s);
      if (unownedShells.has(stack) || (!reviewShells.has(s.StackId ?? "") && (id === undefined || id !== installId))) {
        foreign.push(stack);
        foreignNamed.push(id !== undefined && INSTALL_ID.test(id) ? `${named(stack)} (install ${id})` : named(stack));
      } else {
        auditFound.set(stack, s);
      }
    } catch {
      const detail = `${stack} in ${where}: its exact identity was not read`;
      return unconfirmed(detail, localRetry(detail));
    }
  }
  if (auditFound.size > 0) {
    const ordered = [...auditFound, ...found];
    found.clear();
    for (const [k, v] of ordered) found.set(k, v);
  }
  const emptyCreate = (s: Described) => s.StackStatus === "ROLLBACK_COMPLETE" || reviewShells.has(s.StackId ?? "");
  const journal = d.names === undefined ? null : targetsJournal(d.names.files, d.names.dir, scope, "stopped");
  const certJournal = d.names === undefined ? null : certificatesJournal(d.names.files, d.names.dir, scope);
  let journaledCerts: CertificateJournalEntry[] = [];
  let pendingEdgeId: string | null = null;
  let unreadableEdgeCert: { id: string; why: string } | null = null;
  let previous: ReturnType<ReturnType<typeof stoppedApproval>["read"]> = null;
  let priorTargets: RemovalTargets | null = null;
  const earlierStacks: string[] = [];
  let priorApproval = false;
  let gateRemovalStarted = false;
  const deleting = new Map<string, string>();
  const hasAuthority = async (mayResume: boolean) => {
    const prefix = `wardensec-authority-${d.account}-${scope.install}-g`;
    const listed = await callAllListed(
      d.aws,
      "s3",
      "ListBuckets",
      { Prefix: prefix, MaxBuckets: 1000 },
      z.object({ Buckets: z.array(z.object({ Name: z.string() })) }),
      "Buckets",
      { region: d.region },
    );
    const authorities = listed.Buckets.filter(({ Name }) => Name.startsWith(prefix));
    if (!mayResume) return authorities.length !== 0;
    const expected = previous?.locked?.authority;
    if (expected && !authorities.some(({ Name }) => Name === expected))
      throw new ChangedChild(`The approved signed-records bucket ${expected} could not be found.`);
    const page = z.object({
      Versions: z.array(z.object({ Key: z.string() })).optional(),
      DeleteMarkers: z.array(z.object({ Key: z.string() })).optional(),
      IsTruncated: z.boolean(),
    });
    for (const { Name } of authorities) {
      if (!/^\d{2}$/.test(Name.slice(prefix.length))) throw new Error("invalid signed-records bucket name");
      const key = recordKey(0);
      const positions = await callAllPages(
        d.aws,
        "s3",
        "ListObjectVersions",
        { Bucket: Name, Prefix: key, ExpectedBucketOwner: d.account },
        page,
        { region: d.region, maxPages: 20 },
      );
      if (
        positions.some(
          (position) =>
            position.Versions?.some((v) => v.Key === key) || position.DeleteMarkers?.some((v) => v.Key === key),
        )
      )
        return true;
    }
    if (authorities.some(({ Name }) => Name !== expected))
      throw new ChangedChild("A signed-records bucket is present outside the approved retained storage.");
    return false;
  };
  try {
    if (journal === null || certJournal === null) throw new Error("missing journal");
    journaledCerts = certJournal.read();
    const prior = journal.read();
    priorTargets = prior;
    if (
      prior === null &&
      !gate &&
      [...found.values()].some((s) => !emptyCreate(s)) &&
      ![found.get(STACK_NAMES.base), found.get(RELEASE_STACK), found.get(RELEASE_FOUNDATION_STACK)].some(
        (s) => s && ["1", "3"].includes(outputs(s).DeployWindowProtocol ?? ""),
      )
    ) {
      d.print([EARLIER_PREVIEW]);
      return { state: "unconfirmed", detail: EARLIER_PREVIEW };
    }
    if (prior === null && gate === null && !found.has(STACK_NAMES.hub) && (await hasAuthority(false))) return postHub();
    if (prior !== null) {
      priorApproval = true;
      if (!d.names) throw new Error("missing approval");
      const approval = stoppedApproval(d.names.files, d.names.dir, scope, prior);
      if (approval.currentProtocol() === false) {
        d.print([EARLIER_PREVIEW]);
        return { state: "unconfirmed", detail: EARLIER_PREVIEW };
      }
      previous = approval.read();
      if (!previous) throw new Error("missing stopped removal approval");
      left.restore(previous.leftInPlace ?? [], approval.lateLeft());
      for (const [key, id] of previous.identities) identities.set(key, id);
      for (const [name, id] of Object.entries(prior)) {
        if (id === null || found.has(name)) continue;
        const reviewFault = identities.has(`review-shell:${id}`) ? journal.reviewFault(name, id) : null;
        if (reviewFault !== null) return unconfirmed(reviewFault, localRetry(reviewFault));
        if (journal.completed(name, id)) {
          earlierStacks.push(name);
          continue;
        }
        const aws = callerFor(d, name);
        if (
          aws === null ||
          (await readRemovalStack(aws, scope, name, id, identities.has(`review-shell:${id}`)))?.StackStatus !==
            "DELETE_COMPLETE"
        )
          throw new Error(`the approved stack's removal is not proved: ${id}`);
        const token = journal.activeAttempt(name, id);
        const normalDone = await removalCompleted(aws, scope, name, id, token);
        if (normalDone && identities.has(`review-shell:${id}`)) {
          const fault = await auditReviewDeletion(aws, scope, name, id, token, d.sleep, d.recoveringSession);
          if (fault !== null) {
            journal.recordReviewAudit(name, id, fault);
            return unconfirmed(fault.detail, localRetry(fault.detail));
          }
        }
        if (normalDone && !(name === STACK_NAMES.edge && journaledCerts.some((c) => c.stackId === id))) {
          journal.record(name, id);
          earlierStacks.push(name);
          continue;
        }
        if (
          name === STACK_NAMES.edge &&
          (normalDone ||
            (await removalCompleted(aws, scope, name, id, retainCertificateRemovalToken(id, scope.install))))
        ) {
          if (!journaledCerts.some((c) => c.stackId === id)) {
            const edgeEvidence = previous.stacks[STACK_NAMES.edge];
            const certRead = edgeEvidence
              ? await readEdgeCertificate(aws, scope, id, edgeEvidence)
              : { ok: false as const, why: "the approved stack resources could not be read" };
            if (certRead.ok) {
              certJournal.markPending(certRead.arn, id);
              journaledCerts = certJournal.read();
              pendingEdgeId = id;
            } else {
              unreadableEdgeCert = { id, why: certRead.why };
            }
          } else {
            pendingEdgeId = id;
          }
          continue;
        }
        throw new Error(`the approved stack's removal is not proved: ${id}`);
      }
    }
    for (const [name, stack] of found) {
      if (
        !removalArn(stack.StackId, name, scope) ||
        (!reviewShells.has(stack.StackId) &&
          !removalOwned(
            scope,
            (stack.Parameters ?? []).filter((p) => p.ParameterKey === "InstallId").map((p) => p.ParameterValue ?? ""),
            (stack.Tags ?? []).filter((t) => t.Key === "wardensec:install").map((t) => t.Value ?? ""),
          )) ||
        (prior !== null && prior[name] !== stack.StackId)
      )
        throw new Error(`unproved or replaced stack ${name}`);
      if (stack.StackStatus === "DELETE_IN_PROGRESS") {
        const caller = callerFor(d, name);
        if (prior === null || !caller) throw new Error(`unproved deletion of ${name}`);
        const id = stack.StackId;
        const proved = (token: string) =>
          stackEventAttributed(caller, scope, name, id, token, "DELETE_IN_PROGRESS", undefined, undefined, {
            latest: true,
          });
        let token = journal.activeAttempt(name, id);
        if (!(await proved(token))) {
          token = retainCertificateRemovalToken(id, scope.install);
          if (name !== STACK_NAMES.edge || !(await proved(token))) throw new Error(`unproved deletion of ${name}`);
        }
        deleting.set(name, token);
      }
    }
    gateRemovalStarted = earlierStacks.includes(STACK_NAMES.gate) || deleting.has(STACK_NAMES.gate);
    if (prior !== null && gate?.StackStatus === "DELETE_FAILED" && gate.StackId)
      gateRemovalStarted = await stackEventAttributed(
        d.aws,
        scope,
        STACK_NAMES.gate,
        gate.StackId,
        journal.activeAttempt(STACK_NAMES.gate, gate.StackId),
        "DELETE_FAILED",
      );
    if (gateRemovalStarted && (await hasAuthority(true))) return { state: "genesis" };
  } catch (error) {
    if (error instanceof AwsCallError) d.print([`${error.service}:${error.action} answered ${error.code}.`]);
    if (error instanceof ChangedChild)
      return unconfirmed(error.message, ["Verify the original bucket before running warden uninstall."]);
    return unconfirmed("the exact stack identities or first signature could not be verified", stuck([...found.keys()]));
  }
  if (unreadableEdgeCert !== null) {
    const detail = `the retained Certificate of ${STACK_NAMES.edge} could not be read (${unreadableEdgeCert.why})`;
    const keptCerts = new Map<string, KeptCertificate>([
      [`${STACK_NAMES.edge}/Certificate`, { why: unreadableEdgeCert.why, unknownArn: scope.region }],
    ]);
    const left = [STACK_NAMES.edge, ...found.keys(), `${STACK_NAMES.edge}/Certificate`];
    d.print([
      `${STACK_NAMES.edge} was not removed: ${detail}`,
      ...keptCertificateLines(keptCerts),
      `Removed: no stacks or retained resources. Still there: ${left.join(", ")}.`,
      "Run `warden uninstall` again: it continues from what is left.",
    ]);
    return { state: "stopped", removed: [], at: STACK_NAMES.edge, detail, left, kept: [], retained: [] };
  }
  const store = deleting.has(RELEASE_STACK) ? null : (found.get(RELEASE_STACK) ?? null);
  // A rolled-back create or an owned empty review record still needs deletion, but has no bucket to drain.
  const foundationStack = found.get(RELEASE_FOUNDATION_STACK);
  const foundation = foundationStack && !emptyCreate(foundationStack) ? foundationStack : undefined;
  const ecs =
    found.has(STACK_NAMES.runtime) ||
    params(gate).Hosting === "ecs" ||
    params(found.get(STACK_NAMES.base) ?? null).Hosting === "ecs";

  const hubFound = found.has(STACK_NAMES.hub);
  const decoys = stoppedDecoyGuard(d, scope, found.get(STACK_NAMES.hub), deleting.has(STACK_NAMES.hub));
  const decoysHeld = await decoys.refusal(unconfirmed);
  if (decoysHeld) return decoysHeld;
  const failedRelease =
    store !== null &&
    ["ROLLBACK_FAILED", "DELETE_FAILED"].includes(store.StackStatus ?? "") &&
    params(store).Retiring !== "yes";
  const expectedBucket = `wardensec-release-${scope.account}-${scope.install}`;
  const bucket = (outputs(foundation ?? store).ReleaseBucketName ?? (failedRelease ? expectedBucket : "")).trim();
  const releaseDeleteRetry =
    priorApproval && store?.StackStatus === "DELETE_FAILED" && params(store).Retiring === "yes";
  if (
    failedRelease ||
    releaseDeleteRetry ||
    deleting.has(RELEASE_STACK) ||
    store?.StackStatus === "UPDATE_ROLLBACK_FAILED"
  ) {
    if (found.get(RELEASE_STACK)?.RoleARN !== deployRoleArn(scope))
      return unconfirmed("the release stack does not use the exact Wardensec-Deploy role", stuck([RELEASE_STACK]));
  }
  let exit: ReleaseExit | null = null;
  const releaseEvidence: string[] = [];
  const { releaseObjects, verifyStore, protectedImageMessage, retainAbsentReleaseChildren } = stoppedReleaseObjects(
    d,
    scope,
    ops,
    bucket,
    {
      bucketOnly: !!foundation && !store,
      allowAbsent: releaseDeleteRetry || failedRelease,
    },
  );
  const checkFailedRepositories = async () => {
    for (const { kind, name } of releaseObjects.slice(1)) {
      if ((await ops.liveIdentity(kind, name, d.region, installId)) === "absent") continue;
      const pages = await callAllPages(
        d.aws,
        "ecr",
        "ListImages",
        { registryId: scope.account, repositoryName: name },
        z.object({ imageIds: z.array(z.object({ imageDigest: z.string() })) }),
        { region: scope.region, maxPages: 20 },
      );
      if (pages.some((page) => page.imageIds.length > 0)) return false;
    }
    return true;
  };
  if (store !== null && !emptyCreate(store)) {
    try {
      if (failedRelease && bucket !== expectedBucket) throw new Error("The release bucket name changed.");
      const members =
        failedRelease && store.StackId
          ? (await removalResources(d.aws, scope, store.StackId)).StackResourceSummaries
          : null;
      if (failedRelease && !members) throw new Error("The failed release stack's resources could not be read.");
      for (const obj of releaseObjects) {
        if (failedRelease && !(foundation && obj.logical === "ReleaseBucket")) {
          const bound = members?.filter((item) => item.LogicalResourceId === obj.logical) ?? [];
          if (
            bound.length > 1 ||
            bound.some(
              (item) =>
                item.PhysicalResourceId && (item.PhysicalResourceId !== obj.name || item.ResourceType !== obj.kind),
            )
          )
            throw new Error(`${obj.name}: its stack could not verify the physical identity`);
          if (!priorApproval) await ops.approveIdentity(obj.kind, obj.name, d.region, installId);
          const identity = await ops.liveIdentity(obj.kind, obj.name, d.region, installId);
          if (identity !== "absent") {
            if (identity !== null || bound[0]?.PhysicalResourceId !== obj.name)
              throw new Error(`${obj.name}: its stack or install tag could not verify its identity`);
            releaseEvidence.push(`  ${obj.logical}: ${obj.name}`);
          }
          continue;
        }
        const owner = obj.logical === "ReleaseBucket" && foundation ? foundation.StackId : store.StackId;
        const live = await d.aws.call(
          "cloudformation",
          "DescribeStackResource",
          { StackName: owner, LogicalResourceId: obj.logical },
          ResourceOut,
        );
        const info = live.StackResourceDetail;
        if (
          info?.StackId !== owner ||
          info?.LogicalResourceId !== obj.logical ||
          info.PhysicalResourceId !== obj.name ||
          info.ResourceType !== obj.kind
        )
          throw new Error(`${obj.name}: its stack could not verify the physical identity`);
        const identity = priorApproval ? undefined : await ops.approveIdentity(obj.kind, obj.name, d.region, installId);
        if (identity !== undefined) releaseEvidence.push(`  ${obj.logical}: ${identity}`);
      }
      await verifyStore();
      if (failedRelease && !(await checkFailedRepositories())) {
        d.print([protectedImageMessage]);
        return { state: "unconfirmed", detail: protectedImageMessage };
      }
      if (releaseDeleteRetry && !foundation) await verifyReleaseBucketEmpty(d.aws, scope, bucket);
      else if (!failedRelease || (await ops.liveIdentity("AWS::S3::Bucket", bucket, d.region, installId)) !== "absent")
        exit = await preflightReleaseExit(d.aws, scope, bucket);
      if (previous && exit && !foundation) {
        const allowed = new Set(previous.versions);
        const awaitingFreeze = previous.freeze_release && !previous.frozen_version;
        if (
          exit.versions.some((v) => !allowed.has(versionProof(v)) && !(awaitingFreeze && v.Key === WINDOW_JOURNAL_KEY))
        )
          throw new Error("the release store gained versions after approval");
      }
    } catch (e) {
      d.print([e instanceof Error ? e.message : "the release exit inventory could not be read"]);
      const detail = "release-store exit eligibility was not established";
      return unconfirmed(detail, localRetry(detail));
    }
  }
  if (foundation && !exit) {
    if (bucket !== expectedBucket || !foundation.StackId || foundation.RoleARN !== undefined)
      return unconfirmed(
        "the approved administrator-owned release foundation could not be verified",
        stuck([RELEASE_FOUNDATION_STACK]),
      );
    try {
      exit = await preflightReleaseExit(d.aws, scope, bucket);
    } catch {
      const detail = "release foundation exit eligibility was not established";
      return unconfirmed(detail, localRetry(detail));
    }
  }
  // Read while the stacks stand: a deleted stack cannot list what it kept.
  const read = await readKept(d, found, hubFound || previous?.stacks[STACK_NAMES.hub] !== undefined);
  if (hubFound && !found.has(STACK_NAMES.edge)) {
    const name = edgeLogBucketName(scope.account, installId);
    const owner = await bucketOwner(d, name, installId);
    if (owner === "ours")
      read.kept.push({ name, stack: STACK_NAMES.edge, kind: "AWS::S3::Bucket", reason: "access_logs" });
    else if (owner === "unread") read.unread.push(name);
  }
  const { unread } = read;
  if (unread.length > 0) {
    d.print(unread);
    const detail = "the exact retained resources could not be read";
    return unconfirmed(detail, localRetry(detail));
  }
  const stackProofs = previous?.stacks ?? {};
  if (!previous) {
    for (const [name, stack] of found) {
      try {
        const caller = callerFor(d, name);
        if (!caller || !stack.StackId) throw new Error();
        const proof = await readStackEvidence(caller, scope, name, stack.StackId);
        if (reviewShells.has(stack.StackId) && Object.keys(proof.members).length !== 0)
          throw new Error("the review record contains resources");
        stackProofs[name] = proof;
      } catch {
        const detail = `the stack resources of ${name} could not be verified`;
        return unconfirmed(detail, localRetry(detail));
      }
    }
  }
  const hubStack = found.get(STACK_NAMES.hub) ?? null;
  const generation = params(hubStack).AuthorityGeneration;
  const stateRetentionDays = Number(params(hubStack).StateRetentionDays);
  let locked: LockedStorage | undefined = previous?.locked;
  if (generation !== undefined && !previous && hubStack?.StackStatus !== "ROLLBACK_COMPLETE") {
    const authority = `wardensec-authority-${scope.account}-${scope.install}-g${generation}`;
    const state = `wardensec-state-${scope.account}-${scope.install}`;
    if (
      !/^\d{2}$/.test(generation) ||
      !Number.isSafeInteger(stateRetentionDays) ||
      stateRetentionDays < 1 ||
      outputs(hubStack).AuthorityBucketName !== authority ||
      outputs(hubStack).StateBucketName !== state ||
      ![authority, state].every((name) =>
        read.kept.some((r) => r.stack === STACK_NAMES.hub && r.name === name && r.kind === "AWS::S3::Bucket"),
      )
    )
      return unconfirmed("the hub's locked storage could not be verified", AGAIN);
    locked = { authority, state };
    const key = read.kept.find((row) => row.kind === "AWS::KMS::Key" && row.reason === "ledger_key");
    const alias = read.kept.find((row) => row.kind === "AWS::KMS::Alias" && row.reason === "ledger_key");
    if (key || alias) {
      try {
        if (!key || !alias || alias.name !== `alias/wardensec-ledger-${scope.install}`)
          throw new Error("The ledger key and alias do not pair.");
        const exact = await retainedIdentity(retainedInput, key.kind, key.name, d.region, scope.install);
        if (!exact || (await ops.approveIdentity(alias.kind, alias.name, d.region, scope.install)) !== exact)
          throw new Error("The ledger key and alias identities do not match.");
        identities.set(`stopped-ledger-key:${key.name}`, exact);
        locked = { ...locked, ledger: { key: key.name, alias: alias.name } };
      } catch (error) {
        if (error instanceof AwsCallError) d.print([`${error.service}:${error.action} answered ${error.code}.`]);
        return unconfirmed("the locked records' ledger key or alias could not be verified", AGAIN);
      }
    }
  }
  const {
    rows,
    blocked,
    unrecordable,
    legacyUnrecordable,
    kept: journalKept,
    removable: journalRemovable,
    left: unsupported,
  } = journalRows(
    read,
    scope,
    previous?.names,
    (name) => found.get(name)?.StackId ?? priorTargets?.[name] ?? undefined,
  );
  const lateFault = recordDiscoveredResources(d, left, unsupported, scope, priorTargets, previous);
  if (lateFault) return unconfirmed(lateFault, localRetry(lateFault));
  const conflicting = read.protect.find((row) => blocked.has(JSON.stringify([row.stack, row.logical])));
  if (conflicting) {
    const detail = `${named(conflicting.stack)} ${conflicting.logical}: deletion protection must be verified before removing the stack`;
    return unconfirmed(detail, localRetry(detail));
  }
  const here = new Set(rows.map(nameIdentity));
  read.kept.splice(0, read.kept.length, ...journalKept);
  read.removable.splice(0, read.removable.length, ...journalRemovable);
  const resources = [...read.protect, ...read.removable].map(resourceProof);
  if (previous && resources.some((id) => !previous?.resources.includes(id))) {
    const detail = "a stack resource changed after the approved removal";
    return unconfirmed(detail, localRetry(detail));
  }

  const earlier: { pending: Removable[]; kept: Kept[]; left: string[]; reconciled: Removable[] } = {
    pending: [],
    kept: [],
    left: [],
    reconciled: [],
  };
  const fileNote: string[] = [];
  let priorNames: ReturnType<typeof readNames> | undefined;
  if (d.names !== undefined) {
    try {
      const { dir, files } = d.names;
      priorNames = await retryRemovalIo(d.sleep, () =>
        readNames(files, dir, installId, {
          account: d.account,
          region: d.region,
          stopped: true,
        }),
      );
    } catch (cause) {
      const detail = journalReadFault(cause);
      return unconfirmed(detail, ["Restore access to the journal and run `warden uninstall`."]);
    }
    const prior = priorNames;
    if (prior.state === "ignored") {
      fileNote.push(
        `The names file for install ${installId} is ignored: ${prior.why}. Nothing was removed because of it.`,
      );
    } else if (prior.state === "read") {
      if (!previous || prior.record.rows.some((row) => !previous.names.includes(nameProof(row)))) {
        const detail = "the names do not match the original removal approval";
        return unconfirmed(detail, localRetry(detail));
      }
      if (
        prior.record.rows.some(
          (row) => row.verb === "remove" && (row.source ? unrecordable : legacyUnrecordable).has(nameIdentity(row)),
        )
      ) {
        const detail = "a retained resource excluded from removal was recorded for deletion by the earlier approval";
        return unconfirmed(detail, localRetry(detail));
      }
      Object.assign(
        earlier,
        await verifyRows(d, prior.record, here, ops, identities, previous.resources, scheduledKeys),
      );
    }
  }
  const kept = [...read.kept, ...earlier.kept];
  // "No AWS resources to keep" is never said above a certificate line.
  const staysWith = (lines: string[], rows: Kept[] = kept, said?: NonNullable<typeof locked>["ledger"]): string[] =>
    rows.length === 0 && (lines.length > 0 || left.entries.size > 0)
      ? lines
      : [...staysLines(rows, unread, d, said), ...lines];
  const evidence: string[] = [];
  if (!priorApproval) {
    for (const row of read.removable) {
      try {
        if (row.kind === "AWS::KMS::Key" && row.logical === "LedgerKey") {
          const key = await retainedIdentity(retainedInput, row.kind, row.name, d.region, installId);
          if (key === null) throw new Error("The ledger key could not be verified.");
          identities.set(`stopped-ledger-key:${row.name}`, key);
        }
        const identity = await ops.approveIdentity(row.kind, row.name, d.region, installId);
        if (identity !== undefined) evidence.push(`  ${row.logical}: ${identity}`);
        if (
          row.kind === "AWS::S3::Bucket" &&
          applierRemovalBucket(d, row.name, installId) &&
          identity !== "already absent"
        )
          evidence.push(`  ${row.name}: remove the bucket and its policy using the administrator who holds custody.`);
      } catch (error) {
        if (error instanceof AwsCallError) d.print([`${error.service}:${error.action} answered ${error.code}.`]);
        const detail = `the approved identities for ${row.logical} could not be read`;
        return unconfirmed(detail, localRetry(detail));
      }
    }
  }
  const dnsTargets =
    journal?.read() ?? Object.fromEntries([...found].map(([name, stack]) => [name, stack.StackId ?? null]));
  validation =
    !dnsTargets[STACK_NAMES.edge] && !previous?.validation
      ? undefined
      : previous
        ? (previous.validation ?? null)
        : await readValidationRecords(d.aws, scope, dnsTargets).catch(() => null);
  edgeRemoved = earlierStacks.includes(STACK_NAMES.edge) || pendingEdgeId !== null;
  const planCerts = [...new Set([...journaledCerts.map((c) => c.arn), ...read.strandedCertificates])];
  let kubeWriters: readonly string[] = previous?.kubeWriters ?? [];
  const cluster =
    params(gate).ClusterName ||
    params(found.get(STACK_NAMES.hub) ?? null).ClusterName ||
    params(found.get(STACK_NAMES.cluster) ?? null).ClusterName;
  const bootstrap = params(gate).BootstrapObjectUIDs;
  const kubeApproval =
    !ecs && cluster && previous && d.names && priorTargets
      ? stoppedApproval(d.names.files, d.names.dir, scope, priorTargets)
      : null;
  let additionalKube: readonly string[] = [];
  let liveKube: readonly string[] = kubeWriters;
  const clusterCleanup = Boolean(cluster) && !ecs && (Boolean(bootstrap) || hubFound || kubeWriters.length > 0);
  const plannedNames = withAuditStacks(
    UNINSTALL_STACKS,
    Object.fromEntries([...auditNames, ...Object.keys(priorTargets ?? {})].map((name) => [name, null])),
  );
  const freeze = async (preview?: (writers: readonly string[]) => void) => {
    const targets = Object.fromEntries(
      plannedNames
        .filter((name) => !foreign.includes(name) || unownedShells.has(name))
        .map((name) => [name, found.get(name)?.StackId ?? null]),
    );
    const runtime = deleting.has(STACK_NAMES.runtime) ? null : targets[STACK_NAMES.runtime];
    if (
      preview &&
      !runtime &&
      cluster &&
      d.verifyFrozenCluster &&
      !ecs &&
      (clusterCleanup || found.has(STACK_NAMES.cluster))
    ) {
      await d.verifyFrozenCluster(cluster, scope, {
        deadline: (d.now ?? Date.now)(),
        bootstrap,
        preview: (rows) => {
          liveKube = rows;
          if (kubeApproval) {
            const approved = new Set(kubeWriters);
            for (const id of rows) if (!approved.has(id) && kubeApproval.approvedKubeObject(id)) approved.add(id);
            kubeWriters = [...approved];
            additionalKube = rows.filter((id) => !approved.has(id));
            liveKube = rows.filter((id) => approved.has(id));
          } else kubeWriters = rows;
        },
      });
    }
    const tasks: string[] = [];
    if (preview && runtime) {
      const result = await stopInstallTasks(
        { admin: d.aws, credentials: d.credentials, transport: d.transport, now: d.now ?? Date.now, sleep: d.sleep },
        scope,
        runtime,
        (d.now ?? Date.now)(),
        (writers) => tasks.push(...writers),
      );
      if (typeof result === "object") throw new AwsWriterUnverified(runtime);
    }
    await freezeAwsWriters(
      {
        admin: d.aws,
        credentials: d.credentials,
        transport: d.transport,
        beforeWrite: () => undefined,
        ...(d.names ? { writerFence: writerFence(d.names.files, d.names.dir, scope, () => "stopped") } : {}),
        now: d.now ?? Date.now,
        sleep: d.sleep,
        report: (line) => d.print([line]),
      },
      scope,
      targets,
      { stacks: stackProofs },
      async (deadline, controls) => {
        if (runtime) {
          if (
            typeof (await freezeEcsServices(controls, scope, runtime, deadline)) === "object" ||
            typeof (await stopInstallTasks(controls, scope, runtime, deadline, undefined, true)) === "object"
          )
            throw new AwsWriterUnverified(runtime);
        } else if (cluster) {
          if (!d.verifyFrozenCluster) throw new AwsWriterUnverified(cluster);
          await d.verifyFrozenCluster(cluster, scope, {
            deadline,
            beforeWrite: controls.beforeWrite,
            expected: kubeWriters,
            bootstrap,
          });
        }
      },
      runtime
        ? async (controls) => {
            const stopped = await stopScannerSchedule(controls, scope, runtime);
            if (typeof stopped === "object") throw new AwsWriterUnverified("the ECS scan schedule");
          }
        : undefined,
      {
        caller(name) {
          const caller = callerFor(d, name);
          if (!caller) throw new AwsWriterUnverified(name);
          return caller;
        },
        async stack(name, id) {
          const caller = callerFor(d, name);
          const approved = found.get(name);
          if (!caller) throw new AwsWriterUnverified(name);
          const live = await describe(caller, (id ?? name) as BootstrapStack, true).catch((cause: unknown) => {
            if (!memberAuditRegion(name)) throw cause;
            throw new AwsWriterUnverified(
              name,
              `cloudformation:DescribeStacks on ${named(name)} answered ${codeOf(cause)}`,
            );
          });
          if (!approved && (!live || live.StackStatus === "DELETE_COMPLETE")) return null;
          const unownedId = unownedShells.get(name);
          if (!approved && unownedId) {
            if (live?.StackId !== unownedId || live.StackStatus !== "REVIEW_IN_PROGRESS")
              throw new AwsWriterUnverified(name, `${named(name)}: the unowned empty stack record changed.`);
            const fault = await emptyReview(d.sleep, caller, unownedId, scope, named(name));
            if (fault !== null) throw new AwsWriterUnverified(name, fault);
            return null;
          }
          if (
            !approved ||
            !live ||
            live.StackId !== approved.StackId ||
            !removalArn(live.StackId, name, scope) ||
            (!reviewShells.has(live.StackId) && installOf(live) !== scope.install) ||
            (reviewShells.has(live.StackId) &&
              approved.StackStatus === "REVIEW_IN_PROGRESS" &&
              live.StackStatus !== approved.StackStatus) ||
            live.RoleARN !== approved.RoleARN
          )
            throw new AwsWriterUnverified(name);
          return { StackId: live.StackId, StackStatus: live.StackStatus, Parameters: live.Parameters };
        },
      },
      async (name, _id, status) => status === "DELETE_IN_PROGRESS" && deleting.has(name),
      false,
      preview
        ? { preview: (writers) => preview([...writers, ...tasks]) }
        : { waitForDrain: true, fenceTargets: journal?.read() ?? targets },
    );
  };
  let writers: readonly string[] = [];
  try {
    await freeze((rows) => {
      writers = [
        ...rows,
        ...[...liveKube, ...additionalKube]
          .filter((writer) => /^(?:Deployment|CronJob)\//.test(writer))
          .map((writer) => writer.split(" ")[0] ?? writer),
      ];
    });
  } catch (error) {
    const detail = error instanceof AwsWriterUnverified ? error.message : "the writers could not be read";
    return unconfirmed(
      detail,
      error instanceof AwsWriterUnverified && memberAuditRegion(error.writer) ? localRetry(detail) : AGAIN,
    );
  }
  const leaves = stoppedLeaves(kubeWriters.length > 0, ecs);
  const recoverySession = found.has(STACK_NAMES.base) && found.has(RELEASE_STACK) ? d.recoveringSession : undefined;
  const windows = stoppedWindows(found, scope, reviewShells, deleting, read.protect);
  const serialRelease = !!foundation && scope.deployRoleSuffix === "V2";
  // Count the release window at its one close, after Retiring. The execution loop
  // still uses the observed parameters and must prove the update before deleting.
  const estimate = serialRelease
    ? windows.map((step) =>
        step.stack === RELEASE_STACK
          ? {
              ...step,
              described: { ...step.described, Parameters: [{ ParameterKey: "Retiring", ParameterValue: "yes" }] },
            }
          : step,
      )
    : windows;
  const shownAt = (d.now ?? Date.now)();
  const said = priorApproval ? undefined : locked?.ledger;
  d.print([
    ...fileNote,
    ...(exit?.versions.some((v) => v.Key.startsWith(CREATE_RECEIPTS_PREFIX))
      ? [
          `After writers stop, the install service (Wardensec-Gate-Retire) removes the approved ${CREATE_RECEIPTS_PREFIX} versions by digest. Warden checks they are gone before the administrator empties the remaining versions.`,
        ]
      : []),
    ...shellNotes,
    ...(left.entries.size ? ["Will be left in place", ...left.lines(scope)] : []),
    ...(liveKube.length > 0
      ? ["Kubernetes objects to remove", ...liveKube.map((object) => `  ${object.split(" ")[0] ?? object}`)]
      : []),
    ...(additionalKube.length
      ? [
          "Kubernetes objects to remove that the earlier approval did not list",
          ...additionalKube.map((row) => `  ${row.split(" ")[0] ?? row}`),
        ]
      : []),
    ...(writers.length === 0
      ? []
      : ["Writers to pause before stack deletion", ...writers.map((writer) => `  ${writer}`)]),
    ...(await removalDelegationNotice(d.aws, scope, dnsTargets, (d.now ?? Date.now)(), (zone, ttl) => {
      recordBatch?.resetDelegationWithdrawal?.(scope.install, zone, ttl);
    }).catch(() => [])),
    ...(validation && !validation.owned ? validation.records.map(validationRecordStays) : []),
    ...(recoverySession
      ? [
          "After approval, Warden checks for an expired installer deploy window and recovers it before freezing removal.",
        ]
      : []),
    `Warden will confirm whether install ${installId} reached its first signature before removing the approved stacks in this order:`,
    ...stoppedStackLines(found, scope, named, reviewShells, read.emptyRollbacks),
    ...certificatePlanLines(planCerts),
    ...(failedRelease
      ? releaseEvidence
      : store === null
        ? []
        : priorApproval
          ? [
              `The release store will be rechecked against its originally approved physical identities: ${releaseObjects.map((obj) => obj.name).join(", ")}.`,
            ]
          : exit === null
            ? []
            : [
                `Before ${RELEASE_STACK} goes, every object version in ${BUCKET.test(bucket) ? bucket : "its bucket"} is deleted and its image repositories are set to empty with it.`,
                ...releaseEvidence,
              ]),
    ...(foreign.length === 0
      ? []
      : [`Left as they are (another install's, or no install id): ${foreignNamed.join(", ")}.`]),
    ...leftGlobal(foreign),
    ...(store?.StackStatus === "UPDATE_ROLLBACK_FAILED"
      ? ["Continue the release stack rollback before its update."]
      : []),
    ...(store &&
    !failedRelease &&
    !reviewShells.has(store.StackId ?? "") &&
    !read.emptyRollbacks.has(RELEASE_STACK) &&
    params(store).Retiring !== "yes"
      ? [retiringLine(RETIRING_PARAMETERS)]
      : []),
    ...planRemovalsLine([...earlier.pending, ...read.removable], scheduledKeys),
    ...evidence,
    ...(earlier.left.length === 0 ? [] : [`Left as they are, from an earlier run: ${earlier.left.join(", ")}.`]),
    // What stays and how long it takes are what a person decides on, so they are the last lines before the question.
    ...(kept.length === 0 && (planCerts.length > 0 || left.entries.size > 0) ? [] : staysLines(kept, unread, d, said)),
    ...(locked && !priorApproval ? stoppedStoragePlan(locked, shownAt, stateRetentionDays, d.region) : []),
    ...(shouldDiscloseNoGenesis(
      Boolean(priorApproval),
      locked !== undefined,
      gate !== null &&
        d.stopUnsigned !== undefined &&
        !gateRemovalStarted &&
        !reviewShells.has(gate.StackId ?? "") &&
        !read.emptyRollbacks.has(STACK_NAMES.gate),
    )
      ? [STOPPED_NO_GENESIS_DISCLOSURE]
      : []),
    ...(ecs ? ecsAwsKeepsLines(d) : []),
    ...leaves,
    ...stoppedEstimateLines(found, scope, estimate, shownAt, d.serialSession?.expires, priorApproval),
  ]);
  if (!priorApproval || additionalKube.length) {
    const question = additionalKube.length
      ? `Type the install id (${installId}) to approve removing the additional Kubernetes objects, anything else to stop: `
      : `Type the install id (${installId}) to remove it, anything else to stop: `;
    const typed = d.confirmInstall ?? (await d.ask(question)).trim();
    if (typed !== installId) return { state: "not_executed" };
  }
  if (priorApproval) d.print(["Continuing the approved stopped-install removal."]);
  for (const name of earlierStacks) d.print([earlierStack(named(name))]);
  try {
    if (journal === null) throw new Error("missing journal");
    const targets =
      journal.read() ?? Object.fromEntries(plannedNames.map((name) => [name, found.get(name)?.StackId ?? null]));
    for (const [name, stack] of found) {
      if (targets[name] !== stack.StackId) throw new Error("the approved stack changed");
    }
    if (kubeApproval && additionalKube.length) {
      kubeApproval.extendKubeInventory(additionalKube);
      kubeWriters = [...kubeWriters, ...additionalKube];
    }
    if (!previous && d.names)
      stoppedApproval(d.names.files, d.names.dir, scope, targets).save(
        identities,
        exit?.versions.map(versionProof) ?? [],
        resources,
        rows.map(nameProof),
        stackProofs,
        validation,
        locked,
        [...kubeWriters],
        !!exit,
        [...left.entries.values()],
      );
    journal.approve(targets);
    if (previous) left.recordLate(scope, targets, previous.leftInPlace ?? []);
    if (d.names === undefined) throw new Error("the retained-resource journal is unavailable");
    const { files, dir } = d.names;
    const saved = await writeNamesWithRetry(
      files,
      dir,
      { ...scope, read: "", rows },
      d.now?.() ?? Date.now(),
      d.sleep,
      {
        stopped: true,
        prior: priorNames,
      },
    );
    if (saved.state !== "written")
      return unconfirmed(namesWriteFault(saved), ["Resolve the journal issue and run `warden uninstall`."]);
  } catch (error) {
    const why = journalFailure(error);
    if (why === "the retained-resource journal is unavailable")
      return unconfirmed(why, ["Restore access to the journal and run `warden uninstall`."]);
    return unconfirmed(`the approved stack identities could not be written (${why})`, stuck([...found.keys()]));
  }
  // After the approval is recorded, so a recovery that stops leaves a rerun that resumes from it.
  if (recoverySession) {
    try {
      await recoverStoppedWindow(d, scope, recoverySession);
    } catch (error) {
      return recoveryStopped(d, scope, error);
    }
  }

  const removed: string[] = [];
  const done: Removable[] = [];
  const absent = new Set<Removable>(earlier.reconciled);
  const receiptLog = stoppedReceiptLog(
    d.names,
    scope,
    d.release?.verified.text.release ?? null,
    d.recoveringSession ?? null,
    d.now,
  );
  const keptCerts = new Map<string, KeptCertificate>(journaledCerts.map((c) => [c.arn, journalNote(c)]));
  // Settled this run: a journal that could not be written after a delete never brings one back as standing.
  const clearedCerts = new Set<string>();
  const removedCerts: string[] = [];
  const syncKeptCerts = () => {
    let journaled: CertificateJournalEntry[] = [];
    try {
      journaled = certJournal?.read() ?? [];
    } catch {
      // What this run settled is already in keptCerts.
    }
    for (const c of journaled) {
      if (!keptCerts.has(c.arn) && !clearedCerts.has(c.arn)) keptCerts.set(c.arn, journalNote(c));
    }
  };
  const printKeptCerts = () => {
    syncKeptCerts();
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
  };
  const certReport = {
    print: d.print,
    kept: (arn: string, note: KeptCertificate) => keptCerts.set(arn, note),
    cleared: (arn: string, removed: boolean) => {
      keptCerts.delete(arn);
      clearedCerts.add(arn);
      if (removed) removedCerts.push(arn);
    },
  };
  const earlierRows = waitForHub(earlier.pending, hubFound);
  const early = earlierRows.filter((r) => r.after === undefined);
  const deferred: Removable[] = [];
  const owed = [...read.removable, ...earlierRows.filter((r) => r.after !== undefined)];
  const leftAfter = (from: string): string[] => [...found.keys()].filter((s) => !removed.includes(s) && s !== from);
  let writersStopped = false;
  let batch: StoppedDeletes | undefined;
  const stop = async (at: string, reason: string, gone = false, awsError?: AwsCallError): Promise<StoppedResult> => {
    const detail = windowHeld(receiptLog, await batch?.finish(), reason);
    syncKeptCerts();
    if (gone) removed.push(at);
    const pending = owed
      .filter((r) => !done.includes(r) && !absent.has(r) && (r.after ?? r.stack) === at)
      .map((r) => r.name);
    // A row that waits for a stack still standing, when its own stack is gone, is still there: it is named.
    const waiting = owed
      .filter((r) => !done.includes(r) && !absent.has(r) && r.after !== undefined && !removed.includes(r.after))
      .filter((r) => !found.has(r.stack) || removed.includes(r.stack))
      .map((r) => r.name);
    const left = [
      ...(gone ? [...leftAfter(at), ...pending, ...waiting] : [at, ...leftAfter(at), ...waiting]),
      ...deferred.map((r) => r.name).filter((name) => !pending.includes(name) && !waiting.includes(name)),
      ...keptCerts.keys(),
    ];
    d.print(
      stoppedRemovalLines({
        at,
        detail,
        gone,
        awsError,
        left,
        writersStopped,
        protectedImage: detail === protectedImageMessage,
        removed: [...removed, ...done.map((r) => r.name), ...removedCerts],
        keptCertificates: keptCertificateLines(keptCerts),
      }),
    );
    try {
      await pruneNames();
    } catch {
      // The stop summary is already printed; what remains in the names file waits for the next run.
    }
    return {
      state: "stopped",
      removed,
      at,
      detail,
      left,
      kept,
      retained: [...done.map((r) => r.name), ...removedCerts],
    };
  };
  const pruneNames = () => checkpointRetainedRows(d, scope, done, absent);
  const verifyRelease = async () => {
    if (!store?.StackId) throw new Error("the approved release stack identity is missing");
    await verifyStackChildren(d.aws, scope, RELEASE_STACK, store.StackId, stackProofs[RELEASE_STACK]);
    await verifyStore();
  };
  const receipts = exit?.versions.filter((v) => v.Key.startsWith(CREATE_RECEIPTS_PREFIX)) ?? [];
  const reportRemaining = async (inventory: ReleaseExit, versions: ReleaseExit["versions"]) => {
    try {
      await verifyStore();
      const live = await preflightReleaseExit(d.aws, scope, inventory.bucket);
      const remaining = new Set(live.versions.map(versionProof));
      for (const v of versions) {
        const identity = versionProof(v);
        d.print([
          releaseVersionLine(v, identity, remaining.has(identity) ? "present at readback" : "no longer present"),
        ]);
      }
    } catch {
      d.print([VERSIONS_UNCHECKED]);
    }
  };
  let claimRequested = false;
  // Recheck the installation after the prompt and after saving the local approval, before the first remote write.
  try {
    const liveGate = await describe(d.aws, STACK_NAMES.gate, true);
    const liveHub = await describe(d.aws, STACK_NAMES.hub, true);
    if ((params(liveGate).GenesisHash ?? "") !== "") return { state: "genesis" };
    if (
      (liveGate?.StackId ?? null) !== (gate?.StackId ?? null) ||
      (liveHub?.StackId ?? null) !== (found.get(STACK_NAMES.hub)?.StackId ?? null)
    ) {
      const detail = "the install service or hub changed during approval";
      return unconfirmed(detail, localRetry(detail));
    }
    if (liveHub !== null) {
      const recorded = await decoys.refusal(unconfirmed);
      if (recorded) return recorded;
      const reread = await gateGenesis(d.gateStatus);
      const final = typeof reread === "object" ? await ledgerGenesis(d.fold) : reread;
      if (final === "genesis") return { state: "genesis" };
      if (typeof final === "object") return unconfirmed(final.unread, AGAIN);
    }
    if (
      liveGate !== null &&
      d.stopUnsigned !== undefined &&
      !gateRemovalStarted &&
      !reviewShells.has(liveGate.StackId ?? "") &&
      !read.emptyRollbacks.has(STACK_NAMES.gate)
    ) {
      const digest =
        exit && receipts.length > 0
          ? receiptSet(
              exit.bucket,
              receipts.map((v) => ({ key: v.Key, versionId: v.VersionId })),
            )
          : null;
      if (receipts.length > 0) {
        try {
          await verifyRelease();
        } catch (error) {
          return stop(
            RELEASE_STACK,
            error instanceof ChangedChild ? error.message : "the approved release store could not be verified",
          );
        }
      }
      claimRequested = true;
      const claim = d.stopUnsigned;
      d.print([waitingForClaim]);
      if (
        (await withReminder(
          d.print,
          () => stoppedClaim,
          () => claim(installId, liveHub?.StackId ?? null, null),
        )) === "genesis"
      )
        return { state: "genesis" };
      d.print([claimConfirmed]);
      await freeze();
      if (digest !== null && (await claim(installId, liveHub?.StackId ?? null, digest)) === "genesis")
        return { state: "genesis" };
      if (exit && receipts.length > 0) {
        await verifyStore();
        const live = await preflightReleaseExit(d.aws, scope, exit.bucket);
        if (live.versions.some((v) => v.Key.startsWith(CREATE_RECEIPTS_PREFIX)))
          return stop(RELEASE_STACK, "The install service's create receipts are still present.");
        for (const v of receipts) d.print([releaseVersionLine(v, versionProof(v), "no longer present")]);
      }
    } else {
      // Stack ownership alone supplies no evidence about the first signature.
      if (await hasAuthority(gateRemovalStarted)) {
        if (gateRemovalStarted) return { state: "genesis" };
        return unconfirmed(
          "the install service is unavailable and a signed-records bucket exists",
          stuck([...found.keys()]),
        );
      }
      if (liveHub)
        return unconfirmed(
          "the install service cannot serialize removal with the first signature",
          stuck([...found.keys()]),
        );
      if (receipts.length > 0)
        return unconfirmed(
          "the release store still holds the install service's create receipts",
          stuck([...found.keys()]),
        );
      await freeze();
    }
  } catch (e) {
    if (e instanceof AwsWriterUnverified) {
      d.print(["RETIRE_WRITER_UNVERIFIED", e.message, ADMINISTRATOR_REMOVAL_GUIDE]);
      return stop(found.has(e.writer) ? e.writer : STACK_NAMES.gate, e.message);
    }
    if (claimRequested) {
      d.print([CLAIM_UNCONFIRMED, ...keptCertificateLines(keptCerts), ...AGAIN]);
      if (exit && receipts.length) await reportRemaining(exit, receipts);
      if (e instanceof Error && e.message === UNINSTALL_UPGRADE) d.print([UNINSTALL_UPGRADE]);
      return {
        state: "stopped",
        at: STACK_NAMES.gate,
        detail: CLAIM_UNCONFIRMED,
        removed,
        left: [...found.keys(), ...keptCerts.keys()],
        kept,
        retained: [],
      };
    }
    if (e instanceof ChangedChild)
      return unconfirmed(e.message, ["Verify the original bucket before running warden uninstall."]);
    if (e instanceof AwsCallError)
      return unconfirmed(`${e.service}:${e.action} answered ${e.code}`, [
        "Restore the required read access and run warden uninstall.",
      ]);
    const detail = "the final unsigned check did not complete";
    return unconfirmed(detail, localRetry(detail));
  }
  writersStopped = true;
  if (serialRelease) d = { ...d, window: serialStoppedWindow(d, scope, journal.read) };
  tryAppendReceipt(receiptLog, { phase: "R1", target: "writers", kind: "verified", outcome: "frozen" });
  if (
    !foundation &&
    (!previous || (previous.freeze_release && !previous.frozen_version)) &&
    d.names &&
    exit &&
    store?.StackId
  ) {
    try {
      await verifyRelease();
      const frozen = await freezeRemovalWindow(d.aws, scope, store.StackId, d.names, exit);
      const targets = journal.read();
      if (!targets) throw new Error("The original approval was not found.");
      stoppedApproval(d.names.files, d.names.dir, scope, targets).confirmFreeze(
        frozen.version,
        frozen.approved.versions.map(versionProof),
      );
      exit = frozen.approved;
    } catch (error) {
      return stop(
        RELEASE_STACK,
        error instanceof ChangedChild || error instanceof WindowJournalHold
          ? error.message
          : "The release version approval did not settle. Resume warden uninstall on the original workstation.",
      );
    }
  }
  const reconcileRole = async () => {
    const base = found.get(STACK_NAMES.base);
    if (!base?.StackId || !found.has(BASE_DEPLOY_STACK)) return null;
    const role = windowDeployRoleName(d.window);
    try {
      await verifyStackChildren(d.aws, scope, STACK_NAMES.base, base.StackId, stackProofs[STACK_NAMES.base]);
      const left = await settleLeftWindow(
        d.window,
        (marker) => {
          const id = priorTargets?.[marker.stack];
          return (
            !!id &&
            marker.exact?.owner === installId &&
            marker.exact.stackId === id &&
            marker.region === removalRegion(marker.stack, scope.region) &&
            (marker.token === removalToken(id, installId) ||
              (marker.token !== null &&
                /^wardensec-remove-[0-9a-f]{24}$/.test(marker.token) &&
                !!journal?.submitted(marker.stack, id, marker.token)) ||
              marker.token === retainCertificateRemovalToken(id, installId) ||
              (marker.stack === STACK_NAMES.edge &&
                read.protect.some(
                  (p) =>
                    p.stack === marker.stack && p.kind === "Alb" && marker.token === edgeProtectionToken(id, p.name),
                )) ||
              (marker.stack === RELEASE_STACK && marker.token === `wd-retiring-${installId}`))
          );
        },
        true,
        true,
      );
      if (left.state === "settled") d.print([leftWindowSettled(left, role)]);
      const detail = leftWindowWords(left, "earlier", role);
      if (!detail) return null;
      if (left.state === "waiting" && left.stacks[0])
        return {
          at: left.stacks[0].stack,
          detail: formatSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED", `${detail}`, {
            prefix: "the deploy window did not open",
          }),
        };
      return { at: BASE_DEPLOY_STACK, detail };
    } catch (error) {
      const detail = leftWindowWords({ state: "unread", code: codeOf(error) }, "earlier", role);
      return detail ? { at: BASE_DEPLOY_STACK, detail } : null;
    }
  };
  if (previous && !foundation) {
    const held = await reconcileRole();
    if (held) return stop(held.at, held.detail);
  }
  // Each step that writes after an ACM delete is guarded: the run stops, saying what was removed and what is left.
  const firstStanding = [...found.keys()][0] ?? STACK_NAMES.gate;
  try {
    for (const cert of journaledCerts) {
      if (found.get(STACK_NAMES.edge)?.StackId === cert.stackId) continue;
      await settleCertificate(d.aws, scope, certJournal, cert, certReport);
    }
  } catch {
    return stop(firstStanding, "the certificate journal could not be written");
  }
  if (pendingEdgeId !== null) {
    try {
      journal.record(STACK_NAMES.edge, pendingEdgeId);
    } catch {
      return stop(firstStanding, `the receipt of ${STACK_NAMES.edge}'s completed deletion could not be written`);
    }
    d.print([earlierStack(named(STACK_NAMES.edge))]);
  }
  if (cluster && clusterCleanup && d.verifyFrozenCluster && kubeWriters.length > 0) {
    const now = d.now ?? Date.now;
    const deadline = now() + WRITER_FREEZE_MS;
    try {
      await d.verifyFrozenCluster(cluster, scope, {
        deadline,
        expected: kubeWriters,
        bootstrap,
        remove: true,
        beforeWrite: () => {
          if (now() >= deadline) throw new AwsWriterUnverified(cluster);
        },
      });
    } catch (error) {
      return stop(
        STACK_NAMES.cluster,
        error instanceof AwsWriterUnverified ? error.message : "Kubernetes removal could not be verified.",
      );
    }
  }
  if (early.length > 0) {
    const waiting = owed.filter((r) => r.stack === "").map((r) => r.name);
    let failure: string | null;
    try {
      failure = await removeRows(d, ops, last, orderedRetainedRows(early), done, absent, installId, deferred);
      await pruneNames();
    } catch {
      printKeptCerts();
      return stoppedAt(d, kept, early, done, "A retained resource's removal or its record could not be completed.", {
        absent,
        removed: removedCerts,
        left: [...found.keys(), ...waiting, ...keptCerts.keys()],
      });
    }
    if (failure !== null) {
      printKeptCerts();
      return stoppedAt(d, kept, early, done, failure, {
        absent,
        removed: removedCerts,
        left: [...found.keys(), ...waiting, ...keptCerts.keys()],
      });
    }
  }
  if (locked && earlierStacks.includes(STACK_NAMES.hub))
    d.print(await readRetainedAuthority(d.aws, scope, locked.authority, d.now ?? Date.now));
  const removeStacks = async (): Promise<StoppedResult | null> => {
    batch = new StoppedDeletes(d.window);
    let current = firstStanding;
    try {
      for (const { stack, described, together, handoff } of windows) {
        current = stack;
        d.print([startingStack(named(stack))]);
        if (stack === BASE_DEPLOY_STACK && !serialBase(found)) {
          const held = await reconcileRole();
          if (held) return stop(held.at, held.detail);
        }
        let s = described;
        const releaseNeedsRetiring =
          stack === RELEASE_STACK &&
          !failedRelease &&
          !deleting.has(stack) &&
          !read.emptyRollbacks.has(stack) &&
          !reviewShells.has(s.StackId ?? "");
        if (foundation && (stack === STACK_NAMES.base || stack === RELEASE_FOUNDATION_STACK)) {
          try {
            // The foundation proposes and executes one update. Execution checks its own margin again.
            if (stack === RELEASE_FOUNDATION_STACK && params(s).ReleaseCustodyStage !== "drain")
              requireSetupStackBudget(0, proposalBudgetMs() + A02_STORE_UPDATE_ESTIMATE_MS);
            await prepareStoppedFoundation(d, scope, journal.read(), stack, s.StackId, bucket);
          } catch (error) {
            if (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError) throw error;
            return stop(stack, error instanceof Error ? error.message : "The release foundation removal was refused.");
          }
        }
        if (stack === RELEASE_STACK && failedRelease && exit && !foundation) {
          try {
            await emptyApprovedRelease(d.aws, scope, exit, verifyRelease, d.print, recordBatch);
          } catch (error) {
            return stop(stack, error instanceof Error ? error.message : "release bucket removal was refused");
          }
        }
        if (releaseNeedsRetiring && s.StackStatus === "UPDATE_ROLLBACK_FAILED") {
          try {
            await verifyRelease();
            const failure = await continueRollback(d, s, scope.account);
            if (failure) return stop(stack, failure.detail);
            const rolled = await describe(d.aws, s.StackId ?? "", true);
            if (!rolled || rolled.StackId !== s.StackId || rolled.StackStatus !== "UPDATE_ROLLBACK_COMPLETE")
              return stop(stack, "the release rollback did not complete");
            s = rolled;
          } catch (error) {
            if (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError) throw error;
            return stop(
              stack,
              error instanceof AwsCallError
                ? `${error.service}:${error.action} answered ${error.code}`
                : "the release rollback could not be verified",
            );
          }
        }
        const shareRelease =
          serialRelease && releaseNeedsRetiring && !releaseDeleteRetry && params(s).Retiring !== "yes";
        if (releaseNeedsRetiring && !releaseDeleteRetry) {
          if (exit === null)
            return stop(
              stack,
              "The original physical identities of the release bucket and repositories were not recorded.",
            );
          const verifiedStore = s.StackId === undefined ? null : await describe(d.aws, s.StackId as BootstrapStack);
          if (
            verifiedStore === null ||
            verifiedStore.StackId !== s.StackId ||
            installOf(verifiedStore) !== scope.install ||
            outputs(verifiedStore).ReleaseBucketName !== bucket ||
            bucket !== `wardensec-release-${scope.account}-${scope.install}`
          )
            return stop(stack, "the approved release store or its bucket binding changed");
          let retiring: string | null;
          try {
            let status = s.StackStatus;
            d.print([waitingForUpdate(stack)]);
            retiring = await withReminder(
              d.print,
              () => waitSubject(stack, status),
              () =>
                retire(
                  d,
                  s,
                  RETIRING_PARAMETERS,
                  verifyRelease,
                  (value) => {
                    status = value;
                  },
                  shareRelease ? batch : undefined,
                ),
            );
          } catch (error) {
            if (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError) throw error;
            return stop(stack, retireFailure(error));
          }
          if (retiring !== null) return stop(stack, retiring);
          const same = s.StackId === undefined ? null : await describe(d.aws, s.StackId as BootstrapStack);
          if (
            same === null ||
            same.StackId !== s.StackId ||
            installOf(same) !== scope.install ||
            params(same).Retiring !== "yes" ||
            outputs(same).ReleaseBucketName !== bucket
          )
            return stop(stack, "the approved release stack or its Retiring update could not be verified");
          if (shareRelease && !(await retirementConfirmed(d.aws, scope, same)))
            return stop(stack, "The release update could not be matched to the approved request.");
          if (params(s).Retiring !== "yes") d.print([`${stack}: AWS applied the approved Retiring update.`]);
          if (!foundation)
            try {
              const approved = exit;
              d.print([drainingRelease(bucket)]);
              await withReminder(
                d.print,
                () => removalName(bucket),
                () => emptyApprovedRelease(d.aws, scope, approved, verifyRelease, d.print, recordBatch),
              );
            } catch (e) {
              await reportRemaining(exit, exit.versions);
              return stop(stack, e instanceof Error ? e.message : "release bucket removal was refused");
            }
          s = same;
        }
        const rows = { protect: read.protect, removable: owed };
        const authorizeReleaseDelete = async () => {
          await verifyStore();
          if (failedRelease && !(await checkFailedRepositories())) throw new ChangedChild(protectedImageMessage);
          if (!foundation)
            try {
              await verifyReleaseBucketEmpty(d.aws, scope, bucket);
            } catch (error) {
              throw new ChangedChild(
                error instanceof Error ? error.message : "the release bucket could not be verified",
              );
            }
        };
        // Shared traffic is checked before anything about this stack changes, and again just before its delete. A
        // proven empty review record runs nothing and holds nothing, so it carries no traffic.
        const check = reviewShells.has(s.StackId ?? "")
          ? null
          : stack === STACK_NAMES.defend && !ecs
            ? defendReferences
            : stack === STACK_NAMES.cluster
              ? nodeTraffic
              : stack === STACK_NAMES.hub
                ? decoys.beforeHub(ecs ? null : sharedPrivateDns)
                : stack === SIGN_IN_STACK
                  ? podIdentityCheck
                  : null;
        const refusal = async () => {
          const c = check === null ? PASSED : s.StackId ? await check(d.aws, scope, s.StackId) : null;
          return c === null
            ? "the approved stack identity was not read"
            : c.ok
              ? null
              : `${c.code}: ${c.lines.join("\n")}`;
        };
        const early = await refusal();
        if (early !== null) return stop(stack, early);
        let authorize: (() => Promise<void>) | undefined;
        if (releaseNeedsRetiring || (stack === RELEASE_STACK && failedRelease)) authorize = authorizeReleaseDelete;
        if (check !== null)
          authorize = async () => {
            const late = await refusal();
            if (late !== null) throw new ChangedChild(late);
          };
        const ownerName = stackProofs[SIGN_IN_STACK] ? SIGN_IN_STACK : STACK_NAMES.base;
        const baseId = found.get(ownerName)?.StackId,
          evidence = stackProofs[ownerName];
        const fault = await removeStack(
          d,
          ops,
          last,
          stack,
          s,
          rows,
          done,
          absent,
          scope,
          (name, id) => {
            journal.record(name, id);
            if (name === STACK_NAMES.edge) edgeRemoved = true;
          },
          stackProofs[stack],
          deferred,
          authorize,
          baseId && evidence ? { id: baseId, evidence } : undefined,
          journal,
          !hubFound
            ? async () => {
                const liveHub = await describe(d.aws, STACK_NAMES.hub, true);
                if (liveHub && liveHub.StackStatus !== "DELETE_COMPLETE")
                  throw new ChangedChild(
                    "The hub appeared during removal. Check the installation and run warden uninstall.",
                  );
              }
            : decoys.beforeDelete(stack),
          reviewShells.has(s.StackId ?? ""),
          stack === RELEASE_STACK && (failedRelease || releaseDeleteRetry) ? retainAbsentReleaseChildren : undefined,
          certJournal,
          certReport.kept,
          certReport.cleared,
          deleting.get(stack),
          together || shareRelease ? batch : undefined,
        );
        if (handoff === "park" && fault === null) {
          try {
            await batch.park();
          } catch (error) {
            return stop(stack, retireFailure(error), true);
          }
        } else if (handoff === "close" && fault === null) {
          const close = await batch.finish();
          if (close) return stop(stack, windowHeld(receiptLog, close, `${named(stack)} was deleted.`), true);
        }
        const said = fault === null ? "" : windowHeld(receiptLog, fault.windowHeld, fault.detail);
        if (fault?.leftInPlace && s.StackId) {
          const row = { category: "stack" as const, stack, id: s.StackId, reason: fault.detail };
          left.remember(row);
          try {
            const approvedTargets = journal.read();
            if (approvedTargets === null) throw new Error("missing approved targets");
            left.recordLate(scope, approvedTargets, [], [row]);
          } catch {
            return stop(stack, `${fault.detail} The left-in-place record could not be written.`);
          }
          continue;
        }
        if (fault !== null) return stop(stack, said, fault.gone, fault.awsError);
        removed.push(stack);
        recordStackDeleted(receiptLog, s.StackId ?? stack);
        d.print([`${named(stack)}: removed.`]);
        if (stack === STACK_NAMES.hub && locked)
          d.print(await readRetainedAuthority(d.aws, scope, locked.authority, d.now ?? Date.now));
      }
      const failure = await batch.finish();
      if (failure) return stop(current, windowHeld(receiptLog, failure));
      return null;
    } catch (error) {
      if (error instanceof SetupWindowSessionEnded) {
        const reason = error.neededMs === 0 ? windowHeld(receiptLog, error.message) : error.message;
        return stop(current, `${reason} Refresh your AWS sign-in to continue.`.trim());
      }
      if (error instanceof WindowCleanupError) return stop(current, windowHeld(receiptLog, error.cleanup));
      throw error;
    } finally {
      // An exception between stacks can skip both removeStack and the normal stop report.
      const close = await batch.finish();
      if (close) d.print([windowHeld(receiptLog, close)]);
    }
  };
  const interrupted = await withRemovalSession(
    d.serialSession?.expires,
    d.now ?? Date.now,
    (message) => d.print([message]),
    removeStacks,
  );
  if (interrupted) return interrupted;
  try {
    const failure = await finishDeferredRows(d, ops, last, deferred, done, absent, installId, pruneNames);
    if (failure !== null) {
      printKeptCerts();
      return stoppedAt(d, kept, deferred, done, failure, {
        absent,
        removed: [...removed, ...removedCerts],
        left: [...earlier.left, ...keptCerts.keys()],
      });
    }
  } catch (error) {
    printKeptCerts();
    const fault = error instanceof Error ? error.message : "the local names journal could not be pruned";
    tryAppendReceipt(receiptLog, { phase: "R6", target: "uninstall-names", kind: "report-error", outcome: fault });
    return stoppedAt(d, kept, deferred, done, "A retained resource's removal or its record could not be completed.", {
      absent,
      removed: [...removed, ...removedCerts],
      left: [...earlier.left, ...keptCerts.keys()],
      ...(earlier.left.length === 0 && keptCerts.size === 0 ? { reportError: fault } : {}),
    });
  }
  if (earlier.left.length > 0) {
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
    return stoppedAt(d, kept, [], done, "Some original retained identities were unavailable.", {
      absent,
      removed: [...removed, ...removedCerts],
      left: [...earlier.left, ...keptCerts.keys()],
    });
  }
  const storage =
    locked && d.names
      ? await reportStoppedStorage(
          d.aws,
          scope,
          locked,
          d.names.files,
          d.names.dir,
          (d.now ?? Date.now)(),
          "initial",
          stoppedStorageReads(d.aws),
        )
      : null;
  if (storage?.unread) {
    d.print([...storage.lines, ...storage.failures]);
    if (keptCerts.size > 0) d.print(keptCertificateLines(keptCerts));
    return stoppedAt(d, kept, [], done, "The retained storage could not be verified.", {
      removed: [...removed, ...removedCerts],
      left: [locked?.authority ?? "retained storage", ...keptCerts.keys()],
      absent,
    });
  }
  const confirmedKept: Kept[] = [];
  for (const row of kept) {
    if (storage?.gone.includes(row.name)) continue;
    if (row.reason === "access_logs" && row.kind === "AWS::S3::Bucket") {
      const owner = await bucketOwner(d, row.name, installId);
      if (owner === "gone") continue;
      if (owner !== "ours")
        return stoppedAt(d, confirmedKept, [], done, `${row.name}: the access-log bucket could not be verified.`, {
          removed,
          left: [row.name],
          absent,
        });
    }
    confirmedKept.push(row);
  }
  d.print([
    ...(storage?.lines ?? []),
    ...(validation ? (await validationSurvivors(d.aws, validation)).map(validationRecordStays) : []),
    foreign.length === 0
      ? `Install ${installId} is removed from ${d.region}: ${removed.map(named).join(", ")}.`
      : `Removed the approved stacks for install ${installId} in ${d.region}: ${removed.map(named).join(", ")}.`,
    ...(foreign.length === 0 ? [] : [`Left as they were: ${foreignNamed.join(", ")}.`]),
    ...leftGlobal(foreign),
    ...(left.entries.size ? ["Left in place", ...left.lines(scope)] : []),
    ...staysWith(keptCertificateLines(keptCerts), confirmedKept, storage?.said),
    ...(ecs ? ecsAwsKeepsLines(d) : []),
    ...doneRemovalsLine(done, scheduledKeys),
    d.stoppedBaseline?.install === scope.install
      ? `Shared settings baseline SHA-256 ${d.stoppedBaseline.sha256} was recorded before installation. Setup stopped before the first signature. No signed restoration receipt exists, so no shared setting is reported as restored.`
      : restorationReadback(scope, null),
    ...leaves,
  ]);
  return {
    state: "removed",
    removed,
    left: [
      ...new Set([
        ...foreign.filter((name) => !unownedShells.has(name)),
        ...[...left.entries.values()].map((row) => row.id),
        ...keptCerts.keys(),
      ]),
    ],
    kept: confirmedKept,
    retained: [...done.map((r) => r.name), ...removedCerts],
  };
}
