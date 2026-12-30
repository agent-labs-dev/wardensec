import { createHash, randomBytes } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { deploymentApproval } from "../applier/approval.js";
import { type BootstrapCloseRefusal, readBootstrapCloseRefusal } from "../applier/bootstrap-close-refusal.js";
import { readDefendAllocations } from "../applier/defend-stage.js";
import { readStartingState, startingStateSha256 } from "../applier/starting-state.js";
import { type CommitmentPrints, commitmentPrints, degradedWords } from "../authority/commitment-prints.js";
import { carryForward, signedBodiesIn, standingDefend } from "../authority/defend-standing.js";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import { type FoldInput, type FoldState, fold } from "../authority/kernel/fold.js";
import {
  deploymentSha256,
  type GenesisDeployment,
  readGenesisDeployment,
} from "../authority/kernel/genesis-deployment.js";
import { DEFEND_ENABLE_FIELDS, readDefendChoice } from "../authority/kernel/genesiscarry.js";
import { initialDefendProtected, signedDeployAssumers } from "../authority/kernel/kinds/defend.js";
import { DEFEND_DEPLOYMENT_WINDOW_MS } from "../authority/kernel/kinds/defend-deployment.js";
import {
  type StackKey as ParamStack,
  type ParamsManifest,
  readParamsManifest,
  STACK_TEMPLATES,
} from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import type { Json as AuthorityJson } from "../authority/kernel/strictjson.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import { AwsError, httpsTransport, safeRequestId, type Transport, TransportError } from "../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { collectPages } from "../awslite/protocol.js";
import { StackDoesNotExist } from "../awslite/query.js";
import { type S3Client, s3Client } from "../awslite/s3.js";
import { accountClient } from "../awslite/svc/account.js";
import { type CloudFormationClient, cloudFormationClient, type Stack } from "../awslite/svc/cloudformation.js";
import { cognitoClient } from "../awslite/svc/cognito.js";
import { releaseImageClient } from "../awslite/svc/ecr.js";
import { ecsReadClient } from "../awslite/svc/ecs-read.js";
import { ecsReadyClient } from "../awslite/svc/ecs-ready.js";
import { eksClient } from "../awslite/svc/eks.js";
import { elbV2Client } from "../awslite/svc/elbv2.js";
import { eventsClient } from "../awslite/svc/events.js";
import { iamClient } from "../awslite/svc/iam.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../awslite/svc/lambda-versions.js";
import { secretsManagerClient } from "../awslite/svc/secretsmanager.js";
import { snsClient } from "../awslite/svc/sns.js";
import { chartVersionOf, configSha16, parseTemplate, renderNodes, yamlDocuments } from "../chart/render-lite.js";
import { planLiveDeployment } from "../console/authority/deployment-setting.js";
import { signedDeploymentPath, signingProfileArn } from "../defend/who-can-change.js";
import { approvedScopeLists, peerScopeOpenings, scopeUnion, signedScopeBody } from "../install/approval-scopes.js";
import { bootstrapCloseProof } from "../install/bootstrap-proof.js";
import { CloudFormationOutcomeUnknown } from "../install/cfn-reconciliation.js";
import {
  channelSlots,
  type DeploymentChannelOpening,
  emailRoutes,
  provedChannelOpenings,
} from "../install/channel-deployment.js";
import {
  BOUNDARIES_STACK,
  isGateZipVersion,
  releaseObjectKey,
  SILENCE_COUNTS_FROM,
  STACK_NAMES,
} from "../install/contract.js";
import type { DefendPlanRequest } from "../install/defend-plan-request.js";
import {
  readDefendPlanRequest,
  retainedPlanAnchor,
  retainedPlanBytes,
  retainedPlanKey,
} from "../install/defend-plan-request.js";
import type { WindowReport } from "../install/deploy-window.js";
import {
  applierStackScope,
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  deploymentTemplateFile,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { type DeploymentRequest, deploymentRequest } from "../install/deployment-request.js";
import {
  buildDeploymentReview,
  EDGE_PHASES,
  edgeCutover,
  loadDeploymentReview,
  MEMBER_REVIEW_BYTES,
  memberReviewKey,
  readDeploymentReview,
} from "../install/deployment-review.js";
import {
  ECS_CLUSTER,
  ECS_SERVICES,
  ECS_TASK_DEFINITIONS,
  expectedCount,
  familyOf,
  readTasks,
  stackPhase,
} from "../install/ecs-ready.js";
import { footprintSizeOf } from "../install/footprint-size.js";
import { gateArchiveStore } from "../install/gate-archive.js";
import { resolveEgress } from "../install/gate-docs.js";
import type { KubeEndpoint } from "../install/kube/address.js";
import { admissionAccounts, listOutgoingGeneration, selectedImages } from "../install/kube/admission-generations.js";
import { readAppliedChart } from "../install/kube/chart-records.js";
import type { ControllerMeasurement } from "../install/kube/controllers.js";
import type { ImagesPolicyRead } from "../install/kube/images-policy.js";
import { clusterOfArn } from "../install/kube/token.js";
import { latestMemberScopeDecision, memberExecutionOrder, memberScope } from "../install/member-deployment-scope.js";
import { confirmedPagerRoutes, pagerRemoval } from "../install/pager-removal.js";
import {
  isParameterStack,
  parameterTargets,
  supportsParameter,
  supportsParameterValue,
} from "../install/parameter-changes.js";
import { readParamsOf } from "../install/params-manifest.js";
import { memberAuditRegion, type RegionalAuditReceipt } from "../install/regional-audit.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";
import { globalReconTarget, signedHubRecon } from "../install/stack-policy-deployment.js";
import { releaseLines, type StackKey, type ValueEnv } from "../install/values.js";
import { lambdaRemainingTime } from "../install/window-close-authority.js";
import { WINDOW_CLOSE_GAP_MS } from "../install/window-close-wire.js";
import { closeActiveJournal } from "../install/window-close-writer.js";
import { windowJournal } from "../install/window-journal.js";
import { EKS_READER_PLAN_MAX_BYTES, readEksReaderProofs } from "../model/eks-reader-fields.js";
import { awsStore } from "../notary/store.js";
import { alertTests, alertTestTime, publishAlertTest } from "../notify/alert-test.js";
import { ALERT_ADDITION_WORDS, ALERT_TEST_MAIL } from "../notify/words.js";
import { awsMessageLine, redactString } from "../redact/log-text.js";
import { MAX_CHART_BYTES } from "../release/blob.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import { canonicalJson, canonTemplate, type Json, parseTemplateStrict } from "../release/canon.js";
import { canonMatches, type FileLine, fileMatches } from "../release/files.js";
import { ImageIntegrityError, verifyRegistryImage } from "../release/image-graph.js";
import { imageRepository, installImageRepositoryUri, usesInstallImage } from "../release/image-source.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import type { VerifiedRelease } from "../release/verify.js";
import { readEcsSnapshot } from "../runtime/ecs-snapshot.js";
import { ECS_WORKLOADS } from "../runtime/ecs-workload-render.js";
import { CLOCK_SKEW_LIMIT_MS } from "../time/trusted.js";
import { FENCE_POLICY_PATH } from "../verifier/actions/fence.js";
import {
  chartFilesOf,
  type Delivery,
  deliveryOf,
  ESO_PARAM,
  egressTarget,
  GITOPS_PARAM,
  headKubePlan,
  type RenderOutcome,
  renderRelease,
  storeRender,
} from "./adopt.js";
import {
  type AdoptionProof,
  type AdoptionRead,
  activeReleaseReadUnverified,
  adoptionMismatchDetail,
  adoptionProofResult,
  isAdoptionMismatch,
  mismatch,
  proven,
  unread,
} from "./adoption-proof.js";
import {
  DEFEND_LICENSE_WORDS,
  deployWindowBusy,
  GATE_STACK_NAMES,
  type GateCode,
  type GateIssue,
  type GateResponse,
  type GateStack,
  PAGER_CHANGE_WORDS,
  RELEASE_COMPONENTS,
  type ReleaseRefAnswer,
  type RuntimeAnswer,
  refused,
  SWEEP_CLOSE_CODES,
  type SweepCloseCode,
} from "./api.js";
import {
  type ApplyDeps,
  type ApplyResult,
  applyOp,
  discardOp,
  type GatePlan,
  type PlanRelease,
  planKey,
  planStackOp,
  readStackInputs,
  type StackFacts,
  type StackPlanRequest,
  stackInputsPreview,
  stackNameOf,
  storedPlan,
} from "./apply/apply.js";
import { carriedDerive, keeperRestores, signedState } from "./apply/carry.js";
import {
  type CfnPlanInput,
  type CfnPlanResult,
  type CfnPort,
  type Clock,
  discardChangeSet,
  NEEDS_DELETE,
  narrowBootstrapPlan,
  recheckStack,
} from "./apply/cfn-plan.js";
import { cfnPort } from "./apply/cfn-port.js";
import { decideConsent, defendEnabled, defendLicensed, type ReleaseFacts, releaseFacts } from "./apply/consent.js";
import { type CopyResult, type CopyStore, copyForPlan, templateUrl } from "./apply/copies.js";
import { prepareOriginalCreate, recordOriginalCreateCompletion } from "./apply/create-receipt.js";
import {
  administratorNetworkFacts,
  bootstrapSilenceCountsFrom,
  type DeriveResult,
  deriveParam,
  planParams,
  templateFile,
} from "./apply/params.js";
import { bindingAdoption, judgeRollback } from "./apply/rollback.js";
import { type SweepStack, sweepExpiry } from "./apply/sweep.js";
import { bootstrapCloseObservationKey, bootstrapCloseSentence } from "./bootstrap-close-observation.js";
import { readOnlyCloudFormation, stackEvidenceTransport } from "./cloudformation-read-only.js";
import { type ClusterRecordOutcome, recordControllers, writeClusterRecord } from "./cluster-endpoint.js";
import { gateAliasProof, gateArchiveProof } from "./code-pin.js";
import { SUBSCRIPTION_DECLINED_WORDS } from "./codes.js";
import { administratorSignInConfiguration, syncCognitoSettings } from "./cognito-settings.js";
import { cognitoSettingsPort } from "./cognito-settings-port.js";
import { installationHold } from "./decommission.js";
import { DEFEND_CREATE_STACKS, FAILED_CREATE } from "./defend-create-failure.js";
import { defendIntent } from "./defend-deployment-review.js";
import { pinParameters } from "./defend-draft-params.js";
import {
  type DefendEstateFacts,
  type DefendEstateReads,
  defendDerive,
  preparedDefendNetwork,
} from "./defend-estate.js";
import { defendConfirmationKey } from "./defend-foundation.js";
import { observeDefendDeployment } from "./defend-observation.js";
import { deploymentAccess, gateReadClients } from "./deployment-access.js";
import { namedAccountsRead } from "./derived/accounts.js";
import {
  CONFIRM_SUBSCRIBE_AGENT,
  CONFIRM_TOPIC,
  type ConfirmSubscriptionPlan,
  DEFEND_STACK_NAME,
  type DefendStackPlan,
  defendWriterProtection,
  MEMBER_DEFEND_STACK_NAME,
  PAGER_TOPIC,
  protectedListFull,
  protectionForReenable,
} from "./derived/defend.js";
import { GATE_DRIFT_PARAMS } from "./derived/index.js";
import { type DoorDeps, pagerConfirmed } from "./door.js";
import { makeOwnerConsoleReady, makePeopleKeyReader } from "./door-ready.js";
import {
  outgoingScanner,
  type RuntimeEnv,
  type RuntimePlanPorts,
  releaseDigests,
  runtimeDocStore,
  runtimeFacts,
  runtimeReadbackReleases,
  runtimeTaskDefinitionMatches,
  stackReadbackIssues,
} from "./ecs-runtime.js";
import {
  advanceEdgeTransfer,
  beginEdgeTransfer,
  confirmEdgeTransfer,
  EDGE_MAINTENANCE,
  type EdgeTransfer,
  type EdgeTransferRead,
  latestEdgeTransfer,
  pendingEdgeTransfer,
} from "./edge-transfer.js";
import { changedEdgeParams, EDGE_FILE, EDGE_PHASE_PARAMS, replacementShape } from "./edge-transition-cfn.js";
import { type EffectiveParam, type EffectiveState, ownClusterArn, paramSha256 } from "./effective.js";
import { logRollbackNotContinued, logSignInUnread } from "./failure.js";
import {
  type AdoptionStepDeps,
  adoptionPager,
  adoptionStep,
  consoleRolloutOf,
  type Deliverable,
  starting,
} from "./health-rollback.js";
import type { JournalRecord } from "./journal.js";
import { readJournalAdoption } from "./journal.js";
import { publishJournalRows } from "./journal-publication.js";
import {
  applierDeploymentDetail,
  deploymentRecordKey,
  deploymentStatusFor,
  effectiveReleasePlans,
  keeperChannelDeployment,
  keeperDefendStages,
  keeperDeploymentRequests,
  keeperMemberDeployment,
  keeperReleaseApprovals,
  keeperReleaseDeployment,
  refusedParameterIntents,
  type SignedDefendStage,
} from "./keeper-deployments.js";
import { bucketUnionRecords, type HandsInvoke, headKubeApply } from "./kube/apply.js";
import { HANDS_NAMESPACE, kubePlanKey, rolloutRole } from "./kube/hands.js";
import { findUndeclared, IMAGES_POLICY } from "./kube/plan.js";
import { ROLLOUT_COMPONENTS, type RolloutProof } from "./kube/rollout.js";
import {
  type GateStore,
  HANDS_INVOKE_DEADLINE_MS,
  takeBootstrapLease,
  takeWriterLease,
  waitForWriter,
} from "./lease.js";
import { ledgerFolder } from "./ledger-fold.js";
import type { GateConfig, GateDeps, StackPlanAsk } from "./main.js";
import {
  BOOTSTRAP_CLOSE_COMMAND,
  bootstrapLapsed,
  bootstrapWindow,
  bootstrapWindowState,
  type GateStackRead,
  gateStackPins,
  hostingRefusal,
  narrowingPins,
  PRE_GENESIS_STACKS,
  preGenesisStacks,
} from "./mode.js";
import { channelOpeningReader, effectiveWebhookHosts, pushStagedPort } from "./openings.js";
import { type PlannedRead, plannedParams, preGenesisRead, type ReadStack } from "./planned-params.js";
import { cacheRepositoryOf } from "./pullthrough.js";
import { deploymentDifference, explicitDeny, type ReadbackAsk, readbackInputs, recordReadback } from "./readback.js";
import {
  adoptionDecision,
  defendDecisionSha,
  type EffectiveReads,
  type MemberDefendRead,
  observeMemberInstance,
  type ReconcileDeps,
  RUN_BUDGET_MS,
  readEffective,
  reconcile,
  SETTLED_STATUSES,
} from "./reconcile.js";
import {
  ATTEMPT_WRITE_FAILED,
  attemptCode,
  attemptKey,
  beginAttempt,
  claimRecordExecution,
  executionNonce,
  finishRecord,
  gateDecision,
  observationAttempt,
  observationPending,
  type RecordExecution,
  type RefusalAuthority,
  readRecordExecution,
  recordDecision,
  refusedRecord,
  refuseRecord,
  UNKNOWN_ATTEMPT,
  writerPending,
} from "./record-refusal.js";
import {
  approvedAuditRegion as isApprovedAuditRegion,
  observeRegionalAudit as observeRegionalAuditStack,
  type RegionalAuditGatePorts,
  reconcileRegionalAudit,
  regionalAuditLastAttemptStore,
  settleRegionalAudit as settleRegionalAuditStacks,
  writeAuditReceipt as writeRegionalAuditReceipt,
} from "./regional-audit-reconcile.js";
import { releaseBaseline, type SignedBaseline } from "./release-baseline.js";
import {
  checkStocked,
  type LoadResult,
  loadRelease,
  type ReleaseStore,
  releaseBundle,
  verifyStocked,
} from "./release-load.js";
import { effectiveAdoptions, leftBehind, returnHold } from "./release-return.js";
import { claimRollbackRequest, continueRefusedAdoption, requireContinued } from "./rollback-requests.js";
import { exportKeyPort, settleExportKey } from "./sbom-key.js";
import { observeInstallStacks } from "./stack-observation.js";
import { outputIssue, outputStackClient, preparedDefendStack, StackOutputError } from "./stack-outputs.js";
import type { StackPolicyOutcome } from "./stack-policy.js";
import { ARCHIVE_BY_APPLIER, EDGE_READBACK_UNAVAILABLE, EDGE_UNVERIFIED, HUB_UPDATE_PENDING } from "./upgrade-words.js";
import { endpointPins, pinReads, routeTableIdsDerived, routeTableReads } from "./value-reads.js";
import {
  expiredActivationOutcome,
  legacyDeploymentRefusal,
  mappedDeploymentRefusal,
  readVerifiedApproval,
  readVerifiedDeployment,
  verifiesRefusal,
  verifiesStateChange,
  verifiesTerminalFailure,
} from "./verified-outcome.js";
import { channelHostList } from "./webhook-hosts.js";
import { lambdaCloseWindow } from "./window-close-authority.js";
import { gateWindowMaintenance } from "./window-maintenance.js";
import { gateWindowPort, windowIamTransport, windowPolicyScope } from "./window-port.js";
import { adoptionWriterParams, hasReleaseAdoption, signedRecordWriterParams } from "./writer-params.js";

// The head's production composition, imported only by handler.ts: every port the head's operations take, over awslite
// and nothing else, so the gate zip stays package-free (tools/gate-bundle.test.ts).
//
// - The fold judges releases by the release bucket's trust facts for the adopted release. Stack plans and applies
//   serve that release.
// - A post-genesis plan carries every parameter no signed record changes from the gate's own fold (apply/carry.ts).
//   Derived values are never re-derived from the estate; a keeper value that drifted is set back to its signed form.
// - The organisation member StackSet has no port: in an organisation that stack is in the management account, which
//   this gate never reaches, so a record deriving org parameters is journalled GATE_ORG_ADMIN_ACT (reconcile.ts).
// - Defend parameters are read by the gate itself at plan time (defend-estate.ts), never carried and never typed.
// - An input of a release.adopt render not read yet refuses it GATE_PARAM_NOT_READ and nothing moves.
//
// Nothing here logs: the handler writes one line of codes per invocation.

type Env = Readonly<Record<string, string | undefined>>;

/** Test seams only. The Lambda runtime calls `handler(event, context)`, so production never passes these. */
export interface HeadHooks {
  readonly transport?: Transport;
  /** The suites' releases are signed under a test root (src/release/root.ts ROOT_TEST), passed as `builtInRoot`. */
  readonly allowTestRoots?: boolean;
  readonly now?: () => number;
  readonly random?: (n: number) => Uint8Array;
  readonly sleep?: (ms: number) => Promise<void>;
  /** The hands' Kubernetes transport for an endpoint (the suites' recorded API server). */
  readonly kubeTransport?: (endpoint: KubeEndpoint) => Transport;
  /** The suites' root 1, for the head and the hands; production reads the one built into the code. */
  readonly builtInRoot?: Uint8Array | null;
}

/** What the head reports to its handler, which counts it: outcomes no answer carries and no caller reads. */
export interface HeadReports {
  readonly clusterRecord?: (outcome: ClusterRecordOutcome) => void;
  /** What the bell's or the sweep's close of the deploy window found; null when it could not be read. */
  readonly deployWindow?: (report: WindowReport | null) => void;
  readonly fuseDrift?: (notice: import("../install/deploy-window.js").FuseDriftNotice) => void;
  /** What the bell's ring did when it gave its stacks the permissive stack policy. */
  readonly stackPolicy?: (outcome: StackPolicyOutcome) => void;
  /** Every GATE_FOLD_DEGRADED of a fold that answered: its closed cause and the commitment prints. */
  readonly foldDegraded?: (report: FoldDegradedReport) => void;
  /** A close attempted after genesis left an expired marker at yes. */
  readonly bootstrapCloseFailed?: (cause: "refused" | "settled_yes") => void;
  readonly bootstrapExpiryNoticeFailed?: () => void;
  readonly bootstrapExpiryNoticeSkipped?: () => void;
}

export interface FoldDegradedReport extends CommitmentPrints {
  readonly cause: string;
}

/** The stacks the bell drives, in order: the gate's own last, as its update can replace the code that runs it. */
export const BELL_STACKS: readonly GateStack[] = Object.freeze(["hub", "edge", "address", "org", "gate"]);

const TRANSITION_STACKS = [...BELL_STACKS, "hubGlobal"] as const;

const STAGED_UNFINISHED =
  "The signed Defend change is not in place yet. The next scheduled check continues it under the same approval.";

/** The applier's busy answer, whatever detail it carries: a held window says why (src/applier/handler.ts). */
export function applierBusy(reply: string | null): boolean {
  if (reply === null) return false;
  try {
    const answer = JSON.parse(reply) as { ok?: unknown; code?: unknown } | null;
    return answer?.ok === false && answer.code === "APPLIER_BUSY";
  } catch {
    return false;
  }
}

/** Compare the members of the two verified releases. The retained gate is checked independently on the live stack. */
function differingStackTemplates(a: ReleaseFacts, b: ReleaseFacts, retainGate: boolean): string[] {
  return TRANSITION_STACKS.filter((stack) => !retainGate || stack !== "gate")
    .map(templateFile)
    .filter((name) => !a.files.has(name) || a.files.get(name) !== b.files.get(name));
}

/** The hub role whose tags carry the genesis and recovery commitments (wardensec-hub.yaml HubRole). */
export const HUB_ROLE = "Wardensec-Hub-ReadOnly";

const MAX_OBJECT = 1024 * 1024;
const LIST_PAGES = 20;
const FUNCTION_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:(\d{12}):function:/;
const POOL_ID = /^[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]{1,32}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
/** the stock manifests the pre-genesis sweep reads, at most, to find the release whose gate zip it runs. */
const MAX_STOCKED_RELEASES = 32;

const gateObjectTransport = httpsTransport();

function wholeObjectReads(transport: Transport): Transport {
  return async (request) => {
    const response = await transport(request);
    if (request.method === "GET" && request.path !== "/" && response.status >= 200 && response.status < 300) {
      const length = response.headers["content-length"];
      if (
        response.status !== 200 ||
        response.headers["content-range"] !== undefined ||
        (length !== undefined && (!/^\d+$/.test(length) || Number(length) !== response.body.length))
      ) {
        throw new TransportError("network", "the object read did not return a complete body");
      }
    }
    return response;
  };
}

const missingObject = (e: unknown) =>
  e instanceof AwsError && e.status === 404 && (e.code === "NoSuchKey" || e.code === "NoSuchVersion");
const isNotFound = (e: unknown) => e instanceof AwsError && (e.status === 404 || e.code === "NoSuchKey");

/** The account this function runs in, from the ARN the runtime invoked it by; null when it names none. */
export function accountOfContext(context: unknown): string | null {
  const arn = (context as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  const m = typeof arn === "string" ? FUNCTION_ARN.exec(arn) : null;
  return m?.[1] ?? null;
}

/** The install's first-generation authority bucket, as wardensec-hub.yaml names it (generation 01). */
export function firstAuthorityBucket(account: string, installId: string): string {
  return `wardensec-authority-${account}-${installId}-g01`;
}

// ---- the stores ---------------------------------------------------------------------------------------------------

/** The release bucket as the gate's stores see it: write-once puts, and a missing key is null. */
export function releaseBucket(s3: S3Client, bucket: string) {
  const get = async (key: string): Promise<Uint8Array | null> => {
    try {
      return new Uint8Array((await s3.getObject(bucket, key, { maxBytes: MAX_OBJECT })).body);
    } catch (e) {
      if (isNotFound(e)) return null;
      throw e;
    }
  };
  const putIfAbsent = async (key: string, bytes: Uint8Array): Promise<"put" | "exists"> => {
    const r = await s3.putObjectIfAbsent(bucket, key, bytes, { contentType: "application/json" });
    if (r.ok) return "put";
    if (r.reason === "exists") return "exists";
    throw new Error("the put met a conflicting write");
  };
  const listed = async (prefix: string, max: number) =>
    await collectPages(
      async (token) => {
        const p = await s3.listObjects(bucket, { prefix, continuationToken: token ?? undefined, maxKeys: 1000 });
        return { items: p.entries, next: p.nextContinuationToken };
      },
      { maxPages: LIST_PAGES, maxItems: Math.max(1, Math.min(max, LIST_PAGES * 1000)) },
    );
  const gate: GateStore = {
    // The first `max` keys, ascending: S3 lists in key order. A prefix that holds more is not an error (the lease's
    // `newest` asks for one key of many).
    async list(prefix, max) {
      const want = Math.max(1, Math.min(max, LIST_PAGES * 1000));
      const out: { key: string; modified_ms: number }[] = [];
      let token: string | undefined;
      for (let pages = 0; pages < LIST_PAGES && out.length < want; pages += 1) {
        const p = await s3.listObjects(bucket, { prefix, continuationToken: token, maxKeys: Math.min(1000, want) });
        out.push(...p.entries.map((o) => ({ key: o.key, modified_ms: o.lastModified.getTime() })));
        if (!p.truncated || p.nextContinuationToken === null) break;
        token = p.nextContinuationToken;
      }
      return out.slice(0, want);
    },
    get,
    putIfAbsent,
  };
  const release: ReleaseStore = {
    get,
    putIfAbsent,
    async list(prefix) {
      return (await listed(prefix, LIST_PAGES * 1000)).map((o) => o.key);
    },
  };
  const objects: ReleaseObjects = {
    get,
    async list(prefix) {
      return (await listed(prefix, LIST_PAGES * 1000)).map((o) => ({ key: o.key, lm: o.lastModified.getTime() }));
    },
  };
  const copies: CopyStore = {
    async get(key) {
      try {
        const o = await s3.getObject(bucket, key, { maxBytes: MAX_OBJECT });
        // S3 refuses a plain GET of an SSE-C object, so a body that came back is not SSE-C.
        return { bytes: new Uint8Array(o.body), sseCustomerAlgorithm: null, storageClass: o.storageClass };
      } catch (e) {
        if (isNotFound(e)) return null;
        throw e;
      }
    },
    async putOnce(key, bytes) {
      const r = await s3.putObjectIfAbsent(bucket, key, bytes, { contentType: "application/octet-stream" });
      if (!r.ok) return { status: "exists" };
      return { status: "put", versionId: r.versionId ?? "" };
    },
  };
  /** The plan's own copy, by key and version, held to its file line. */
  const readCopy = async (key: string, version: string, line: FileLine): Promise<CopyResult> => {
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array((await s3.getObject(bucket, key, { versionId: version, maxBytes: MAX_OBJECT })).body);
    } catch {
      return { ok: false, code: "GATE_PLAN_STALE", detail: "the plan's copy of its template could not be read" };
    }
    if (!fileMatches(line.name, bytes, line)) {
      return { ok: false, code: "GATE_PLAN_STALE", detail: `${line.name}: the plan's copy is not its file line` };
    }
    return { ok: true, copy: { key, version_id: version, sha256: line.sha256 }, bytes };
  };
  return { gate, release, objects, copies, readCopy, get };
}

// ---- CloudFormation -----------------------------------------------------------------------------------------------

/** A stack's live parameters (DescribeStacks), or null when it does not exist. */
async function liveOf(cfn: CloudFormationClient, stack: GateStack): Promise<Record<string, string> | null> {
  return (await stackRead(cfn, GATE_STACK_NAMES[stack]))?.params ?? null;
}

/** A stack's status (DescribeStacks), or null when it does not exist. */
async function statusOf(cfn: CloudFormationClient, stack: GateStack): Promise<string | null> {
  try {
    return (await cfn.describeStacks(GATE_STACK_NAMES[stack], null)).items[0]?.stackStatus ?? null;
  } catch (e) {
    if (e instanceof AwsError && e.code === "ValidationError") return null;
    throw e;
  }
}

async function describedStack(cfn: CloudFormationClient, name: string, includeReview: boolean): Promise<Stack | null> {
  let s: Awaited<ReturnType<CloudFormationClient["describeStacks"]>>["items"][number] | undefined;
  try {
    s = (await cfn.describeStacks(name, null)).items[0];
  } catch (e) {
    if (e instanceof AwsError && e.code === "ValidationError") return null;
    throw e;
  }
  if (
    s === undefined ||
    (!includeReview && s.stackStatus === "REVIEW_IN_PROGRESS") ||
    s.stackStatus === "DELETE_COMPLETE"
  )
    return null;
  return s;
}

function stackParameters(s: Stack) {
  return {
    params: Object.fromEntries(s.parameters.map((p) => [p.key, p.value ?? ""])),
    outputs: {},
    status: s.stackStatus,
    createdAt: s.creationTime.getTime(),
    changedAt: (s.lastUpdatedTime ?? s.creationTime).getTime(),
  };
}

async function stackRead(cfn: CloudFormationClient, name: string, includeReview = false) {
  const s = await describedStack(cfn, name, includeReview);
  return s && stackParameters(s);
}

/** The gate stack a Defend stack plan is planned as, and the cluster a defend-cluster plan names. */
function defendStackOf(p: DefendStackPlan): { readonly stack: GateStack; readonly instance?: string } {
  if (p.kind === "defend") return { stack: "defend" };
  if (p.kind === "member-defend") return { stack: "memberDefend" };
  if (p.kind === "cluster") return { stack: "cluster" };
  return { stack: "defendCluster", instance: p.params.ClusterName as string };
}

/** The keeper values a Defend stack plan carries itself: a defend-cluster stack's cluster name. */
const defendKeeperParams = (p: DefendStackPlan): Record<string, string> =>
  p.kind === "defend-cluster" ? { ClusterName: p.params.ClusterName as string } : {};

/** The stacks only the gate's Defend derivation plans (derived/defend.ts). */
const DEFEND_GATE_STACKS: readonly GateStack[] = ["defend", "memberDefend", "defendCluster"];
const MAX_PRINCIPAL_PAGES = 20;

async function outputOf(cfn: CloudFormationClient, stack: GateStack, key: string): Promise<string | null> {
  try {
    const s = (await cfn.describeStacks(GATE_STACK_NAMES[stack], null)).items[0];
    return s?.outputs.find((o) => o.key === key)?.value ?? null;
  } catch (e) {
    if (e instanceof StackOutputError) throw e;
    return null;
  }
}

// ---- releases -----------------------------------------------------------------------------------------------------

/** What a release's signatures alone prove. It is enough to read history and what runs, never to plan or deliver. */
interface SignedRelease {
  readonly release: VerifiedRelease;
  readonly facts: ReleaseFacts;
}

/** A release the newest index also allows: listed, not revoked or withdrawn, and not below its minimum. */
interface Loaded extends SignedRelease {
  readonly index_minimum: number;
  readonly params: ParamsManifest | null;
  readonly neverReplace: ReadonlyMap<string, readonly string[]>;
}

function neverReplaceOf(json: ReturnType<typeof manifestJson>): ReadonlyMap<string, readonly string[]> {
  const out = new Map<string, readonly string[]>();
  const nr = json?.never_replace;
  if (nr === null || typeof nr !== "object" || Array.isArray(nr)) return out;
  for (const [file, ids] of Object.entries(nr)) {
    if (Array.isArray(ids) && ids.every((x) => typeof x === "string")) out.set(file, ids as string[]);
  }
  return out;
}

// ---- the head -----------------------------------------------------------------------------------------------------

/** What the head wires, by operation. */
export interface HeadPorts {
  readonly rollback: (sha: string, phase: "plan" | "apply") => Promise<GateResponse>;
  readonly runtime: () => Promise<GateResponse>;
  readonly adoption: () => Promise<{ adopted: ReleaseRefAnswer | null; previous_adopted: ReleaseRefAnswer | null }>;
  readonly reconcile: () => Promise<GateResponse>;
  readonly plan: (r: StackPlanAsk) => Promise<GateResponse>;
  readonly apply: (plan_sha256: string) => Promise<GateResponse>;
  readonly deploy: (request: DeploymentRequest) => Promise<GateResponse>;
  readonly defendPlan: (archives: DefendPlanRequest) => Promise<GateResponse>;
  /** Deletes the change set of a stored plan its caller will not apply, in either mode. */
  readonly discard: (plan_sha256: string) => Promise<GateResponse>;
  readonly sweep: () => Promise<GateResponse>;
  /** plan and apply before genesis, inside the gate's bootstrap window (mode.ts). */
  readonly bootstrapPlan: (r: StackPlanAsk) => Promise<GateResponse>;
  readonly bootstrapApply: (plan_sha256: string, stillPreGenesis: () => Promise<boolean>) => Promise<GateResponse>;
  /** the pre-genesis sweep, which narrows a lapsed bootstrap window. */
  readonly bootstrapSweep: () => Promise<GateResponse>;
  /** A11's kube.plan and kube.apply before genesis, inside the same window. */
  readonly bootstrapKubePlan: (r: { release_sha256: string; index_chain: readonly string[] }) => Promise<GateResponse>;
  readonly bootstrapKubeApply: (
    plan_sha256: string,
    phase: "union" | "narrow",
    stillPreGenesis: () => Promise<boolean>,
    resumeOnly?: true,
  ) => Promise<GateResponse>;
  /** The live images policy's lists, in either mode: whether A11's narrow (or an adoption's) is in effect. */
  readonly kubeAdmission: (release: string | undefined, founded: boolean) => Promise<GateResponse>;
  readonly frozenWindow: NonNullable<GateDeps["frozenWindow"]>;
  readonly ring: () => Promise<void>;
  /** Before every sweep: the deploy window's close, the backstop of the bell's. */
  readonly sweepRing: () => Promise<void>;
  /** the A17 readback, recorded once through the hub stack. */
  readonly readback: (r: ReadbackAsk) => Promise<GateResponse>;
  readonly previewDefend: (targets: readonly string[]) => Promise<GateResponse>;
}

/** The gate zip's file name in a release (the bootstrap tree's GATE_ZIP). */
const GATE_ZIP_FILE = "wardensec-gate.zip";
// The hourly sweep can start alongside every fourth reconcile. Leave time for expiry work and the final report.
const SWEEP_WRITER_WAIT_MS = 100_000;
const SWEEP_SPARE_MS = 60_000;
// What is left of the head's 900 s once a full run is set aside.
const BELL_WRITER_WAIT_MS = 9 * 60_000;
/** The sealed window's gap, and the journal clock's uncertainty over it. */
const SEALED_WAIT_MS = WINDOW_CLOSE_GAP_MS + 5_000;
/** Where the global watchers' stack lives (src/model/primitives.ts GLOBAL_REGION; that module is not in the zip). */
const GLOBAL_REGION = "us-east-1";
const RECON_GLOBAL_PARAM = "ReconHubRegion";

function reconHubRegion(state: FoldState, home: string): string {
  const retiring = state.install_records.decommissions.some(
    (record) => record.status === "in_force" && record.release_sha256 === state.trust.adopted?.release_sha256,
  );
  return globalReconTarget(state.policy["scope.regions"], home, !retiring && signedHubRecon(state) === "yes");
}

const CHANGE_SET_REGION = /^arn:aws[a-z-]*:cloudformation:([a-z0-9-]+):/;

/**
 * The head's ports. Called once per warm function; each operation reads afresh. `context` answers the Lambda context
 * of the invocation running now: its function ARN names the account, and its clock bounds a second bell run.
 */
export function headPorts(
  config: GateConfig,
  env: Env,
  context: () => unknown,
  hooks: HeadHooks = {},
  reports: HeadReports = {},
): HeadPorts {
  const account = accountOfContext(context());
  if (account === null) throw new Error("the function ARN names no account");
  const region = lambdaRegion(env);
  const onEcs = !config.installedHosting.hasCluster;
  if (!onEcs && config.clusterArn.split(":")[4] !== account) throw new Error("CLUSTER_ARN names another account");
  const transport = stackEvidenceTransport(hooks.transport ?? gateObjectTransport);
  const opts = { region, credentials: lambdaCredentialSource(env), transport };
  const s3 = s3Client({ ...opts, transport: wholeObjectReads(hooks.transport ?? gateObjectTransport) });
  let applierThrottled = false;
  const throttleIssue = {
    code: "GATE_EXECUTE_PENDING" as const,
    detail:
      "AWS Lambda throttled the deployment applier. Wait for capacity and retry. If throttling persists, request a higher Concurrent executions quota for this Region.",
  };
  const throttleAnswer = '{"ok":false,"code":"APPLIER_THROTTLED"}';
  const invokeApplier = async (payload: Readonly<Record<string, unknown>>) => {
    const remaining = timeLeftMs() - 5000;
    if (remaining <= 0) return null;
    try {
      const signed =
        payload.op === "reconcile-member"
          ? deploymentRequest(payload.plan)
          : payload.op === "apply"
            ? deploymentRequest(payload)
            : null;
      if (signed && (await subscriptionRefused(signed.approval_sha256))) return null;
      let relayed = payload;
      if (signed) {
        const state = await readLedger(),
          input = reads.get(state);
        if (!input) return null;
        const body = signedScopeBody(state, input, signed.approval_sha256);
        const tuple = readDeploymentIntent(signed.intent);
        if (!tuple) return null;
        const openings = await peerScopeOpenings(
          body,
          signed.intent_hashes,
          tuple.release_sha256,
          async (ref) =>
            (
              await s3.getObject(
                `wardensec-state-${account}-${config.installId}`,
                memberReviewKey(config.installId, ref),
                { maxBytes: MEMBER_REVIEW_BYTES },
              )
            ).body,
        );
        if (openings.length) {
          const plan = { ...signed, scope_openings: openings };
          relayed = payload.op === "reconcile-member" ? { ...payload, plan } : plan;
        }
      }
      return await lambdaClient({ ...opts, deadlineMs: Math.min(remaining, 890_000) }).invoke(
        "wardensec-applier",
        null,
        relayed,
      );
    } catch (error) {
      if (!(error instanceof AwsError) || (error.status !== 429 && error.kind !== "throttled")) return null;
      applierThrottled = true;
      return throttleAnswer;
    }
  };
  /** Only the applier can continue a failed rollback. The install service asks it and has no right to do it alone. */
  const askApplierToContinue = async (stack: string, r: string) => {
    requireContinued(await invokeApplier({ op: "continue-rollback", stack, region: r }));
  };
  const cfnAt = (r: string) =>
    readOnlyCloudFormation(cloudFormationClient({ ...opts, region: r }), (stack) => askApplierToContinue(stack, r));
  const cfn = cfnAt(region);
  const iam = iamClient({ ...opts, transport: windowIamTransport(opts.transport) });
  const sm = secretsManagerClient(opts);
  const sns = snsClient(opts);
  const eks = eksClient(opts);
  const lambda = lambdaClient(opts);
  const aliasReads = { aliases: lambda, versions: lambdaVersionsClient(opts) };
  const partition =
    /^arn:(aws[a-z-]*):/.exec(
      String((context() as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn ?? ""),
    )?.[1] ?? "aws";
  const outputScope = {
    partition,
    region,
    account,
    install: config.installId,
    ...(config.deployRoleSuffix === "V2" ? { deployRoleSuffix: config.deployRoleSuffix } : {}),
  };
  let readContext: unknown;
  let readSession: ReturnType<typeof gateReadClients> | undefined;
  function reader() {
    const invocation = context();
    if (readSession === undefined || invocation !== readContext) {
      readContext = invocation;
      readSession = gateReadClients(opts, outputScope);
    }
    return readSession;
  }
  async function subscriptions(topic: string, token: string | null) {
    return (await reader()).subscriptions(topic, token);
  }

  const outputCfn = outputStackClient(cfn, outputScope, onEcs ? "ecs" : "eks");
  async function stackWithOutputs(name: string) {
    const stack = await describedStack(outputCfn, name, false);
    return (
      stack && {
        ...stackParameters(stack),
        outputs: Object.fromEntries(stack.outputs.map((o) => [o.key, o.value ?? ""])),
      }
    );
  }
  const ownFunction = /:function:([A-Za-z0-9_-]{1,64})(?::|$)/.exec(
    String((context() as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn ?? ""),
  )?.[1];
  // The confirm topic, and the hub's pager topic for the first keeper: the only two the gate may subscribe to.
  const topicArn = (t: ConfirmSubscriptionPlan["topic"] = CONFIRM_TOPIC) =>
    `arn:${partition}:sns:${region}:${account}:${t}`;
  const bucket = releaseBucket(s3, config.releaseBucket);
  async function subscriptionRefused(approval: string) {
    return (await refusedRecord(bucket.gate, approval))?.refusal === "GATE_SNS_SUBSCRIPTION_DECLINED";
  }
  const authority = awsStore(s3, iam, {
    bucket: config.authorityBucket,
    mailbox: null,
    hub_role: HUB_ROLE,
    checkpoint: null,
  });
  async function syncSbomKey(plan?: GatePlan): Promise<GateIssue | null> {
    if (plan && plan.stack !== "hub") return null;
    try {
      const gate = await stackRead(cfn, STACK_NAMES.gate);
      const key = gate?.params.SbomKeyArn;
      if (!key) {
        if (plan?.params.some((p) => p.name === "SbomExport" && p.shown === "yes"))
          return {
            code: "GATE_DRIFT",
            detail: "SBOM export requires a key provisioned by the administrator at installation.",
          };
        return null;
      }
      if (!account || !/^[0-9]{12}$/.test(account)) throw new Error("SBOM_KEY_IDENTITY");
      const base = await stackWithOutputs(STACK_NAMES.base);
      if (
        base?.params.InstallId !== config.installId ||
        base.outputs.SbomKeyArn !== key ||
        !base.outputs.SbomSourceAccount
      )
        throw new Error("SBOM_KEY_IDENTITY");
      const plannedSetting = plan?.params.find((p) => p.name === "SbomExport");
      if (plannedSetting?.source === "pre_genesis") {
        if (plannedSetting.shown !== "no") throw new Error("SBOM_SETTING_UNSIGNED");
        // No person has signed yet. This call can only confirm that the reserved key is still disabled.
        await settleExportKey(exportKeyPort(opts, clock.sleep), { account, region }, key, false, undefined);
        return null;
      }
      const state = await foldLedger();
      if (state.degraded) throw new Error("SBOM_SETTING_UNREAD");
      const effective =
        state.status === "folded" && state.genesis ? await readEffective(estateReads(state), state, now()) : undefined;
      const setting = effective?.rows.find((row) => row.key === "intel.advisories.sbom_export");
      const desired = effective?.params.find((p) => p.stack === "hub" && p.name === "SbomExport")?.value;
      if (effective && desired !== "yes" && desired !== "no") throw new Error("SBOM_SETTING_UNREAD");
      const on = desired === "yes";
      if (plan) {
        const value = (name: string) => plan.params.find((p) => p.name === name)?.shown;
        if (value("SbomExport") !== (on ? "yes" : "no")) throw new Error("SBOM_SETTING_UNSIGNED");
        if (on) {
          if ((value("SbomAdminAccount") || account) !== base.outputs.SbomSourceAccount)
            throw new Error("SBOM_SOURCE_CHANGED");
          return null; // Enable only after the signed workload configuration is present.
        }
      } else if (on) {
        const source = effective?.params.find((p) => p.stack === "hub" && p.name === "SbomAdminAccount")?.value;
        if ((source || account) !== base.outputs.SbomSourceAccount) throw new Error("SBOM_SOURCE_CHANGED");
        const hub = await stackWithOutputs(STACK_NAMES.hub);
        if (
          !hub ||
          !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(hub.status) ||
          hub.params.InstallId !== config.installId ||
          hub.outputs.SbomKeyArn !== key ||
          hub.params.SbomExport !== "yes" ||
          (hub.params.SbomAdminAccount || account) !== base.outputs.SbomSourceAccount
        )
          return null; // The existing signed plan still has to run. It does not authorize a disable.
      }
      await settleExportKey(exportKeyPort(opts, clock.sleep), { account, region }, key, on, setting);
      return null;
    } catch (e) {
      const code = e instanceof Error && /^SBOM_[A-Z_]+$/.test(e.message) ? e.message : "SBOM_KEY_STATE_UNREAD";
      return {
        code: "GATE_DRIFT",
        detail: `${code}: the reserved export key and its approved Inspector source must be verified.`,
      };
    }
  }
  let lastSignInCallbacks: readonly string[] | undefined;
  const recordedGenesisCommitments = new Set<string>();
  async function syncSignIn(
    plan?: { readonly stack: GatePlan["stack"]; readonly params: Readonly<GatePlan["params"]> },
    change?: { sha: string; hash: string },
  ) {
    if (plan && plan.stack !== "edge") return null;
    try {
      const gate = await stackRead(cfn, STACK_NAMES.gate);
      if (!gate?.params.EdgeUserPoolId) {
        if (change) throw new Error("COGNITO_SETTINGS_IDENTITY");
        return null;
      }
      const base = await stackWithOutputs(STACK_NAMES.base);
      if (
        !base ||
        !base.outputs.EdgeUserPoolArn ||
        !base.outputs.EdgeClientId ||
        !base.outputs.EdgeDomain ||
        !["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(base.status) ||
        base.params.InstallId !== config.installId ||
        base.outputs.EdgeUserPoolArn !== gate.params.EdgeUserPoolArn ||
        base.outputs.EdgeUserPoolId !== gate.params.EdgeUserPoolId ||
        base.outputs.EdgeClientId !== gate.params.EdgeClientId ||
        base.outputs.EdgeDomain !== gate.params.EdgeDomain
      )
        throw new Error("COGNITO_SETTINGS_IDENTITY");
      const binding = {
        pool: base.outputs.EdgeUserPoolId,
        arn: base.outputs.EdgeUserPoolArn,
        client: base.outputs.EdgeClientId,
        domain: base.outputs.EdgeDomain,
        region,
        host: base.params.ConsoleHostname ?? "",
        signer: base.params.SigningHostname ?? "",
      };
      const settings = cognitoSettingsPort(opts, clock.sleep);
      const administrator = administratorSignInConfiguration(binding.host);
      if (binding.domain !== `wardensec-edge-${config.installId}`) throw new Error("COGNITO_SETTINGS_IDENTITY");
      const state = await foldLedger();
      if (state.degraded) throw new Error("COGNITO_SETTINGS_UNREAD");
      const row = state.install_records.params.find((p) => p.stack === "edge" && p.name === "PasskeySignIn");
      const edge = await stackRead(cfn, STACK_NAMES.edge);
      const commitment = state.genesis?.commitment ?? null;
      const genesisKey = commitment ? `gate/cognito-genesis/${commitment}.json` : null;
      const synced = await syncCognitoSettings(binding, settings, administrator, paramSha256, {
        state,
        plan,
        change,
        signedBefore: row?.by ? writers.get(state)?.signedBefore.get(`${row.by}:edge.PasskeySignIn`) : undefined,
        edgeParams: edge?.params,
        installId: config.installId,
        hasGenesisReceipt:
          genesisKey && commitment
            ? async () => recordedGenesisCommitments.has(commitment) || (await bucket.gate.get(genesisKey)) !== null
            : undefined,
        recordGenesisReceipt:
          genesisKey && commitment
            ? async () => {
                if (recordedGenesisCommitments.has(commitment)) return;
                if ((await bucket.gate.get(genesisKey)) === null)
                  await bucket.gate.putIfAbsent(genesisKey, new TextEncoder().encode('{"ok":true}'));
                recordedGenesisCommitments.add(commitment);
              }
            : undefined,
      });
      lastSignInCallbacks = synced.callbacks;
      return null;
    } catch (error) {
      const reason =
        error instanceof Error && /^COGNITO_SETTINGS_[A-Z_]+$/.test(error.message)
          ? error.message
          : error instanceof AwsError &&
              error.service === "cognito-idp" &&
              ["AccessDeniedException", "NotAuthorizedException", "InvalidParameterException"].includes(error.code)
            ? `COGNITO_SETTINGS_UNREAD (${error.code})`
            : "COGNITO_SETTINGS_UNREAD";
      return {
        code: "GATE_DRIFT" as const,
        detail: `${reason}: the configured sign-in pool and client did not match the authorized settings.`,
      };
    }
  }
  const elb = elbV2Client(opts);
  async function readEdge() {
    const { items } = await cfn.describeStacks(STACK_NAMES.edge, null);
    const live = items[0];
    if (
      items.length !== 1 ||
      !live ||
      live.stackName !== STACK_NAMES.edge ||
      live.roleArn !== deployRoleArn ||
      !live.tags.some((t) => t.key === "wardensec:install" && t.value === config.installId)
    )
      throw new Error("EdgeTransferIdentity");
    const p = Object.fromEntries(live.parameters.map((x) => [x.key, x.value]));
    const o = Object.fromEntries(live.outputs.map((x) => [x.key, x.value]));
    const groups: [string, string] = [o.ConsoleTargetGroupArn ?? "", o.SignerTargetGroupArn ?? ""];
    if (
      p.InstallId !== config.installId ||
      !o.AlbArn ||
      groups.some((a) => !a) ||
      !/^[1-9][0-9]{0,11}$/.test(p.EdgeGeneration ?? "")
    )
      throw new Error("EdgeTransferIdentity");
    return {
      params: p,
      stack: live.stackId,
      status: live.stackStatus,
      generation: Number(p.EdgeGeneration),
      traffic: p.EdgeTraffic,
      protection: p.EdgeDeletionProtection,
      alb: o.AlbArn,
      groups,
    };
  }
  async function edgeBindingBeforeExecute(plan: GatePlan): Promise<GateIssue | null> {
    if (plan.stack !== "edge") return null;
    const next = plan.params.find((p) => p.name === "EdgeGeneration")?.shown;
    if (!next) return null;
    try {
      const live = await readEdge();
      const pending = await pendingEdgeTransfer(bucket.gate, config.installId);
      const phase = plan.params.find((p) => p.name === "EdgeTraffic")?.shown;
      if (pending) {
        if (
          pending.stack !== live.stack ||
          pending.release !== plan.release_sha256 ||
          !pending.groups.every((g, i) => g === live.groups[i]) ||
          (Number(next) !== pending.to && Number(next) !== pending.from) ||
          (phase === "active" && Number(next) !== pending.to)
        )
          throw new Error("EdgeTransferConflict");
      } else if (Number(next) !== live.generation || phase === "pending") throw new Error("EdgeTransferUnread");
      return null;
    } catch {
      return {
        code: "GATE_DRIFT",
        detail: EDGE_UNVERIFIED,
      };
    }
  }
  async function readEdgeTransfer(intent: EdgeTransfer, release: string): Promise<EdgeTransferRead> {
    const live = await readEdge();
    const [actual, protection, body] = await Promise.all([
      elb.describeTargetGroups(null, intent.groups),
      elb.loadBalancerProtection(live.alb),
      cfn.getTemplate(live.stack, { stage: "Original" }),
    ]);
    if (actual.next || protection === null || live.groups.some((g, i) => g !== intent.groups[i]))
      throw new Error("EdgeTransferUnread");
    return {
      ...live,
      release,
      template: createHash("sha256")
        .update(canonTemplate(Buffer.from(body.templateBody)))
        .digest("hex"),
      settled: ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(live.status),
      protected: protection,
      routing: live.traffic ?? "",
      groups: actual.items.map((g) => ({ arn: g.arn, balancers: g.loadBalancerArns })),
    };
  }
  async function edgeStillPending(release: string | null): Promise<boolean> {
    const pending = await pendingEdgeTransfer(bucket.gate, config.installId);
    if (!pending) return false;
    if (pending.release !== release) return true;
    const read = await readEdgeTransfer(pending, pending.release);
    if (!read.settled || read.routing !== "active") return true;
    return !(await confirmEdgeTransfer(bucket.gate, pending, read));
  }
  const now = hooks.now ?? (() => Date.now());
  const random = hooks.random ?? ((n: number) => new Uint8Array(randomBytes(n)));
  const clock: Clock = {
    now,
    sleep: hooks.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
  };
  const port = cfnPort(cfn);
  const regional = new Map<string, CloudFormationClient>();
  /** CloudFormation in one Region: the home Region's client, or one more for a defend-cluster stack elsewhere. */
  const cfnIn = (r: string): CloudFormationClient => {
    if (r === region) return cfn;
    let c = regional.get(r);
    if (c === undefined) {
      c = cfnAt(r);
      regional.set(r, c);
    }
    return c;
  };
  /** Deletes a change set of the gate's own that will not be executed, in the Region its ARN names. */
  const discardByArn = (arn: string, name: string) =>
    discardChangeSet(cfnPort(cfnIn(CHANGE_SET_REGION.exec(arn)?.[1] ?? region)), arn, name);
  const builtInRoot = (hooks.builtInRoot !== undefined ? hooks.builtInRoot : builtInRootBytes()) ?? new Uint8Array();
  const deployRoleArn = deployRoleArnOf(outputScope);
  const timeLeftMs = () => {
    const now = context();
    const f = (now as { getRemainingTimeInMillis?: unknown } | null)?.getRemainingTimeInMillis;
    return typeof f === "function" ? Number(f.call(now)) : Number.POSITIVE_INFINITY;
  };
  const rawWindow = gateWindowPort({
    ...clock,
    iam,
    lambda,
    cfnIn,
    partition,
    account,
    random,
    policyScope: windowPolicyScope(config.installedHosting.hosting),
    ...(config.deployRoleSuffix === "V2" ? { roleGeneration: "2" as const } : {}),
    ...(reports.fuseDrift ? { reportFuseDrift: reports.fuseDrift } : {}),
  });
  const legacyJournal = windowJournal(s3, config.releaseBucket);
  const pageWindow = async (message: string) => {
    await sns.publish(topicArn(PAGER_TOPIC), message, { subject: "Deployment window cleanup" });
  };
  const legacyRing = gateWindowMaintenance(rawWindow, legacyJournal, timeLeftMs, reports.deployWindow, pageWindow);
  const maintenance = async (scheduled = false) => {
    if (config.deployRoleSuffix !== "V2") return legacyRing;
    if (config.releaseBucket !== `wardensec-release-${account}-${config.installId}`)
      throw new Error("The configured deployment window bucket names another installation.");
    const estate = await lambdaCloseWindow({
      raw: rawWindow,
      cfn,
      iam,
      scope: outputScope,
      s3: s3Client({ ...opts, expectedBucketOwner: account }),
      credentials: opts.credentials,
      context: { getRemainingTimeInMillis: () => lambdaRemainingTime(context()) },
      verifyApproval() {
        return Promise.reject(new Error("The maintenance sweep cannot claim a deploy close."));
      },
    });
    if (scheduled) await estate.maintain({ waitForClose: true });
    return gateWindowMaintenance(
      rawWindow,
      legacyJournal,
      timeLeftMs,
      reports.deployWindow,
      pageWindow,
      closeActiveJournal(estate),
      async (head) => {
        await estate.verifyMaintenance(await estate.journal.current(head));
      },
      async (head, request) => {
        await estate.verifyMaintenance(await estate.journal.current(head), { request });
      },
    );
  };
  const ring = async (scheduled?: boolean) => (await maintenance()).ring(scheduled);
  const sweepRing = async () => (await maintenance()).sweepRing();
  const frozenWindow = async (sweep: boolean, defendPoll = false) =>
    (await maintenance(sweep)).frozenWindow(
      sweep,
      defendPoll
        ? async (plan) => {
            const state = await foldLedger();
            const input = reads.get(state);
            if (!input || installationHold(state)) return null;
            const { first, following } = signedDefendStages(state, input);
            const stage = following ?? first;
            return stage?.status === "applied" &&
              stage.approvalSha256 === plan &&
              !stage.historical &&
              now() < stage.deployment.expires_ms
              ? stage.deployment.stage
              : null;
          }
        : undefined,
    );
  async function ownedWatchGlobal(release: VerifiedRelease) {
    const expected = release.text.canon.find((line) => line.name === templateFile("hubGlobal"));
    if (expected === undefined) throw new Error("the signed release has no global watchers template");
    const cloud = cfnIn(GLOBAL_REGION);
    const name = STACK_NAMES.hubGlobal;
    const page = await cloud.describeStacks(name, null).catch((error: unknown) => {
      if (error instanceof AwsError && error.code === "ValidationError") return null;
      throw error;
    });
    if (page === null || (page.next === null && page.items.length === 0)) return null;
    const row = page.items[0];
    const prefix = `arn:${partition}:cloudformation:${GLOBAL_REGION}:${account}:stack/${name}/`;
    if (
      page.next !== null ||
      page.items.length !== 1 ||
      row === undefined ||
      row.stackName !== name ||
      !row.stackId.startsWith(prefix) ||
      !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(row.stackId.slice(prefix.length)) ||
      row.roleArn !== deployRoleArn ||
      row.tags.filter((tag) => tag.key === "wardensec:install").length !== 1 ||
      !row.tags.some((tag) => tag.key === "wardensec:install" && tag.value === config.installId) ||
      !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(row.stackStatus)
    )
      throw new Error("the existing A07 stack could not be verified");
    const [original, processed] = await Promise.all([
      cloud.getTemplate(row.stackId, { stage: "Original" }),
      cloud.getTemplate(row.stackId, { stage: "Processed" }),
    ]);
    const bytes = Buffer.from(original.templateBody);
    const canonical = canonTemplate(bytes);
    if (
      createHash("sha256").update(canonical).digest("hex") !== expected.sha256 ||
      !canonical.equals(canonTemplate(Buffer.from(processed.templateBody)))
    )
      throw new Error("the A07 template has not been staged by setup");
    const params = Object.fromEntries(row.parameters.map(({ key, value }) => [key, value]));
    const declared = defaultsOf(parseTemplateStrict(bytes));
    if (
      row.parameters.length !== declared.size ||
      ![...declared.keys()].every((name) => typeof params[name] === "string") ||
      params.GlobalRegion !== GLOBAL_REGION ||
      (params[RECON_GLOBAL_PARAM] !== "" && params[RECON_GLOBAL_PARAM] !== region)
    )
      throw new Error("the A07 parameters could not be verified");
    return {
      id: row.stackId,
      status: row.stackStatus,
      role: row.roleArn,
      install: config.installId,
      params: params as Record<string, string>,
    };
  }

  /** Compare a deployment to live state without creating a change set or opening a Deploy window. */
  async function inspectStack(cloud: CloudFormationClient, input: CfnPlanInput): Promise<CfnPlanResult> {
    const result = {
      change_set_arn: null,
      change_set_name: null,
      template: { file: input.file.name, raw_sha256: input.file.sha256, matched: null },
      changes_sha256: null,
      changes: [],
    };
    const pending = (detail: string): CfnPlanResult => ({
      ...result,
      refusals: [{ code: "GATE_EXECUTE_PENDING", detail }],
    });
    const live = await describedStack(cloud, input.stackName, false);
    if (
      live === null ||
      live.stackName !== input.stackName ||
      live.roleArn !== input.deployRoleArn ||
      !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(live.stackStatus) ||
      live.parameters.length !== input.params.length ||
      !input.params.every(({ name, value }) => live.parameters.some((p) => p.key === name && p.value === value))
    ) {
      return pending("The live stack does not match these parameters. Deployment requires approval.");
    }
    const [original, processed] = await Promise.all([
      cloud.getTemplate(live.stackId, { stage: "Original" }),
      cloud.getTemplate(live.stackId, { stage: "Processed" }),
    ]);
    if (
      !canonMatches(input.file.name, Buffer.from(original.templateBody), input.canon) ||
      !canonMatches(input.file.name, Buffer.from(processed.templateBody), input.canon)
    ) {
      return pending("The live template does not match the verified release. Deployment requires approval.");
    }
    return {
      ...result,
      template: { ...result.template, matched: "canon" },
      changes_sha256: createHash("sha256").update(canonicalJson([])).digest("hex"),
      refusals: [],
    };
  }

  const unsignedStackApply: ApplyDeps["window"] = async () => ({
    ok: false,
    issue: { code: "GATE_EXECUTE_PENDING", detail: "A signed deployment is required to change this stack." },
  });

  async function prepareSignedSignIn(state: FoldState, intent: DeploymentIntent, request: DeploymentRequest) {
    if (intent.target.kind !== "stack" || intent.target.name !== STACK_NAMES.edge) return null;
    const input = reads.get(state);
    if (input === undefined) return null;
    // The fold takes whole seconds only.
    const at = Math.floor(now() / 1000) * 1000;
    const approval = deploymentApproval(
      input,
      { early: at, late: at },
      request.approval_sha256,
      request.intent_hashes,
      intent,
    );
    const signed = approval?.settings?.find(({ stack, name }) => stack === "edge" && name === "PasskeySignIn");
    if (!signed) return null;
    const live = await readStartingState(cfn, intent);
    const plan = {
      stack: "edge",
      params: [
        {
          name: "PasskeySignIn",
          class: "keeper",
          source: "signed",
          shown: signed.shown,
          value_sha256: signed.after_sha256,
          record_ref: request.approval_sha256,
        },
      ],
    } as const;
    if (signed.shown !== intent.parameters.PasskeySignIn || live === null || live.stack_id === null)
      return { code: "GATE_PLAN_STALE", detail: "The approved sign-in starting values could not be read." } as const;
    if (live.parameters.PasskeySignIn === signed.shown) return syncSignIn(plan);
    if (startingStateSha256(live) !== intent.before_sha256)
      return { code: "GATE_PLAN_STALE", detail: "The approved sign-in starting values changed." } as const;
    return syncSignIn(plan, { sha: request.approval_sha256, hash: signed.before_sha256 });
  }

  const signInUnread = (op: "deploy" | "reconcile") => (error: unknown) => {
    logSignInUnread(op, error);
    return {
      code: "GATE_PARAM_NOT_READ",
      detail: "The approved sign-in configuration could not be read.",
    } as const;
  };

  /** One read of the ledger, folded as the adopted release folds it (ledger-fold.ts). */
  // Each answer's own input, so concurrent folds never pair one read's prints with another's state.
  const reads = new WeakMap<FoldState, FoldInput>();
  const readLedger = ledgerFolder({
    authority,
    objects: bucket.objects,
    authorityBucket: config.authorityBucket,
    account,
    now,
    onRead: (input, state) => {
      reads.set(state, input);
    },
  });
  const writers = new WeakMap<FoldState, Awaited<ReturnType<typeof signedRecordWriterParams>>>();
  const independentDeployments = new WeakMap<FoldState, ReadonlySet<string>>();
  const currentRefusals = new WeakMap<FoldState, JournalRecord[]>();
  type ReleaseApproval = ReturnType<typeof keeperReleaseApprovals>[number];
  const finishedAdoptions = new WeakMap<FoldState, string>();
  const signedReleaseDeployment = (state: FoldState, input: FoldInput) =>
    keeperReleaseDeployment(state, input, finishedAdoptions.get(state) ?? null);
  /** The earlier approvals of the plan that `current` carries out now, the newest first. */
  const earlierAdoptions = (state: FoldState, current: string): readonly string[] => {
    const input = reads.get(state);
    const approvals = input === undefined ? [] : keeperReleaseApprovals(state, input);
    const at = approvals.findIndex(({ approvalSha256 }) => approvalSha256 === current);
    return at < 0 ? [] : approvals.slice(at + 1).map(({ approvalSha256 }) => approvalSha256);
  };
  const adoptionFinished = new Map<string, Promise<boolean>>();
  let finishedDuring: unknown;
  /** Whether this approval alone holds the applier's receipt for every operation of its plan. */
  async function readAdoptionFinished({ approvalSha256, releaseSha256, commitment }: ReleaseApproval) {
    const review = await loadDeploymentReview(bucket.release, releaseSha256, commitment).catch(() => null);
    if (review === null) return false;
    for (const intent of review.intents)
      if ((await readDeploymentEvidence(approvalSha256, intent)).evidence === null) return false;
    return true;
  }
  /** The first approval that finished the adopted release's plan. One approval needs no read. */
  async function readFinishedAdoption(state: FoldState, input: FoldInput): Promise<string | null> {
    const approvals = keeperReleaseApprovals(state, input);
    if (approvals.length < 2) return null;
    if (context() !== finishedDuring) adoptionFinished.clear();
    finishedDuring = context();
    for (const approval of [...approvals].reverse()) {
      const { approvalSha256 } = approval;
      const read = adoptionFinished.get(approvalSha256) ?? readAdoptionFinished(approval);
      adoptionFinished.set(approvalSha256, read);
      if (await read) return approvalSha256;
    }
    return null;
  }
  /** Whether the applier closed this operation without an update. */
  const closedUnapplied = (read: Awaited<ReturnType<typeof readDeploymentEvidence>>) =>
    "negative" in read || ("legacy" in read && read.legacy);
  /**
   * What happened to one operation of the adopted release's plan. When the plan was signed again before it finished, the
   * receipt of an earlier approval still counts, and an update sent under one must settle before anything else is sent.
   */
  async function readReleaseEvidence(state: FoldState, approval: string, intent: DeploymentIntent) {
    const own = await readDeploymentEvidence(approval, intent);
    if (own.evidence !== null) return own;
    for (const earlier of earlierAdoptions(state, approval)) {
      const read = await readDeploymentEvidence(earlier, intent);
      if (read.evidence !== null) return read;
      if (!closedUnapplied(read) && !read.submissionOpen)
        return { status: "pending", evidence: null, submissionOpen: false } as const;
    }
    return own;
  }
  async function failureFromEvidence(
    state: FoldState | null,
    approval: string,
    expected?: Iterable<DeploymentIntent>,
    code: GateCode = "GATE_CHANGE_SET_FAILED",
    hash?: string,
  ) {
    const input = state && reads.get(state);
    const intents = expected ? [...expected] : state && input ? refusedParameterIntents(state, input, approval) : [];
    if (hash && state && input && !intents.some((intent) => deploymentIntentSha256(intent) === hash)) {
      const signed = signedScopeBody(state, input, approval);
      if (typeof signed.release_sha256 === "string" && typeof signed.deployment_intents_sha256 === "string") {
        const review = await loadDeploymentReview(
          bucket.release,
          signed.release_sha256,
          signed.deployment_intents_sha256,
        );
        if (review) intents.push(...review.intents);
      }
    }
    if (!intents.length) {
      const cached = await bucket.gate.get(`gate/applier/channel-intents/${approval}.json`);
      const tuple = cached && readDeploymentIntent(Buffer.from(cached).toString());
      if (tuple) intents.push(tuple);
    }
    for (const intent of intents) {
      if (hash && deploymentIntentSha256(intent) !== hash) continue;
      const observation = await readDeploymentEvidence(approval, intent);
      if ("negative" in observation && verifiesRefusal(observation.negative, approval, code, hash))
        return observation.negative;
    }
    return null;
  }
  async function unreadRefusal(state: FoldState | null, row: JournalRecord | null) {
    if (!row || (row.authority !== "applier" && row.refusal !== "GATE_CHANGE_SET_FAILED")) return false;
    const proof = await failureFromEvidence(state, row.record_sha256, undefined, row.refusal, row.proving_intent).catch(
      () => null,
    );
    return !verifiesRefusal(proof, row.record_sha256, row.refusal, row.proving_intent);
  }
  async function recordRefusal(state: FoldState, sha: string, code: GateCode, authority: RefusalAuthority | null) {
    const witness = authority === gateDecision ? null : authority;
    const kind = state.decisions.find((d) => d.body_sha256 === sha)?.kind;
    const proof =
      code === "GATE_CHANGE_SET_FAILED"
        ? verifiesTerminalFailure(witness, sha)
          ? witness
          : await failureFromEvidence(state, sha)
        : authority;
    const r = await refuseRecord(
      bucket.gate,
      sha,
      code,
      kind === "install.params" || kind === "witness.channels",
      proof,
    );
    const current = currentRefusals.get(state) ?? [];
    if (!current.some((row) => row.record_sha256 === sha)) current.push(r);
    currentRefusals.set(state, current);
    const rows = writers.get(state)?.refusals;
    if (rows && !rows.some((row) => row.record_sha256 === sha)) rows.push(r);
  }
  async function noticeAlarmAddition(record: string): Promise<boolean> {
    const key = `gate/alert-addition-accepted/${record}.json`;
    try {
      if ((await bucket.gate.get(key)) === null) {
        const accepted = await sns.publish(topicArn(PAGER_TOPIC), ALERT_ADDITION_WORDS.message, {
          subject: ALERT_ADDITION_WORDS.subject,
        });
        await bucket.gate.putIfAbsent(key, Buffer.from(JSON.stringify({ id: accepted.messageId, at: now() })));
      }
      return true;
    } catch {
      return false;
    }
  }
  const appliedChannelRecords = (s: FoldState) =>
    s.decisions
      .filter((d) => d.kind === "witness.channels" && d.status === "applied" && !d.notice_held)
      .sort((a, b) => (a.effective_at ?? a.lm) - (b.effective_at ?? b.lm));
  const recipientRecord = (s: FoldState) => appliedChannelRecords(s).at(-1)?.body_sha256 ?? null;
  const openChannels = (state: FoldState) => {
    const current = recipientRecord(state);
    return channelOpeningReader(
      bucket.get,
      state,
      async (sha) => sha === current && (await refusedRecord(bucket.gate, sha)) !== null,
    );
  };
  async function persistRecipientRefusal(state: FoldState, issue: GateIssue, authority: RefusalAuthority) {
    const source = recipientRecord(state);
    if (source !== null) {
      await recordRefusal(state, source, issue.code, authority);
      writers.get(state)?.held.set("hub.AlertTopicSubscriptions", "fixed");
      writers.get(state)?.held.set("hub.NoticeTopicSubscriptions", "fixed");
    }
  }
  const recipientRefusal = (state: FoldState, issue: GateIssue) => persistRecipientRefusal(state, issue, gateDecision);
  const preserveSlots = (s: FoldState) => writers.get(s)?.held.get("hub.AlertTopicSubscriptions") === "fixed";
  async function foldLedger(writeDecisions = false): Promise<FoldState> {
    const raw = await readLedger();
    // Judge the lifecycle on the verified raw fold, before the writer can finish unrelated
    // parameter obligations against prerequisites that retirement has already removed.
    const held = raw.status === "folded" && raw.degraded === null && installationHold(raw) !== null;
    const input = reads.get(raw);
    if (!input) throw new Error("missing ledger input");
    const result = await signedRecordWriterParams(
      raw,
      input,
      onEcs,
      bucket.gate,
      (sha) => readParamsOf(bucket.objects, sha),
      async (stack) => {
        const live = await stackRead(cfn, GATE_STACK_NAMES[stack]);
        return live?.params.InstallId === config.installId
          ? { params: live.params, settled: SETTLED_STATUSES.has(live.status) }
          : null;
      },
      writeDecisions && !held,
    );
    const channelRecords = appliedChannelRecords(raw);
    const refusedChannels: JournalRecord[] = [];
    for (const d of channelRecords) {
      const refusal = await refusedRecord(bucket.gate, d.body_sha256);
      if (refusal) refusedChannels.push(refusal);
    }
    if (refusedChannels.some((r) => r.record_sha256 === channelRecords.at(-1)?.body_sha256)) {
      result.held.set("hub.AlertTopicSubscriptions", "fixed");
      result.held.set("hub.NoticeTopicSubscriptions", "fixed");
    }
    const independent = new Set(
      keeperDeploymentRequests(result.state, input).map((request) => request.approval_sha256),
    );
    const recipient = keeperChannelDeployment(result.state, input);
    if (recipient !== null) independent.add(recipient.approval);
    independentDeployments.set(result.state, independent);
    for (const row of result.state.install_records.params) {
      if (row.by !== null && independent.has(row.by)) result.held.set(`${row.stack}.${row.name}`, "fixed");
    }
    result.refusals.push(...refusedChannels);
    writers.set(result.state, result);
    reads.set(result.state, input);
    const finished = await readFinishedAdoption(result.state, input);
    if (finished !== null) finishedAdoptions.set(result.state, finished);
    return result.state;
  }
  /** A degraded fold's cause and commitment prints: reported, and said in the refusal's words. */
  const degradedOf = (state: FoldState): string => {
    const prints = commitmentPrints(reads.get(state) ?? null);
    const cause = state.degraded_cause ?? state.degraded ?? "not_folded";
    reports.foldDegraded?.({ cause, ...prints });
    return degradedWords(cause, prints);
  };

  /** Per operation: every release it loads, once. */
  function releases() {
    const cache = new Map<string, Promise<LoadResult>>();
    const load = (sha: string, index_chain: readonly string[]) => {
      const key = `${sha} ${index_chain.join(",")}`;
      let p = cache.get(key);
      if (p === undefined) {
        p = loadRelease(bucket.release, {
          release_sha256: sha,
          index_chain,
          builtInRoot,
          allowTestRoots: hooks.allowTestRoots === true,
          now: null,
          allowCandidate: false,
        });
        cache.set(key, p);
      }
      return p;
    };
    const loaded = new Map<string, Loaded>();
    /** Why a release is not in `loaded`, as the newest attempt found it. */
    const refused = new Map<string, Exclude<Deliverable, { ok: true }>>();
    const full = async (sha: string, index_chain: readonly string[] = []): Promise<Loaded | GateIssue> => {
      try {
        const r = await allowed(sha, index_chain);
        if ("code" in r) refused.set(sha, { ok: false, unread: false, why: r.detail });
        return r;
      } catch (e) {
        refused.set(sha, { ok: false, unread: true });
        throw e;
      }
    };
    const allowed = async (sha: string, index_chain: readonly string[]): Promise<Loaded | GateIssue> => {
      const held = loaded.get(sha);
      if (held !== undefined) return held;
      const r = await load(sha, index_chain);
      if (!r.ok) return { code: r.code, detail: r.detail };
      const line = r.release.text.files.find((f) => f.name === "params.json");
      const bytes = line === undefined ? null : await bucket.get(releaseObjectKey(line.sha256));
      const json =
        bytes !== null && line !== undefined && fileMatches("params.json", bytes, line) ? manifestJson(bytes) : null;
      const out: Loaded = {
        release: r.release,
        facts: releaseFacts(r.release),
        index_minimum: r.index.minimum,
        params: readParamsManifest(json),
        neverReplace: neverReplaceOf(json),
      };
      loaded.set(sha, out);
      return out;
    };
    // Kept apart from `loaded`, which is what may be planned and delivered.
    const past = new Map<string, SignedRelease>();
    /**
     * A release that was adopted before or runs now. One the newest index refuses (revoked, withdrawn, below the
     * minimum) is read by its signatures alone: history cannot change, so it must never stop the move off that release.
     */
    const history = async (sha: string): Promise<SignedRelease | GateIssue> => {
      const now = await full(sha).catch(() => null);
      if (now !== null && !("code" in now)) return now;
      const held = past.get(sha);
      if (held !== undefined) return held;
      const r = await verifyStocked(bucket.release, sha, builtInRoot, hooks.allowTestRoots === true);
      if (!r.ok) return { code: r.code, detail: r.detail };
      const out: SignedRelease = { release: r.release, facts: releaseFacts(r.release) };
      past.set(sha, out);
      return out;
    };
    const known = (sha: string): SignedRelease | undefined => loaded.get(sha) ?? past.get(sha);
    const all = (): ReadonlyMap<string, SignedRelease> => new Map<string, SignedRelease>([...past, ...loaded]);
    const deliverable = (sha: string): Deliverable =>
      loaded.has(sha) ? { ok: true } : (refused.get(sha) ?? { ok: false, unread: true });
    return { full, loaded, history, known, all, deliverable };
  }

  /** The release the ledger's binding adoption names, as the gate's fold holds it; null when there is none. */
  const adoptedOf = (state: FoldState): string | null => state.trust.adopted?.release_sha256 ?? null;

  async function enabledRegionNames() {
    const regions = await collectPages(
      (token) => accountClient(opts).listRegions({ statuses: ["ENABLED", "ENABLED_BY_DEFAULT"] }, token),
      { maxPages: 10, maxItems: 100 },
    );
    return regions.map((r) => r.regionName).sort();
  }

  /** The estate reads the derivers take (the bell's), under one fold: each read fails quiet to null. */
  const estateReads = (state: FoldState): EffectiveReads => ({
    homeRegion: config.homeRegion,
    clusterArn: config.clusterArn,
    onEcs,
    enabledRegions: enabledRegionNames,
    channelOpening: openChannels(state),
    pushStaged: { get: bucket.get },
    principals,
    preserveSlots,
    stacks: BELL_STACKS,
    live: (stack) => liveOf(cfn, stack),
    stackStatus: (stack) => statusOf(cfn, stack),
  });

  /** the hub account's IAM roles and users by unique id, bounded; a protected identity named by id resolves here. */
  async function principals(): Promise<ReadonlyMap<string, string>> {
    const out = new Map<string, string>();
    const { iam: inventory } = await reader();
    const roles = await collectPages((t) => inventory.listRoles(null, t), {
      maxPages: MAX_PRINCIPAL_PAGES,
      maxItems: 20_000,
    });
    for (const r of roles) out.set(r.roleId, r.arn);
    const users = await collectPages((t) => inventory.listUsers(null, t), {
      maxPages: MAX_PRINCIPAL_PAGES,
      maxItems: 20_000,
    });
    for (const u of users) out.set(u.userId, u.arn);
    return out;
  }

  async function deploymentNetwork(): Promise<string[] | null> {
    if (!onEcs) {
      const cluster = await eks.describeCluster(config.clusterArn.split("/").at(-1) ?? "");
      if (
        cluster.arn !== config.clusterArn ||
        !cluster.vpcId ||
        !cluster.clusterSecurityGroupId ||
        !cluster.subnetIds.length
      )
        return null;
      return [
        `Cluster: ${cluster.arn}`,
        `VpcId: ${cluster.vpcId}`,
        `Security group: ${cluster.clusterSecurityGroupId}`,
        ...[...cluster.subnetIds].sort().map((id) => `Subnet: ${id}`),
      ];
    }
    const runtime = await stackWithOutputs(STACK_NAMES.runtime);
    const outputs = ["VpcId", "AppSubnetIds", "ProxySubnetId", "PrivateRouteTableIds", "NatEgressCidrs"];
    if (!runtime || outputs.some((name) => !runtime.outputs[name])) return null;
    return outputs.map((name) => `${name}: ${runtime.outputs[name]}`);
  }

  async function deploymentFacts(targets: readonly string[] | undefined): Promise<GenesisDeployment["facts"] | null> {
    const [hub, network, defend] = await Promise.all([
      stackWithOutputs(STACK_NAMES.hub),
      deploymentNetwork(),
      stackRead(cfn, STACK_NAMES.defend),
    ]);
    if (hub === null || network === null) return null;
    const profileName = hub.outputs.CodeSigningProfileName;
    const signingConfig = hub.outputs.CodeSigningConfigArn;
    if (!profileName || !signingConfig) return null;
    const at = outputScope;
    if (!targets) return null;
    const path = signedDeploymentPath(
      at,
      { profile: signingProfileArn(at, profileName), config: signingConfig },
      targets,
    );
    const access = await deploymentAccess((await reader()).iam, path, outputScope, {
      budgetMs: Math.min(8 * 60_000, timeLeftMs() - 60_000),
    });
    const alarm_targets = [
      ...new Set(
        [hub.params.PagerEndpoint ?? "", ...(hub.params.AlertTopicSubscriptions ?? "").split(",")].filter(
          (address) => address !== "",
        ),
      ),
    ].sort();
    return {
      ...access,
      path_targets: targets,
      alarm_targets,
      concurrency: defend?.params.ReserveConcurrency === "yes" ? "reserved" : "shared",
      network,
    };
  }

  async function previewDefend(targets: readonly string[]): Promise<GateResponse> {
    const facts = await deploymentFacts(targets).catch(() => null);
    const deployment =
      facts === null
        ? null
        : readGenesisDeployment({
            facts,
            sha256: deploymentSha256(facts),
          } as unknown as AuthorityJson);
    return deployment === null
      ? refused("readback", "GATE_PARAM_NOT_READ", "The install service could not read Defend deployment facts.")
      : { ok: true, op: "readback", deployment };
  }

  /** the reads the gate derives the Defend stacks' parameters from, each over its own client. */
  const defendReads: DefendEstateReads = {
    stack: (name, read) => (read === "outputs" ? stackWithOutputs(name) : stackRead(cfn, name)),
    async verifierSettled(changedAt) {
      const page = await cfn.describeStackEvents(DEFEND_STACK_NAME, null);
      const last = page.items.find(
        (event) => event.resourceType === "AWS::CloudFormation::Stack" && event.logicalResourceId === DEFEND_STACK_NAME,
      );
      return (
        last?.timestamp != null &&
        last.timestamp.getTime() >= changedAt &&
        ["UPDATE_COMPLETE", "CREATE_COMPLETE"].includes(last.resourceStatus ?? "") &&
        now() - last.timestamp.getTime() >= 15 * 60_000
      );
    },
    async cluster(name) {
      const c = await eks.describeCluster(name);
      return { vpcId: c.vpcId, subnetIds: c.subnetIds };
    },
    async subnetCidrs(ids) {
      const { ec2 } = await reader();
      const subnets = await collectPages((t) => ec2.describeSubnets({ ids }, t), { maxPages: 10, maxItems: 1000 });
      if (subnets.length !== ids.length || new Set(subnets.map((s) => s.subnetId)).size !== ids.length)
        throw new Error("Incomplete EKS subnet inventory");
      return new Map(subnets.map((x) => [x.subnetId, x.cidrBlock ?? ""]));
    },
    async routeTables(vpcId) {
      const { ec2 } = await reader();
      return collectPages((t) => ec2.describeRouteTables(vpcId, t), { maxPages: 10, maxItems: 1000 });
    },
    async natAddresses(vpcId) {
      const { ec2 } = await reader();
      const nats = await collectPages(
        (t) => ec2.describeNatGateways({ filters: [{ name: "vpc-id", values: [vpcId] }] }, t),
        { maxPages: 10, maxItems: 1000 },
      );
      return nats
        .filter((n) => n.state === "available")
        .flatMap((n) => n.addresses.map((a) => a.publicIp ?? ""))
        .filter((a) => a !== "");
    },
    async ownRuntimeVersionArn() {
      if (ownFunction === undefined) return null;
      return (await lambda.getFunctionConfiguration(ownFunction)).runtimeVersionArn;
    },
    async listSigned(signedBucket, prefix) {
      const out: { key: string; lastModified: Date }[] = [];
      let token: string | undefined;
      for (let i = 0; i < 10; i += 1) {
        const page = await s3.listObjects(signedBucket, { prefix, continuationToken: token });
        out.push(...page.entries.map((e) => ({ key: e.key, lastModified: e.lastModified })));
        if (!page.truncated || page.nextContinuationToken === null) return out;
        token = page.nextContinuationToken;
      }
      throw new RangeError("the signed prefix lists more than ten pages");
    },
    getSigned: (signedBucket, key) => s3.getObject(signedBucket, key, { maxBytes: 50 * 1024 * 1024 }),
  };

  /** The facts the Defend reads take from the gate itself: its fold and the adopted release. */
  function defendFacts(state: FoldState, adopted: Loaded): DefendEstateFacts {
    const file = (name: string) => adopted.release.text.files.find((f) => f.name === name)?.sha256 ?? null;
    return {
      account: account as string,
      region,
      installId: config.installId,
      releaseBucket: config.releaseBucket,
      release: {
        name: adopted.release.text.release,
        verifierSha256: file("wardensec-verifier.zip"),
        fenceWriterSha256: file("wardensec-fence-writer.zip"),
      },
      genesisSha256: state.install?.genesis_hash ?? null,
      ownClusterArn: onEcs || ownClusterArn(state, config.clusterArn) !== config.clusterArn ? null : config.clusterArn,
      onEcs,
      signingHost: state.install?.signing_rp_id ?? null,
    };
  }

  const defendReviewKey = (commitment: string) => `gate/defend-deployment/${commitment}.json`;

  const appliedReply = (response: string | null) =>
    response === '{"ok":true}' ||
    response === '{"ok":false,"code":"APPLIER_ALREADY_APPLIED"}' ||
    response ===
      '{"ok":false,"code":"APPLIER_ALREADY_APPLIED","detail":"This change was applied by an earlier attempt. The approval is closed to further sends."}';
  const defendStageRank = ({ target }: DeploymentIntent) =>
    target.name === STACK_NAMES.defend
      ? 0
      : target.name === STACK_NAMES.memberDefend
        ? 1
        : target.name === STACK_NAMES.hub
          ? 3
          : 2;

  async function readDefendReview(stage: SignedDefendStage) {
    const commitment = stage.deployment.deployment_intents_sha256;
    const bytes = await bucket.gate.get(defendReviewKey(commitment)).catch(() => null);
    const review = bytes === null ? null : readDeploymentReview(bytes, stage.deployment.release_sha256);
    return review?.commitment === commitment ? review : null;
  }

  async function targetState({
    target,
    region,
    parameters,
  }: DeploymentIntent): Promise<"settled" | "in-progress" | "unsettled"> {
    const reader = cfnIn(region);
    if (target.kind === "stack") {
      const held = await reader.describeStacks(target.name, null);
      const live = held.items[0];
      if (held.next !== null || held.items.length !== 1 || live?.stackName !== target.name) return "unsettled";
      if (live.stackStatus.endsWith("_IN_PROGRESS")) return "in-progress";
      if (target.name === STACK_NAMES.cluster && parameters.DefendEnabled === "yes") {
        for (const key of [
          "InstallId",
          "ClusterName",
          "DefendEnabled",
          "ClusterSecurityGroupId",
          "VerifierSecurityGroupId",
        ]) {
          const seen = live.parameters.filter((p) => p.key === key);
          if (!parameters[key] || seen.length !== 1 || seen[0]?.value !== parameters[key]) return "unsettled";
        }
      }
      return /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(live.stackStatus) ? "settled" : "unsettled";
    }
    const statuses = await Promise.all(
      target.accounts.map((account) =>
        reader.describeStackInstance(target.stackset_id, account, target.instance_region ?? region),
      ),
    );
    return statuses.every(({ status }) => status === "CURRENT") ? "settled" : "unsettled";
  }

  async function targetSettled(intent: DeploymentIntent): Promise<boolean> {
    return (await targetState(intent).catch(() => "unsettled")) === "settled";
  }

  async function readDeploymentEvidence(approval: string, intent: DeploymentIntent, verifyStart = false) {
    if (await subscriptionRefused(approval).catch(() => true))
      return { status: "pending", evidence: null, submissionOpen: false } as const;
    const remaining = timeLeftMs() - 5000;
    if (remaining <= 0) return Promise.resolve({ status: "pending", evidence: null, submissionOpen: false } as const);
    return readVerifiedDeployment(Math.min(remaining, 890_000), approval, intent, verifyStart);
  }

  async function deploymentOutcome(approval: string, intent: DeploymentIntent) {
    return (await readDeploymentEvidence(approval, intent)).status;
  }

  /**
   * An update can fail and leave its own rollback unfinished. CloudFormation then takes no new update of that stack.
   * The applier continues such a rollback only with its own record of the update and of the state before it, and a
   * refusal changes nothing.
   */
  async function continueFailedRollback({ target, region: at }: DeploymentIntent): Promise<void> {
    if (target.kind !== "stack") return;
    const live = await describedStack(cfnIn(at), target.name, false);
    if (live?.stackStatus !== "UPDATE_ROLLBACK_FAILED") return;
    if (!(await claimRollbackRequest(bucket.gate, live.stackId, now()))) return;
    await askApplierToContinue(target.name, at);
  }

  /** A refused or failed request must not stop the pass. The log names the stack that still waits. */
  const continueOrLog = (intent: DeploymentIntent) =>
    continueFailedRollback(intent).catch((error: unknown) =>
      logRollbackNotContinued({ stack: intent.target.name, region: intent.region }, error),
    );

  const appliedStatus = (status: string) => status === "applied" || status === "already-current";
  async function readAppliedReply(approval: string, intent: DeploymentIntent): Promise<boolean> {
    return appliedStatus(await deploymentOutcome(approval, intent));
  }
  async function readReleaseApplied(state: FoldState, approval: string, intent: DeploymentIntent): Promise<boolean> {
    return appliedStatus((await readReleaseEvidence(state, approval, intent)).status);
  }

  const baselines = new WeakMap<FoldState, Map<GateStack, Promise<SignedBaseline>>>();
  function signedBaseline(state: FoldState, stack: GateStack): Promise<SignedBaseline> {
    const held = baselines.get(state) ?? new Map<GateStack, Promise<SignedBaseline>>();
    baselines.set(state, held);
    const input = reads.get(state);
    const read =
      held.get(stack) ??
      releaseBaseline(state, stack, input === undefined ? [] : effectiveReleasePlans(state, input), {
        async intents({ releaseSha256, commitment }) {
          if (commitment === null) return null;
          return (await loadDeploymentReview(bucket.release, releaseSha256, commitment))?.intents ?? null;
        },
        async outcome(approval, intent) {
          const seen = await readDeploymentEvidence(approval, intent);
          if (seen.evidence !== null) return "applied";
          const unsent = seen.submissionOpen === true && !("claimed" in seen && seen.claimed);
          return unsent || closedUnapplied(seen) ? "not-applied" : "sent";
        },
      });
    held.set(stack, read);
    return read;
  }

  async function signedReleaseStacksSettled(
    state: FoldState,
    sha: string,
    stage: "before-edge" | "edge" | "all" = "all",
  ): Promise<boolean> {
    const input = reads.get(state);
    if (input === undefined) return false;
    const approval = signedReleaseDeployment(state, input);
    if (approval === null || approval.releaseSha256 !== sha) return true;
    const review = await loadDeploymentReview(bucket.release, sha, approval.commitment).catch(() => null);
    if (review === null) return false;
    const transfer = edgeCutover(review.intents);
    for (const intent of review.intents) {
      if (stage === "before-edge" && transfer?.includes(intent)) continue;
      if (stage === "edge" && !transfer?.includes(intent)) continue;
      // ECS runtime has its own delivery phase and running-task proof.
      if (stage !== "all" && onEcs && intent.target.name === STACK_NAMES.runtime) continue;
      if (!(await readReleaseApplied(state, approval.approvalSha256, intent)) || !(await targetSettled(intent)))
        return false;
    }
    return true;
  }

  async function pendingDefendStage(stage: SignedDefendStage, readLive = true) {
    if (stage.status !== "applied") return { target: STACK_NAMES.defend, reason: "approval" } as const;
    const review = await readDefendReview(stage);
    if (review === null) return { target: STACK_NAMES.defend, reason: "unread" } as const;

    for (const intent of [...review.intents].sort((a, b) => defendStageRank(a) - defendStageRank(b))) {
      const target = intent.target.name;
      const [result, live] = await Promise.all([
        deploymentOutcome(stage.approvalSha256, intent),
        readLive ? targetState(intent).catch(() => "unread" as const) : "settled",
      ]);
      if (live === "unread") return { target, reason: "unread" } as const;
      if (live === "in-progress") return { target, reason: "in-progress" } as const;
      if (result === "applied" || result === "already-current") {
        if (live !== "settled") return { target, reason: "unread" } as const;
      } else if (result === "not-applied" || result === "failed" || result === "rolled-back") {
        return { target, reason: "not-applied" } as const;
      } else {
        return { target, reason: "unread" } as const;
      }
    }
    return null;
  }

  function signedDefendStages(state: FoldState, input: FoldInput) {
    const stages = keeperDefendStages(state, input, true);
    const first = stages.filter(({ deployment }) => deployment.stage === "prepare").at(-1);
    const following = stages.find(
      ({ deployment }) => deployment.stage === "activate" && deployment.preparation_sha256 === first?.approvalSha256,
    );
    return { first, following };
  }

  /** `identities` is a run's own IAM reading: given one, the draft is published for the console with it. */
  async function defendPlan(
    pins: DefendPlanRequest,
    identities: ReadonlyMap<string, string> | null = null,
  ): Promise<GateResponse> {
    const publish = identities !== null;
    let archives = pins;
    const stop = (detail: string) => refused("defend.plan", "GATE_PARAM_NOT_READ", detail);
    const answer = (state: "expired" | "complete" | "archives" | "inconclusive"): GateResponse => ({
      ok: true,
      op: "defend.plan",
      plan: { state },
    });
    const folded = await foldLedger();
    const hold = installationHold(folded);
    if (hold) return refused("defend.plan", hold.code, hold.detail);
    const input = reads.get(folded);
    const install = folded.install;
    const adopted = folded.trust.adopted;
    if (!input || !install || install.generation !== 1 || !adopted)
      return stop("The founded install could not be read.");
    const loaded = await releases().full(adopted.release_sha256);
    if ("code" in loaded) return stop("The adopted release could not be verified.");
    const release: Loaded = loaded;
    let { first, following } = signedDefendStages(folded, input);
    for (const stage of [first, following]) {
      if (stage && (await subscriptionRefused(stage.approvalSha256)))
        return refused("defend.plan", "GATE_SNS_SUBSCRIPTION_DECLINED", SUBSCRIPTION_DECLINED_WORDS);
    }
    let unsentExpiry = false;
    if (following && now() >= following.deployment.expires_ms) {
      const review = await readDefendReview(following);
      if (!review) return answer("inconclusive");
      const approval = following.approvalSha256;
      const expiry = await expiredActivationOutcome(
        Math.min(timeLeftMs() - 5000, 890000),
        approval,
        review.intents,
        review.commitment,
      );
      if (expiry === "partial") return answer("expired");
      if (expiry === "unsent") {
        unsentExpiry = true;
        first = undefined;
        following = undefined;
      }
    }
    const scope = { account: account as string, region, install_id: config.installId };
    const waiting = (
      stage: "prepare" | "activate",
      at: { target: string; reason: "approval" | "stack" | "in-progress" },
    ): GateResponse => ({ ok: true, op: "defend.plan", plan: { state: "waiting", stage, ...at } });
    if (first) {
      const preparation = await pendingDefendStage(first, following === undefined);
      // The first approval of a kept network can leave the stack as it was. Its outcome names that state, and the second
      // approval then moves the stack away from it. The applier acts on the second approval only with the receipt of the
      // first, so the outcome of the second one decides here.
      const superseded =
        preparation?.reason === "unread" &&
        following?.status === "applied" &&
        first.deployment.retained_stack_id !== undefined;
      if (preparation !== null && !superseded) {
        if (preparation.reason === "unread") return answer("inconclusive");
        return preparation.reason === "not-applied" ? answer("inconclusive") : waiting("prepare", preparation);
      }
      if (following) {
        const activation = await pendingDefendStage(following);
        if (activation !== null) {
          if (activation.reason === "unread") return answer("inconclusive");
          if (activation.reason === "not-applied")
            return now() >= following.deployment.expires_ms ? answer("expired") : answer("inconclusive");
          return waiting("activate", activation);
        }
        const [defend, hub] = await Promise.all([
          stackRead(cfn, STACK_NAMES.defend).catch(() => null),
          stackRead(cfn, STACK_NAMES.hub).catch(() => null),
        ]);
        if (
          defend !== null &&
          /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(defend.status) &&
          defend.params.DeploymentStage === "active" &&
          hub !== null &&
          /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(hub.status) &&
          hub.params.DefendEnabled === "yes"
        )
          return answer("complete");
        return answer("inconclusive");
      }
    }
    let live: Stack | null = null;
    try {
      const held = await cfn.describeStacks(STACK_NAMES.defend, null);
      if (held.next !== null || held.items.length !== 1 || held.items[0]?.stackName !== STACK_NAMES.defend)
        return answer("inconclusive");
      live = held.items[0];
    } catch (error) {
      if (!(error instanceof StackDoesNotExist)) return answer("inconclusive");
    }
    if (first) {
      if (
        !(first.deployment.retained_stack_id && live?.stackId === first.deployment.retained_stack_id) &&
        !live?.parameters.some(({ key, value }) => key === "DeploymentStage" && value === "prepare")
      )
        return answer("inconclusive");
      if (now() >= first.deployment.expires_ms) first = undefined;
      if (first && first.deployment.release_sha256 !== adopted.release_sha256) {
        // A preparation signed for an earlier release cannot authorize activation on this one.
        // Reuse only the settled network and require a fresh pair of approvals, as after expiry.
        if (!live || !preparedDefendStack(live) || !readDefendAllocations(live, scope)) return answer("inconclusive");
        first = undefined;
      }
    } else if (live !== null) {
      if ((!folded.defend.off_by && !unsentExpiry) || !readDefendAllocations(live, scope))
        return answer("inconclusive");
      const hub = await stackRead(cfn, STACK_NAMES.hub).catch(() => null);
      if (!hub || !/^(CREATE|UPDATE)_COMPLETE$/.test(hub.status)) return answer("inconclusive");
    } else if (unsentExpiry) return answer("inconclusive");
    if (first?.deployment.retained_stack_id && (!archives.verifier || !archives.writer)) {
      const pin = (p: Readonly<Record<string, string>>, key: string, version: string, prefix: string) => {
        const selected = p[key] ?? "";
        return selected.startsWith(prefix) ? { digest: selected.slice(prefix.length), version: p[version] } : null;
      };
      const holder = (live && stackParameters(live).params) ?? {};
      const writer = await stackRead(cfn, STACK_NAMES.memberDefend);
      let verifierPin = pin(holder, "VerifierSignedKey", "VerifierSignedVersion", "code/");
      let writerPin = pin(writer?.params ?? {}, "FenceWriterSignedKey", "FenceWriterSignedVersion", "member-code/");
      if (!verifierPin || !writerPin) {
        const previous = keeperDefendStages(folded, input, true)
          .filter((d) => d.deployment.stage === "activate" && d.deployment.release_sha256 === adopted.release_sha256)
          .at(-1);
        const prior = previous ? await readDefendReview(previous) : null;
        const old = (name: string) =>
          prior?.intents.find((i) => i.target.kind === "stack" && i.target.name === name)?.parameters ?? {};
        verifierPin ??= pin(old(STACK_NAMES.defend), "VerifierSignedKey", "VerifierSignedVersion", "code/");
        writerPin ??= pin(
          old(STACK_NAMES.memberDefend),
          "FenceWriterSignedKey",
          "FenceWriterSignedVersion",
          "member-code/",
        );
      }
      const selected = readDefendPlanRequest({ verifier: verifierPin, writer: writerPin });
      if (selected) archives = { ...selected, ...archives };
    }
    if (first?.deployment.retained_member_review && archives.members === undefined) {
      const object = await s3.getObject(
        `wardensec-state-${account}-${config.installId}`,
        memberReviewKey(config.installId, first.deployment.retained_member_review),
        { maxBytes: MEMBER_REVIEW_BYTES },
      );
      const reviewed = readDeploymentReview(object.body, adopted.release_sha256);
      if (!reviewed || reviewed.commitment !== first.deployment.retained_member_review) return answer("inconclusive");
      // A review that turns no member on adds nothing here. A member in scope since then still asks for its own review.
      const enabling = reviewed.intents.filter((i) => i.parameters.DefendEnabled === "yes");
      if (enabling.length > 0) archives = { ...archives, members: canon(enabling) };
    }
    if (first && (!archives.verifier || !archives.writer)) return answer("archives");
    const foundingAccess = folded.genesis?.defend_deployment;
    if (foundingAccess !== undefined) {
      const liveAccess = await deploymentFacts(foundingAccess.facts.path_targets).catch(() => null);
      if (!liveAccess || deploymentSha256(liveAccess) !== foundingAccess.sha256)
        return stop("The signed Defend access reading changed. Run warden defend readback before continuing.");
    }
    const allocating = first === undefined;
    const standing = first === undefined ? await standingDefend(folded, signedBodiesIn(input)) : null;
    if (standing === "unread")
      return stop("The Defend settings signed before Defend was turned off could not be read.");
    const carried = standing === null ? folded.genesis?.defend : carryForward(standing);
    const visible = first
      ? Object.fromEntries(DEFEND_ENABLE_FIELDS.map((field) => [field, first.fields[field]]))
      : {
          classes: carried?.classes ?? ["identity", "contain", "exposure"],
          scope: carried?.scope ?? {
            accounts: [scope.account],
            clusters: config.clusterArn ? [config.clusterArn] : [],
          },
          hold: carried?.hold ?? [{ account_id: scope.account, mode: "account" }],
          release_keyset_sha256: carried?.release_keyset_sha256 ?? BUILT_IN_ROOT_SHA256,
          settings:
            carried === null || carried === undefined
              ? {}
              : {
                  ...carried.settings.other,
                  ...(carried.settings.breakglass.length ? { breakglass: carried.settings.breakglass } : {}),
                },
        };
    const authorized = readDefendChoice(visible as AuthorityJson);
    if (!authorized) return stop("The Defend choices could not be read.");
    // The console drafts from its own form, where identities can be taken off the list; a terminal draft cannot.
    const full = allocating && !publish ? protectedListFull(authorized, scope.account) : null;
    if (full !== null) return stop(full);
    const allocations = allocating ? null : readDefendAllocations(live ?? undefined, scope);
    if (!allocating && allocations === null) return stop("The allocated Defend values could not be read.");
    const facts = defendFacts(folded, release);
    if (!onEcs && allocations && live) {
      const arn = facts.ownClusterArn;
      const confirmed =
        arn &&
        authorized.scope.clusters.includes(arn) &&
        (await Promise.all([eks.describeCluster(arn.split("/")[1] ?? ""), stackWithOutputs(STACK_NAMES.cluster)])
          .then(([cluster, resident]) =>
            preparedDefendNetwork(
              arn,
              cluster,
              resident,
              { ...stackParameters(live), outputs: allocations },
              defendReads,
            ),
          )
          .catch(() => false));
      if (!confirmed)
        return stop(
          "The private EKS control plane, security group or return route tables differ from the prepared network or could not be verified.",
        );
    }
    const plans: DeploymentIntent[] = [];
    const inScope = [
      ...memberScope(authorized.scope.accounts, folded.policy["scope.accounts"] ?? POLICY_DEFAULTS["scope.accounts"]),
    ].sort();
    const protectedIds = initialDefendProtected(authorized.settings.other);
    // A preparation deploys no writer, but whoever signs it chooses the list, so what it leaves out is told there too.
    const reviewed =
      allocations === null && folded.defend.off_by === null
        ? null
        : protectionForReenable(
            defendWriterProtection(
              {
                breakglass: authorized.settings.breakglass,
                protected: protectedIds,
                settings: authorized.settings.other,
              },
              identities ?? (await principals().catch(() => null)),
              `arn:aws:iam::${scope.account}:role/Wardensec-Installer`,
              inScope.some((account) => account !== scope.account),
            ),
            folded.defend.off_by !== null,
          );
    const refusal = reviewed !== null && "refusal" in reviewed ? reviewed : null;
    // A published preparation is still written: Settings needs it to show the list and let an approver shorten it.
    if (refusal !== null && (allocations !== null || !publish))
      return stop(
        refusal.oversized === true && allocating
          ? `${refusal.detail} Take identities off the list under Settings, Defend, Turn on.`
          : refusal.detail,
      );
    const protection = reviewed === null || "refusal" in reviewed ? null : reviewed;
    const omitted = protection?.omitted ?? [];
    const writerProtection =
      allocations !== null && protection !== null ? protection.values : { BlockSets: "no", ProtectedPrincipals: "" };
    if (allocations !== null) {
      const accounts = inScope.filter((account) => account !== scope.account);
      if (accounts.length > 0 && archives.members === undefined) {
        return {
          ok: true,
          op: "defend.plan",
          plan: {
            state: "members",
            fields: canon({
              accounts,
              DefendEip: allocations.DefendEip,
              DefendStsVpce: allocations.DefendStsVpce,
              DefendS3Vpce: allocations.DefendS3Vpce,
              ...writerProtection,
              ...(first?.deployment.retained_stack_id
                ? { retained_archives: { verifier: archives.verifier, writer: archives.writer } }
                : {}),
            }),
          },
        };
      }
      if (archives.members !== undefined) {
        const review = readDeploymentReview(Buffer.from(archives.members), adopted.release_sha256);
        const expected = new Set(
          accounts.flatMap((account) => [...new Set([region, GLOBAL_REGION])].map((at) => `${account}/${at}`)),
        );
        if (
          !review ||
          !review.intents.every(
            (intent) =>
              intent.target.kind === "member-instances" &&
              intent.target.accounts.length === 1 &&
              intent.account === scope.account &&
              intent.region === region &&
              intent.install_id === scope.install_id &&
              intent.parameters.DefendEnabled === "yes" &&
              intent.parameters.DefendEip === allocations.DefendEip &&
              intent.parameters.DefendStsVpce === allocations.DefendStsVpce &&
              intent.parameters.DefendS3Vpce === allocations.DefendS3Vpce &&
              intent.parameters.ProtectedPrincipals === writerProtection.ProtectedPrincipals &&
              intent.parameters.BlockSets === writerProtection.BlockSets &&
              expected.delete(`${intent.target.accounts[0]}/${intent.target.instance_region ?? intent.region}`),
          ) ||
          expected.size !== 0
        )
          return stop("Member deployment values or enrollment do not match this approval.");
        plans.push(...review.intents);
      }
    }
    let draftProblem: string | undefined;
    async function draftStack(name: string, at: string, own: Record<string, string>, derived?: DefendStackPlan) {
      const target = { account: scope.account, region: at, target: { kind: "stack", name } } as const;
      const before = await readStartingState(cfnIn(at), target);
      const file = deploymentTemplateFile(target.target, at);
      const line = release.release.text.files.find((item) => item.name === file);
      const bytes = line === undefined ? null : await bucket.get(releaseObjectKey(line.sha256));
      if (before === null || bytes === null) return false;
      const parameters = { ...own };
      const parsed = parseTemplateStrict(bytes) as { Parameters?: Record<string, Json> };
      if (parsed.Parameters && Object.hasOwn(parsed.Parameters, "DeployRoleSuffix"))
        parameters.DeployRoleSuffix = config.deployRoleSuffix ?? "";
      if (derived !== undefined) {
        draftProblem = pinParameters(parameters, parsed, await defendDerive(derived, facts, defendReads)) ?? undefined;
        if (draftProblem !== undefined) return false;
      }
      const intent = defendIntent({
        target,
        installId: scope.install_id,
        release: release.release,
        bytes,
        before,
        desired: parameters,
        nonce: Buffer.from(random(32)).toString("hex"),
      });
      if (!intent) return false;
      plans.push(intent);
      return true;
    }
    const confirmation = release.params?.templates.get("wardensec-defend.yaml")?.has("ConfirmKeyArn")
      ? defendConfirmationKey(
          await stackWithOutputs(BOUNDARIES_STACK).catch(() => null),
          config.installId,
          account,
          region,
        )
      : null;
    if (confirmation !== null && typeof confirmation !== "string")
      return refused("defend.plan", confirmation.code, confirmation.detail);
    // Defend acts only while the release name of its functions is the adopted release. An upgrade leaves a prepared
    // network on the earlier name, so the activation brings the new one.
    const named = !allocating && live?.parameters.some(({ key }) => key === "Release");
    const staging = {
      ...(confirmation === null ? {} : { ConfirmKeyArn: confirmation }),
      ...(named ? { Release: release.release.text.release } : {}),
      DeploymentStage: allocating ? "prepare" : "active",
      DefendAccounts: inScope.join(","),
      VerifierSignedKey: archives.verifier && !allocating ? `code/${archives.verifier.digest}` : "",
      VerifierSignedVersion: archives.verifier && !allocating ? archives.verifier.version : "",
      VerifierCodeSha256:
        archives.verifier && !allocating ? Buffer.from(archives.verifier.digest, "hex").toString("base64") : "",
    };
    const define = (kind: DefendStackPlan["kind"], name: string, params: Record<string, string>): DefendStackPlan => ({
      kind,
      stack_name: name,
      file: `${name}.yaml`,
      account: scope.account,
      region,
      create: true,
      params,
    });
    if (
      !(await draftStack(
        STACK_NAMES.defend,
        region,
        allocating && live ? {} : staging,
        allocating && !live ? define("defend", STACK_NAMES.defend, staging) : undefined,
      ))
    )
      return stop(draftProblem ?? "The exact Defend network and verifier plan could not be prepared.");
    if (allocations !== null && archives.writer !== undefined) {
      const writer = {
        ...writerProtection,
        DefendEnabled: "yes",
        DefendEip: allocations.DefendEip ?? "",
        DefendStsVpce: allocations.DefendStsVpce ?? "",
        DefendS3Vpce: allocations.DefendS3Vpce ?? "",
        FenceWriterSignedKey: `member-code/${archives.writer.digest}`,
        FenceWriterSignedVersion: archives.writer.version,
        FenceWriterCodeSha256: Buffer.from(archives.writer.digest, "hex").toString("base64"),
      };
      if (
        !(await draftStack(
          STACK_NAMES.memberDefend,
          region,
          writer,
          define("member-defend", STACK_NAMES.memberDefend, writer),
        ))
      )
        return stop(draftProblem ?? "The exact Defend writer and account role plan could not be prepared.");
      if (!(await draftStack(STACK_NAMES.hub, region, { DefendEnabled: "yes" })))
        return stop("The hub's exact Defend settings could not be prepared.");
      for (const cluster of authorized.scope.clusters) {
        const arn = /^arn:aws:eks:([^:]+):([0-9]{12}):cluster\/(.+)$/.exec(cluster);
        if (!arn || arn[2] !== scope.account) continue;
        const name = arn[3] ?? "";
        const at = arn[1] ?? "";
        if (cluster === facts.ownClusterArn) {
          const guard = { DefendEnabled: "yes", VerifierSecurityGroupId: allocations.VerifierSecurityGroupId ?? "" };
          if (!(await draftStack(STACK_NAMES.cluster, region, guard, define("cluster", STACK_NAMES.cluster, guard))))
            return stop(draftProblem ?? "The resident cluster's exact Defend settings could not be prepared.");
        } else if (
          !(await draftStack(`wardensec-defend-cluster-${name}`, at, {
            InstallId: scope.install_id,
            ClusterName: name,
          }))
        ) {
          return stop("A dependent cluster's exact settings could not be prepared.");
        }
      }
    }
    const review = buildDeploymentReview(plans);
    if (!review) return stop("The deployment plan could not be bound to this install.");
    const reviewText = canon(review.intents);
    await bucket.gate.putIfAbsent(defendReviewKey(review.commitment), Buffer.from(reviewText));
    const fields = canon({
      ...visible,
      defend_deployment: {
        v: 1,
        stage: allocating ? "prepare" : "activate",
        ...(first?.deployment.retained_stack_id
          ? { retained_stack_id: first.deployment.retained_stack_id }
          : allocating && live
            ? { retained_stack_id: live.stackId }
            : {}),
        plan_id: first?.deployment.plan_id ?? Buffer.from(random(32)).toString("hex"),
        expires:
          first?.deployment.expires ??
          formatUtcSeconds(Math.floor(now() / 1000) * 1000 + DEFEND_DEPLOYMENT_WINDOW_MS - 60_000),
        release_sha256: adopted.release_sha256,
        deployment_intents_sha256: review.commitment,
        ...(first ? { preparation_sha256: first.approvalSha256, outputs: allocations } : {}),
      },
    });
    const anchor = retainedPlanAnchor(folded);
    if (identities !== null && anchor && (first?.deployment.retained_stack_id || (allocating && live))) {
      const { breakglass, other } = authorized.settings;
      const signed = new Set([
        ...[...breakglass, ...(signedDeployAssumers({ settings: other }) ?? [])].map((row) => row.unique_id),
        ...protectedIds,
      ]);
      const installer = `arn:aws:iam::${scope.account}:role/Wardensec-Installer`;
      const held = [...identities].filter(([id, arn]) => signed.has(id) || signed.has(arn) || arn === installer);
      await bucket.gate.putIfAbsent(
        retainedPlanKey(anchor, adopted.release_sha256, now()),
        retainedPlanBytes(fields, new Map(held)),
      );
    }
    return {
      ok: true,
      op: "defend.plan",
      plan: {
        state: "draft",
        fields,
        review: reviewText,
        ...(unsentExpiry ? { unsent_expiry: true as const } : {}),
        ...(omitted.length === 0 ? {} : { omitted_protections: omitted }),
      },
    };
  }

  /** The Defend stack plan the gate's own fold derives for a stack, never a caller's; null when it derives none. */
  async function defendPlanFor(state: FoldState, stack: GateStack, instance: string | undefined, at?: string) {
    if (!DEFEND_GATE_STACKS.includes(stack)) return null;
    const eff = await readEffective(estateReads(state), state, now());
    const dd = eff.defend_deploy;
    if (dd === null || "refusal" in dd) return null;
    return (
      dd.stacks.find((p) => {
        const s = defendStackOf(p);
        return s.stack === stack && s.instance === instance && (at === undefined || p.region === at);
      }) ?? null
    );
  }

  /**
   * StackPlanDeps for plans of the adopted release, under one fold and the releases one operation loaded.
   *
   * `signedOverride` is the bell's: the derived values it plans, each signed at the hash given. Every other plan passes
   * none and the gate derives the same values itself, so no unsigned plan restores the snapshot's clear form over a
   * value the bell applied.
   */
  const effectiveRuns = new WeakMap<FoldState, EffectiveState>();
  async function planDeps(
    state: FoldState,
    rel: ReturnType<typeof releases>,
    index_chain: readonly string[],
    signedOverride?: Readonly<Record<string, string>>,
    defendPlan?: DefendStackPlan | null,
    overrideValues?: Readonly<Record<string, string>>,
    operatorStackPlan?: GateStack,
    runtimeBaseline?: ReleaseFacts,
    onGateProof?: (proof: AdoptionProof) => void,
    pending?: Set<string>,
    edgePhaseValues?: Readonly<Record<string, string>>,
  ): Promise<ApplyDeps | GateIssue> {
    const readback = state.genesis?.defend_deployment;
    const genesis = state.install?.genesis_hash;
    if (
      defendPlan != null &&
      readback !== undefined &&
      genesis !== undefined &&
      state.defend.on?.source === "genesis" &&
      (await recordDecision(bucket.gate, genesis))?.outcome !== "applied"
    ) {
      const facts = await deploymentFacts(readback.facts.path_targets).catch(() => null);
      if (facts === null)
        return { code: "GATE_PARAM_NOT_READ", detail: "The signed Defend deployment facts are unread." };
      if (deploymentSha256(facts) !== readback.sha256)
        return {
          code: "GATE_READBACK_MISMATCH",
          detail: deploymentDifference(readback.facts, facts),
        };
    }
    const derivedSigned = new Map<string, Record<string, string>>();
    // The derivations' clear values, for a derived-class parameter a deriver owns (the request never carries one).
    const derivedValues = new Map<string, Record<string, string>>();
    const actorParams = new Map<string, { value: string; actors: string[] }>();
    try {
      const eff =
        effectiveRuns.get(state) ??
        (await readEffective(
          pending === undefined ? { ...estateReads(state), recipientRefusal } : estateReads(state),
          state,
          now(),
        ));
      for (const p of eff.params) {
        const actors = eff.rows.filter((row) => row.source === "signed" && p.rows.includes(row.key));
        actorParams.set(`${p.stack}.${p.name}`, {
          value: p.value,
          actors: actors.flatMap((a) =>
            a.record_sha256 && a.record_sha256 !== state.install?.genesis_hash ? [a.record_sha256] : [],
          ),
        });
        if (signedOverride !== undefined) continue;
        let refused = false;
        for (const actor of actors) {
          if (actor.record_sha256 && (await refusedRecord(bucket.gate, actor.record_sha256))) refused = true;
        }
        if (refused) {
          writers.get(state)?.held.set(`${p.stack}.${p.name}`, "fixed");
          continue;
        }
        const held = derivedSigned.get(p.stack) ?? {};
        held[p.name] = paramSha256(p.value);
        derivedSigned.set(p.stack, held);
        derivedValues.set(p.stack, { ...derivedValues.get(p.stack), [p.name]: p.value });
      }
    } catch {
      return {
        code: "GATE_FOLD_DEGRADED",
        detail: "the install service could not derive the effective state, so it plans nothing",
      };
    }
    const derivedOwned = (stack: GateStack, name: string) =>
      (GATE_DRIFT_PARAMS as readonly string[]).includes(`${stack}.${name}`);
    const adoptedSha = adoptedOf(state);
    if (adoptedSha === null) return { code: "GATE_FOLD_DEGRADED", detail: "the ledger names no adopted release" };
    const defendSource = defendDecisionSha(state);
    if (defendSource !== null && (await refusedRecord(bucket.gate, defendSource)))
      writers.get(state)?.held.set("hub.DefendEnabled", "fixed");
    const releaseRecord = effectiveAdoptions(state)
      .filter((a) => a.release_sha256 === adoptedSha)
      .at(-1)?.body_sha256;
    const releaseRefusal = releaseRecord ? await refusedRecord(bucket.gate, releaseRecord) : null;
    if (await unreadRefusal(state, releaseRefusal))
      return {
        code: "GATE_EXECUTE_PENDING",
        detail: "Could not verify this deployment now. Run the same command again.",
      };
    if (releaseRefusal?.refusal)
      return {
        code: "GATE_EXECUTE_PENDING",
        detail: `The release change was refused (${releaseRefusal.refusal}). This stack waits for a freshly signed release.`,
      };
    if (releaseRecord && !onGateProof && !releaseRefusal && (await observationPending(bucket.gate, releaseRecord)))
      return { code: "GATE_ATTEMPT_UNKNOWN", detail: UNKNOWN_ATTEMPT };
    const defendRecord = defendPlan == null ? null : defendSource;
    if (defendRecord) {
      const prior = await refusedRecord(bucket.gate, defendRecord);
      if (await unreadRefusal(state, prior))
        return {
          code: "GATE_EXECUTE_PENDING",
          detail: "Could not verify this deployment now. Run the same command again.",
        };
      if (prior?.refusal)
        return { code: prior.refusal, detail: `The Defend change was not made (${prior.refusal}). Sign again.` };
    }
    const adopted = await rel.full(adoptedSha, index_chain);
    if ("code" in adopted) return adopted;
    // Every effective adoption the binding walk judges, verified by the gate itself. The adopted one passed the index
    // above; an earlier one needs only its signatures.
    for (const a of effectiveAdoptions(state)) await rel.history(a.release_sha256).catch(() => null);
    // a Defend stack's values are the gate's own reads at plan time, never carried or typed.
    let confirmKeyArn: string | undefined;
    let defendCfg: Awaited<ReturnType<typeof defendDerive>> | null;
    try {
      if (
        defendPlan?.kind === "defend" &&
        adopted.params?.templates.get("wardensec-defend.yaml")?.has("ConfirmKeyArn")
      ) {
        const key = defendConfirmationKey(
          await stackWithOutputs("wardensec-boundaries"),
          config.installId,
          account,
          region,
        );
        if (typeof key !== "string") return key;
        confirmKeyArn = key;
      }
      defendCfg =
        defendPlan === undefined || defendPlan === null
          ? null
          : await defendDerive(defendPlan, defendFacts(state, adopted), defendReads, pending);
    } catch (e) {
      return outputIssue(e);
    }
    const defendKeeper = defendPlan === undefined || defendPlan === null ? {} : defendKeeperParams(defendPlan);
    // A defend-cluster stack lives in its cluster's Region; every other plan is the home Region's.
    const watchGlobal = signedOverride?.[RECON_GLOBAL_PARAM] !== undefined;
    const planRegion =
      operatorStackPlan === "hubGlobal" || watchGlobal ? GLOBAL_REGION : (defendPlan?.region ?? region);
    const planCfn = cfnIn(planRegion);
    const planPort = planCfn === cfn ? port : cfnPort(planCfn);
    const vouched = (sha: string) => rel.known(sha) !== undefined;
    const factsOf = (sha: string) => rel.known(sha)?.facts ?? null;
    const lineOf = (file: string) => adopted.release.text.files.find((f) => f.name === file);
    const canonOf = (file: string) => adopted.release.text.canon.find((c) => c.name === file);
    // By CloudFormation stack name: a defend-cluster plan names its cluster's own stack. `release` runs first in every
    // plan and re-plan, so `current` is the stack the following `params` call is for.
    const plannedLive = new Map<string, Record<string, string> | null>();
    let gatePins: Readonly<Record<string, string>> = {};
    let current = "";
    let signedParams = state.install_records.params;
    const liveFor = async (name: string) => {
      if (!plannedLive.has(name) || name === STACK_NAMES.runtime)
        plannedLive.set(name, (await stackRead(planCfn, name))?.params ?? null);
      return plannedLive.get(name) ?? null;
    };
    // The hub's RouteTableIds is the S3 path judge's, on the gate's own reads at plan time, never carried forward.
    let hubRouteTables: Awaited<ReturnType<typeof routeTableReads>> | null = null;
    let watchLive: Awaited<ReturnType<typeof ownedWatchGlobal>> = null;
    const watchParamsMatch = (input: CfnPlanInput, live: NonNullable<typeof watchLive>) =>
      input.params.length === Object.keys(live.params).length &&
      input.params.every(
        ({ name, value }) =>
          value === (name === RECON_GLOBAL_PARAM ? reconHubRegion(state, region) : live.params[name]),
      );
    const watchChangesMatch = (result: CfnPlanResult) =>
      result.changes.length === 1 &&
      result.changes.every(
        (row) =>
          row.logical_id === "HubTrailGlobalRecon" &&
          row.resource_type === "AWS::Events::Rule" &&
          row.action === (reconHubRegion(state, region) === "" ? "Remove" : "Add") &&
          (row.replacement === "Unknown" || row.replacement === "False"),
      );

    const blockedPlan = (
      input: CfnPlanInput,
      detail: string,
      result?: CfnPlanResult,
      code: GateCode = "GATE_OP_UNAVAILABLE",
    ): CfnPlanResult => ({
      change_set_arn: null,
      change_set_name: null,
      template: { file: input.file.name, raw_sha256: input.file.sha256, matched: null },
      changes_sha256: null,
      changes: [],
      ...result,
      refusals: [...(result?.refusals ?? []), { code, detail }],
    });
    const pagerIssue = async (input: CfnPlanInput): Promise<GateIssue | null> => {
      if (input.stackName !== STACK_NAMES.hub && input.stackName !== STACK_NAMES.gate) return null;
      const live = plannedLive.get(input.stackName);
      if (live == null) return null;
      const desired = Object.fromEntries(input.params.map(({ name, value }) => [name, value]));
      const channels = appliedChannelRecords(state);
      const channel = channels.at(-1);
      const movesSlots = (live.AlertTopicSubscriptions ?? "") !== (desired.AlertTopicSubscriptions ?? "");
      const wantedSlots = (desired.AlertTopicSubscriptions ?? "").split(",");
      const existing = new Set((live.AlertTopicSubscriptions ?? "").split(","));
      if (
        channel &&
        !independentDeployments.get(state)?.has(channel.body_sha256) &&
        wantedSlots.some((endpoint) => endpoint && !existing.has(endpoint)) &&
        !(await noticeAlarmAddition(channel.body_sha256))
      )
        return { code: "GATE_EXECUTE_PENDING", detail: "The alert addition notice could not be verified." };
      const removedSlot = (live.AlertTopicSubscriptions ?? "")
        .split(",")
        .some((address, i) => address && address !== wantedSlots[i]);
      const refused = new Set(writers.get(state)?.refusals?.map((r) => r.record_sha256));
      const lastRootOrRefusal = channels.reverse().find((d) => d.cls === "root" || refused.has(d.body_sha256));
      if (
        movesSlots &&
        channel &&
        channel.cls !== "root" &&
        removedSlot &&
        lastRootOrRefusal &&
        refused.has(lastRootOrRefusal.body_sha256)
      ) {
        return { code: "GATE_PARAM_TRANSITION", detail: "Changing the retained alarm route requires a root approval." };
      }
      const topic = topicArn(PAGER_TOPIC);
      const outcome = await pagerRemoval(
        live,
        desired,
        () => confirmedPagerRoutes((token) => subscriptions(topic, token), topic),
        input.stackName,
      );
      if (outcome === null) return null;
      return outcome === "last"
        ? {
            code: "GATE_PAGER_RECIPIENT_REQUIRED",
            detail: PAGER_CHANGE_WORDS.last,
          }
        : {
            code: "GATE_PARAM_NOT_READ",
            detail: PAGER_CHANGE_WORDS.unread,
          };
    };
    // Bind any recorded A07 change set to the verified stack ID when reading it back.
    const migrationPort = (id: string): CfnPort => ({
      ...planPort,
      async describeChangeSet(arn, token) {
        const result = await planPort.describeChangeSet(arn, token);
        if (result.held.stackId !== id) throw new Error("the global route change set names another stack");
        return result;
      },
    });
    const deps: ApplyDeps = {
      installId: config.installId,
      deployRoleArn,
      random,
      async release(r) {
        if (r.release_sha256 !== adoptedSha) {
          return {
            ok: false,
            code: "GATE_OP_UNAVAILABLE",
            detail:
              "the install service plans stacks for the adopted release only; another release moves by release.adopt",
          };
        }
        if (r.stack === "runtime" && runtimeBaseline === undefined) {
          return {
            ok: false,
            code: "GATE_OP_UNAVAILABLE",
            detail: "after the first signature the ECS runtime moves through release adoption",
          };
        }
        const hosting = hostingIssue(r.stack);
        if (hosting !== null) return { ok: false, ...hosting };
        const name = stackNameOf(r.stack, r.instance);
        if (name === null) return { ok: false, code: "GATE_REQUEST_INVALID", detail: "no such stack" };
        const actors = stackActors(r.stack, (param, hash) => {
          const requested = r.keeper_params[param];
          return requested === undefined || paramSha256(requested) === hash;
        });
        for (const sha of actors) {
          if ((await recordDecision(bucket.gate, sha)) !== null) continue;
          const earlier = await readRecordExecution(bucket.gate, sha, name);
          if (!earlier) continue;
          const issue = await earlierIssue(sha, earlier);
          if (issue) return { ok: false, ...issue };
        }
        let baseline: SignedBaseline;
        try {
          baseline = await signedBaseline(state, r.stack);
        } catch {
          return {
            ok: false,
            code: "GATE_PARAM_NOT_READ",
            detail: "The signed values of the adopted release could not be read for this stack.",
          };
        }
        if (baseline.settling !== null)
          return {
            ok: false,
            code: "GATE_EXECUTE_PENDING",
            detail: "Waiting to verify the adopted release's update of this stack.",
          };
        signedParams = baseline.params;
        const file = templateFile(r.stack);
        if (r.stack === "hubGlobal" && watchGlobal) {
          try {
            watchLive = await ownedWatchGlobal(adopted.release);
          } catch {
            watchLive = null;
          }
          if (watchLive === null)
            return {
              ok: false,
              code: "GATE_TEMPLATE_FOREIGN",
              detail: "stage and verify the existing global watchers stack with setup A07",
            };
          plannedLive.set(STACK_NAMES.hubGlobal, watchLive.params);
        }
        if (r.stack === "hubGlobal" && !watchGlobal) {
          return {
            ok: false,
            code: "GATE_OP_UNAVAILABLE",
            detail: "the global watchers stack moves only with the signed management-read choice",
          };
        }
        const line = lineOf(file);
        const canon = canonOf(file);
        if (line === undefined || canon === undefined) {
          return { ok: false, code: "GATE_RELEASE_UNSIGNED", detail: `the release carries no template ${file}` };
        }
        current = name;
        const actual = await liveFor(name);
        if (isParameterStack(r.stack) && actual !== null && actual.InstallId !== config.installId) {
          return {
            ok: false,
            code: "GATE_TEMPLATE_FOREIGN",
            detail: "The target stack belongs to a different install.",
          };
        }
        if (r.stack === "gate" && hasReleaseAdoption(state)) {
          const archiveStore = await signedGateArchiveStore(line);
          if (archiveStore === null)
            return {
              ok: false,
              code: "GATE_TEMPLATE_FOREIGN",
              detail: "The signed Gate archive location could not be verified.",
            };
          if (archiveStore === "deployment")
            return {
              ok: false,
              code: "GATE_OP_UNAVAILABLE",
              detail: ARCHIVE_BY_APPLIER,
            };
          if (!releaseRecord)
            return { ok: false, code: "GATE_FOLD_DEGRADED", detail: "The release record could not be identified." };
          const closed = await refusedRecord(bucket.gate, releaseRecord);
          if (closed?.refusal) {
            return {
              ok: false,
              code: closed.refusal,
              detail: closed.evidence ? adoptionMismatchDetail(closed.evidence) : closed.refusal,
            };
          }
          const pins =
            actual?.ReleaseBucket === config.releaseBucket
              ? await adoptionWriterParams(state, adopted.release, (digest) =>
                  s3.getObject(config.releaseBucket, releaseObjectKey(digest), { maxBytes: 64 * 1024 * 1024 }),
                )
              : actual === null
                ? { kind: "unread" as const, read: "gate stack" as const }
                : {
                    kind: "mismatch" as const,
                    read: "gate stack" as const,
                    expected: paramSha256(config.releaseBucket),
                    observed: paramSha256(actual.ReleaseBucket ?? ""),
                  };
          if ("kind" in pins) {
            const finish = await observationAttempt(bucket.gate, releaseRecord);
            if (typeof finish === "string") return { ok: false, code: attemptCode(finish), detail: finish };
            const decision = adoptionProofResult(releaseRecord, pins);
            try {
              await finish(decision.record, undefined, gateDecision);
            } catch {
              return { ok: false, code: "GATE_ATTEMPT_UNKNOWN", detail: UNKNOWN_ATTEMPT };
            }
            if (decision.issue) return { ok: false, ...decision.issue };
            throw new Error("missing package verification result");
          }
          // A successful planner read does not settle adoption. The rollout observer records that result.
          if (await observationPending(bucket.gate, releaseRecord))
            return { ok: false, code: "GATE_ATTEMPT_UNKNOWN", detail: UNKNOWN_ATTEMPT };
          gatePins = pins;
          if (
            Object.entries(pins).some(
              ([name, value]) => r.keeper_params[name] !== undefined && r.keeper_params[name] !== value,
            )
          )
            return {
              ok: false,
              code: "GATE_PARAM_UNSIGNED",
              detail: "The requested gate code differs from the adopted release.",
            };
        }
        if (operatorStackPlan && Object.hasOwn(STACK_TEMPLATES, r.stack)) {
          const stack = r.stack as ParamStack;
          const signed = signedState(signedParams, stack, state.genesis?.commitment ?? null);
          for (const [key, value] of Object.entries(r.keeper_params)) {
            if (
              actual?.[key] === value ||
              (r.stack === "gate" && Object.hasOwn(gatePins, key) && gatePins[key] === value)
            )
              continue;
            if (!supportsParameterValue(stack, key, value))
              return {
                ok: false,
                code: "GATE_PARAM_TRANSITION",
                detail: "This parameter transition is unavailable after setup.",
              };
            if (signed.get(key)?.value_sha256 === paramSha256(value)) continue;
            if (
              adopted.params?.templates.get(file)?.get(key)?.class === "keeper" &&
              !supportsParameter(adopted.params, state, onEcs, stack, key)
            )
              return {
                ok: false,
                code: "GATE_PARAM_UNSUPPORTED",
                detail: "This parameter cannot be changed after setup.",
              };
          }
        }
        if (r.stack === "hub") {
          try {
            hubRouteTables = await routeTableReads({
              clusterArn: config.clusterArn,
              eks,
              cfn,
              ec2: {
                describeRouteTables: async (...args) => (await reader()).ec2.describeRouteTables(...args),
                describeVpcEndpoints: async (...args) => (await reader()).ec2.describeVpcEndpoints(...args),
                describeNetworkInterfaces: async (...args) => (await reader()).ec2.describeNetworkInterfaces(...args),
                describeInstances: async (...args) => (await reader()).ec2.describeInstances(...args),
              },
              scope: outputScope,
            });
          } catch (e) {
            return { ok: false, ...outputIssue(e) };
          }
        }
        const release: PlanRelease = {
          release_sha256: adoptedSha,
          file: line,
          canon,
          neverReplace: adopted.neverReplace.get(file) ?? [],
        };
        return prepareRuntime(r, state, adopted, release);
      },
      copy: (nonce, line) => copyForPlan(bucket.copies, nonce, line),
      templateUrl: (copy) => templateUrl(config.releaseBucket, region, copy),
      stackFacts: stackFactsOf(state, adopted, onGateProof),
      params(_release, stack, template, requested, facts) {
        const live = plannedLive.get(current) ?? null;
        const file = templateFile(stack);
        const classes = adopted.params?.templates.get(file);
        if (stack === "runtime") {
          if (live?.InstallId !== config.installId || live.Workload !== "on") {
            return {
              ok: false,
              refusals: [{ code: "GATE_OP_UNAVAILABLE", detail: "the installed ECS runtime could not be read" }],
            };
          }
          // The ECS runtime is outside the genesis snapshot. Carry its existing settings and derive the new task
          // parameters from the signed release. The recheck must carry the same non-workload values.
          const fixed = { ...live, ...facts };
          const changed = Object.keys(requested).find((name) => requested[name] !== fixed[name]);
          if (changed !== undefined) {
            return {
              ok: false,
              refusals: [{ code: "GATE_PLAN_STALE", detail: `${changed}: the ECS runtime value changed` }],
            };
          }
          return planParams({
            stack,
            template,
            target: adopted.params,
            adopted: adopted.params,
            targetAdopted: true,
            mode: "signed",
            requested,
            live,
            derive: (name) =>
              fixed[name] === undefined
                ? { ok: false, notRead: "not read: the installed ECS runtime or signed workload value" }
                : { ok: true, value: fixed[name] },
            signed: (name) => (live[name] === undefined ? null : paramSha256(live[name])),
          });
        }
        const defaults = defaultsOf(template);
        const carried = signedState(signedParams, stack, state.genesis?.commitment ?? null);
        const override = signedOverride ?? derivedSigned.get(stack) ?? {};
        // A parameter a deriver owns is never restored to the snapshot by a plan that is not the bell's: its signed
        // value is its derivation (`override`), or, where the effective state derives none, a live value that is not
        // the snapshot's blocks the plan instead of being silently reverted.
        const restores = keeperRestores(
          carried,
          live,
          stack,
          (name) =>
            classes?.get(name)?.class === "keeper" &&
            !Object.hasOwn(override, name) &&
            (signedOverride !== undefined || !derivedOwned(stack, name)),
          requested,
          defaults,
        );
        const planned = planParams({
          stack,
          template,
          target: adopted.params,
          adopted: adopted.params,
          targetAdopted: true,
          mode: "signed",
          requested: { ...restores, ...requested, ...(stack === "gate" ? gatePins : {}) },
          live,
          derive: (() => {
            const carriedOf = carriedDerive(carried, live, defaults);
            // A deriver-owned derived-class parameter (hub.DefendEnabled) takes the derivation's value or the live one,
            // never the snapshot, and only when it hashes to the derivation it is signed at.
            const fromDerivation = (name: string): DeriveResult | null => {
              const want = override[name];
              if (want === undefined || !derivedOwned(stack, name)) return null;
              const values = signedOverride === undefined ? derivedValues.get(stack) : overrideValues;
              for (const v of [values?.[name], live?.[name]]) {
                if (v !== undefined && paramSha256(v) === want) return { ok: true, value: v };
              }
              return null;
            };
            const derivedFacts =
              stack === "hub" && !carried.has(SILENCE_COUNTS_FROM)
                ? {
                    [SILENCE_COUNTS_FROM]: live?.[SILENCE_COUNTS_FROM] ?? defaults.get(SILENCE_COUNTS_FROM) ?? "0",
                    ...facts,
                  }
                : stack === "gate"
                  ? { ...facts, ...gatePins }
                  : facts;
            return (name: string): DeriveResult =>
              name === "DeployRoleSuffix"
                ? { ok: true, value: config.deployRoleSuffix ?? "" }
                : stack === "defend" && name === "ConfirmKeyArn" && confirmKeyArn
                  ? { ok: true, value: confirmKeyArn }
                  : stack === "edge" && EDGE_PHASE_PARAMS.some((n) => n === name)
                    ? { ok: true, value: edgePhaseValues?.[name] ?? live?.[name] ?? defaults.get(name) ?? "" }
                    : stack === "hub" && (name === "RegionalAuditRegions" || name === "RegionalAuditOptOut")
                      ? { ok: true, value: live?.[name] ?? "" }
                      : derivedFacts !== undefined && Object.hasOwn(derivedFacts, name)
                        ? { ok: true, value: derivedFacts[name] as string }
                        : stack === "hubGlobal" && name === RECON_GLOBAL_PARAM && watchGlobal
                          ? { ok: true, value: reconHubRegion(state, region) }
                          : stack === "hub" && name === "RouteTableIds"
                            ? routeTableIdsDerived(
                                hubRouteTables ?? { ok: false, notRead: "not read: the S3 path proof" },
                                {
                                  region,
                                  accountId: account as string,
                                },
                              )
                            : defendCfg?.owns(name)
                              ? defendCfg.derive(name)
                              : (fromDerivation(name) ?? carriedOf(name));
          })(),
          signed: (name) => {
            // A Defend stack's keeper value the bell derived from the signed Defend scope is signed by that record.
            if (stack === "gate" && Object.hasOwn(gatePins, name)) return paramSha256(gatePins[name] as string);
            const fromDefend = defendKeeper[name];
            if (fromDefend !== undefined) return paramSha256(fromDefend);
            const own = override[name] ?? carried.get(name)?.value_sha256 ?? null;
            if (signedOverride !== undefined || !derivedOwned(stack, name)) return own;
            // Not the bell's plan: a deriver-owned parameter is signed at its derivation, and a plan may keep a live
            // value that is signed (by the derivation or the snapshot) but never moves it anywhere else. An apply
            // re-plans with the stored values, which kept the live one.
            const now = live?.[name];
            const value = requested[name] ?? now;
            if (value === undefined) return own;
            const hash = paramSha256(value);
            if (hash === override[name]) return hash;
            const keeps = now !== undefined && paramSha256(now) === hash;
            return keeps && hash === carried.get(name)?.value_sha256 ? hash : own;
          },
        });
        if (
          planned.ok &&
          planned.values.some(({ name, value }) => {
            const key = stack === "hubGlobal" && name === RECON_GLOBAL_PARAM ? "hub.ReconEnabled" : `${stack}.${name}`;
            const held = writers.get(state)?.held.get(key);
            const before = live?.[name];
            return (
              held !== undefined &&
              before !== value &&
              (held === "fixed" ||
                held.has(paramSha256(value)) ||
                (before !== undefined && held.has(paramSha256(before))))
            );
          })
        )
          return {
            ok: false,
            refusals: [
              {
                code: signedOverride === undefined ? "GATE_OP_UNAVAILABLE" : "GATE_EXECUTE_PENDING",
                detail:
                  signedOverride === undefined
                    ? "A parameter in this plan cannot change in the current install."
                    : "Waiting for a held parameter on this stack to match its signed value or receive a fresh approval.",
              },
            ],
          };
        return planned;
      },
      consent: (_release, stack, paramNew) => {
        const result = decideConsent({
          mode: "signed",
          plan: { kind: "stack", stack },
          target: adopted.facts,
          adopted: adopted.facts,
          running: stack === "runtime" && runtimeBaseline !== undefined ? [runtimeBaseline] : [],
          facts: factsOf,
          adoptions: state.install_records.adoptions,
          vouched,
          index_minimum: adopted.index_minimum,
          derived: null,
          param_new: paramNew,
          // A defend.disable turns the member-defend stack off without a defend.enable in effect.
          defend_enabled:
            defendEnabled(state) || (stack === "memberDefend" && defendPlan?.params.DefendEnabled === "no"),
          defend_licensed: defendLicensed(state),
        });
        if (!result.ok && result.proof) onGateProof?.(result.proof);
        if (result.ok && hasReleaseAdoption(state) && !usesInstallImage(adopted.release.text)) {
          return {
            proof: mismatch("release format", "present", "absent"),
            ok: false,
            refusals: [
              {
                code: "GATE_ADOPT_DIGEST_EVIDENCE_MISSING",
                detail:
                  "the adopted release does not carry the install image evidence needed to check running workloads",
              },
            ],
          };
        }
        return result;
      },
      cfn: (input) =>
        watchLive !== null && !watchParamsMatch(input, watchLive)
          ? Promise.resolve(blockedPlan(input, "the global route would change other A07 parameters"))
          : inspectStack(planCfn, input),
      putPlan: (key, bytes) => bucket.gate.putIfAbsent(key, bytes),
      discard: discardByArn,
      readPlan: (key) => bucket.gate.get(key),
      readCopy: bucket.readCopy,
      async recheck(input, cs) {
        if (watchLive !== null) {
          if (!watchParamsMatch(input, watchLive))
            return blockedPlan(input, "the existing A07 parameters moved after planning");
          const result = await recheckStack(migrationPort(watchLive.id), input, cs, clock);
          return result.refusals.length > 0 || watchChangesMatch(result)
            ? result
            : blockedPlan(input, "the global route changes moved after planning", result);
        }
        const result = await recheckStack(planPort, input, cs, clock);
        if (runtimeBaseline === undefined || result.refusals.length > 0 || result.changes.length === 0) return result;
        const [current, listed, pinned, runtime] = await Promise.all([
          foldLedger().catch(() => null),
          stableIssue(adoptedSha),
          gateAtRelease(adopted.release),
          installedRuntime().catch(() => null),
        ]);
        const no = (code: GateCode, detail: string) => ({ ...result, refusals: [{ code, detail }] });
        const hold = (proof: AdoptionProof) => {
          onGateProof?.(proof);
          return no(
            "GATE_ADOPT_HEALTH_UNPROVEN",
            proof.kind === "unread" && proof.read === "gate package"
              ? activeReleaseReadUnverified("install service package", adopted.release.text.release)
              : "Waiting for the runtime plan's release checks.",
          );
        };
        if (current?.status !== "folded" || current.degraded !== null) return hold(unread("release history"));
        const effective = adoptedOf(current);
        if (!effective) return hold(unread("release history"));
        if (effective !== adoptedSha) return hold(mismatch("release history", adoptedSha, effective));
        if (listed !== null) {
          if (typeof listed !== "string") return hold(listed);
          return no(listed, "the target is no longer verified in the current stable index");
        }
        if (pinned.kind !== "proven") return hold(pinned);
        const running = runtime?.params.ReleaseSha256;
        if (!runtime || !running || !SHA256_HEX.test(running) || stackPhase(runtime.status) !== "ready")
          return hold(unread("runtime stack"));
        if (running !== runtimeBaseline.release_sha256)
          return hold(mismatch("runtime stack", runtimeBaseline.release_sha256, running));
        return result;
      },
      async changeSetParameters(arn) {
        const d = await planCfn.describeChangeSet(arn, null);
        return Object.fromEntries(d.parameters.map((p) => [p.ParameterKey, p.ParameterValue]));
      },
      window: unsignedStackApply,
    };
    let changing = new Set<string>();
    let planHash = "";
    let executingPlan: GatePlan | null = null;
    let executionRecords = new Set<string>();

    const beforeValues = new Map<string, { sha: string; hash: string }>();
    const pendingIssue: GateIssue = {
      code: "GATE_EXECUTE_PENDING",
      detail: "Waiting for CloudFormation to confirm the outcome of the signed change.",
    };
    const unknownIssue: GateIssue = { code: "GATE_EXECUTE_PENDING", detail: UNKNOWN_ATTEMPT };
    async function previousIssue(): Promise<GateIssue | null> {
      if (
        releaseRecord &&
        !onGateProof &&
        (await observationPending(bucket.gate, releaseRecord)) &&
        !(await recordDecision(bucket.gate, releaseRecord))
      )
        return { code: "GATE_ATTEMPT_UNKNOWN", detail: UNKNOWN_ATTEMPT };
      for (const sha of changing) {
        const prior = await refusedRecord(bucket.gate, sha);
        if (await unreadRefusal(state, prior)) return pendingIssue;
        if (prior?.refusal)
          return {
            code: prior.refusal,
            detail: `The change was not made because the install service refused it (${prior.refusal}). Sign again.`,
          };
      }
      return null;
    }
    function stackActors(stack: GateStack, includes: (name: string, hash: string) => boolean) {
      const actors = new Set(
        state.install_records.params.flatMap((p) =>
          p.by && !writers.get(state)?.finished.has(p.by) && p.stack === stack && includes(p.name, p.value_sha256)
            ? [p.by]
            : [],
        ),
      );
      if (stack === "hubGlobal") {
        const recon = state.install_records.params.find((p) => p.stack === "hub" && p.name === "ReconEnabled");
        if (recon?.by) actors.add(recon.by);
      }
      const prefix = `${stack}.`;
      for (const [key, derived] of actorParams) {
        if (key.startsWith(prefix) && includes(key.slice(prefix.length), paramSha256(derived.value)))
          for (const sha of derived.actors) actors.add(sha);
      }
      if (stack === "hub") {
        const channel = recipientRecord(state);
        if (channel !== null) actors.add(channel);
      }
      if (defendRecord) actors.add(defendRecord);
      if (releaseRecord && (stack === "runtime" || stack === "gate")) actors.add(releaseRecord);
      return actors;
    }
    async function earlierIssue(sha: string, execution: RecordExecution): Promise<GateIssue | null> {
      const outcome = await stackExecution(planCfn, execution);
      if (outcome === "failed") {
        if (pending !== undefined) return pendingIssue;
        try {
          await recordRefusal(state, sha, "GATE_CHANGE_SET_FAILED", null);
          return { code: "GATE_CHANGE_SET_FAILED", detail: "CloudFormation recorded a failed execution. Sign again." };
        } catch {
          return pendingIssue;
        }
      }
      if (outcome === "applied") {
        if (pending !== undefined) return null;
        const bytes = await bucket.gate.get(planKey(execution.plan));
        const earlier = bytes === null ? null : storedPlan(bytes);
        if (earlier?.plan_sha256 === execution.plan) await finishStackRecord(sha, earlier);
        return null;
      }
      return outcome === "unseen" ? unknownIssue : pendingIssue;
    }
    function startingIssue(
      name: string,
      fromHash: string,
      current: string | undefined,
      stackName: string,
    ): GateIssue | null {
      const currentHash = current === undefined ? null : paramSha256(current);
      if (currentHash === fromHash) return null;
      const stack = Object.entries(GATE_STACK_NAMES).find(([, full]) => full === stackName)?.[0];
      const choices = stack === undefined ? null : parameterTargets(stack, name);
      const signed = choices?.find((value) => paramSha256(value) === fromHash) ?? fromHash;
      const actual = current !== undefined && choices?.includes(current) ? current : (currentHash ?? "absent");

      return {
        code: "GATE_PLAN_STALE",
        detail: `${name} was not changed because the signed starting value (${signed}) differs from the live value (${actual}). Sign again.`,
      };
    }

    // Keep the last comparison and the execution claims in the same observation. A concurrent
    // planner can see either the in-flight observation or its execution, never a fresh baseline.
    async function observeStarting(
      name: string,
      stackId: string,
      sendClaims?: () => Promise<void>,
    ): Promise<GateIssue | null> {
      const releases = new Map<string, () => Promise<void>>();
      try {
        for (const { sha } of beforeValues.values()) {
          if (releases.has(sha)) continue;
          const finish = await observationAttempt(bucket.gate, sha);
          if (typeof finish === "string") return { code: attemptCode(finish), detail: finish };
          releases.set(sha, () => finish(null));
          const prior = await recordDecision(bucket.gate, sha);
          if (await unreadRefusal(state, prior)) return pendingIssue;
          if (prior?.refusal)
            return { code: prior.refusal, detail: "The install service already refused this change. Sign again." };
          if (prior || (await readRecordExecution(bucket.gate, sha, name))) return pendingIssue;
        }
        if (releases.size) {
          const current = await stackRead(planCfn, stackId).catch(() => null);
          if (!current) return pendingIssue;
          for (const [param, before] of beforeValues) {
            const issue = startingIssue(param, before.hash, current.params[param], name);
            if (!issue) continue;
            const release = releases.get(before.sha);
            releases.delete(before.sha);
            await recordRefusal(state, before.sha, issue.code, gateDecision);
            await release?.();
            return issue;
          }
        }
        await sendClaims?.();
        return null;
      } catch (error) {
        if (error instanceof WriterIssue) return error.issue;
        return pendingIssue;
      } finally {
        for (const finish of releases.values()) await finish();
      }
    }

    async function finishStackRecord(sha: string, plan: GatePlan) {
      const rows = state.install_records.params.filter((row) => row.by === sha);
      if (
        rows.length === 0 ||
        rows.some(
          (row) =>
            row.stack !== plan.stack ||
            row.name === "ReconEnabled" ||
            !plan.params.some((p) => p.name === row.name && p.value_sha256 === row.value_sha256),
        )
      )
        return;
      await finishRecord(bucket.gate, { record_sha256: sha, outcome: "applied" });
    }

    // Attribute only changes that passed consent and match the writer's signed values. A bad
    // caller-supplied request cannot finish somebody else's record.
    async function checked(input: CfnPlanInput, inspect: () => Promise<CfnPlanResult>) {
      const live = plannedLive.get(input.stackName);
      const values = new Map(input.params.map((p) => [p.name, p.value]));
      changing = new Set();
      executionRecords = new Set();
      beforeValues.clear();
      let pending: GateIssue | null = null;
      for (const row of state.install_records.params) {
        if (row.by !== null && independentDeployments.get(state)?.has(row.by)) continue;
        const value = values.get(row.name);
        if (
          row.by &&
          GATE_STACK_NAMES[row.stack] === input.stackName &&
          value !== undefined &&
          row.value_sha256 === paramSha256(value)
        ) {
          const before = writers.get(state)?.signedBefore.get(`${row.by}:${row.stack}.${row.name}`);
          if (before !== undefined) {
            changing.add(row.by);
            executionRecords.add(row.by);
            const execution = await readRecordExecution(bucket.gate, row.by, input.stackName);
            if (execution !== null) {
              pending = (await earlierIssue(row.by, execution)) ?? pending;
              continue;
            }
            beforeValues.set(row.name, { sha: row.by, hash: before });
          }
        }
        if (
          row.by &&
          row.stack === "hub" &&
          row.name === "ReconEnabled" &&
          watchLive &&
          values.get(RECON_GLOBAL_PARAM) !== watchLive.params[RECON_GLOBAL_PARAM]
        )
          changing.add(row.by);
      }
      if (
        input.stackName === STACK_NAMES.hub &&
        live &&
        ["AlertTopicSubscriptions", "NoticeTopicSubscriptions"].some(
          (name) => (values.get(name) ?? "") !== (live[name] ?? ""),
        )
      ) {
        const source = appliedChannelRecords(state).at(-1);
        if (source) changing.add(source.body_sha256);
      }
      const targetStack = Object.entries(GATE_STACK_NAMES).find(([, name]) => name === input.stackName)?.[0];
      for (const p of input.params) {
        const derived = actorParams.get(`${targetStack}.${p.name}`);
        if (derived?.value === p.value && live?.[p.name] !== p.value)
          for (const sha of derived.actors) if (!(await recordDecision(bucket.gate, sha))) changing.add(sha);
      }
      const alters = live == null || input.params.some((p) => p.value !== live[p.name]);
      if (alters && defendRecord && (await recordDecision(bucket.gate, defendRecord)) === null)
        changing.add(defendRecord);
      if (
        (alters || (executingPlan?.changes.length ?? 0) > 0) &&
        releaseRecord &&
        (input.stackName === STACK_NAMES.runtime || input.stackName === STACK_NAMES.gate) &&
        (await recordDecision(bucket.gate, releaseRecord)) === null
      )
        changing.add(releaseRecord);
      for (const sha of changing) {
        if (executionRecords.has(sha)) continue;
        if ((await recordDecision(bucket.gate, sha))?.outcome === "applied") continue;
        executionRecords.add(sha);
        const operation = await readRecordExecution(bucket.gate, sha, input.stackName);
        if (operation === null) continue;
        pending = (await earlierIssue(sha, operation)) ?? pending;
      }
      const start = await observeStarting(input.stackName, input.stackName);
      if (start && writerPending(start.code)) pending = start;
      const prior = (start && !writerPending(start.code) ? start : null) ?? (await previousIssue());
      if (prior) {
        const decisions = await Promise.all([...changing].map((sha) => recordDecision(bucket.gate, sha)));
        if (decisions.some((decision) => decision === null))
          return blockedPlan(
            input,
            `${prior.detail} Other signed changes wait for the next plan.`,
            undefined,
            "GATE_EXECUTE_PENDING",
          );
        return blockedPlan(input, prior.detail, undefined, prior.code);
      }
      const issue = pending ?? (await pagerIssue(input));
      const result = issue
        ? blockedPlan(input, issue.detail ?? issue.code, undefined, issue.code)
        : await inspect().catch(() =>
            blockedPlan(
              input,
              "Waiting for CloudFormation to return the change set.",
              undefined,
              "GATE_EXECUTE_PENDING",
            ),
          );
      const refusal = result.refusals[0];
      if (refusal && refusal.code !== "GATE_PARAM_NOT_READ" && !writerPending(refusal.code))
        for (const sha of changing) await recordRefusal(state, sha, refusal.code, gateDecision);
      return result;
    }
    return {
      ...deps,
      cfn: (input) => checked(input, () => deps.cfn(input)),
      recheck: (input, cs) => checked(input, () => deps.recheck(input, cs)),
      beforeExecute: async (p) =>
        (await previousIssue()) ??
        (await edgeBindingBeforeExecute(p)) ??
        (await syncSignIn(p, p.stack === "edge" ? beforeValues.get("PasskeySignIn") : undefined)) ??
        syncSbomKey(p),
      async resumeExecution(plan) {
        planHash = plan.plan_sha256;
        executingPlan = plan;
        const name = stackNameOf(plan.stack, plan.instance);
        if (name === null || plan.change_set_arn === null) return null;
        const actors = stackActors(plan.stack, (name, hash) =>
          plan.params.some((p) => p.name === name && p.value_sha256 === hash),
        );
        for (const sha of actors) {
          if ((await recordDecision(bucket.gate, sha))?.outcome === "applied") continue;
          const execution = await readRecordExecution(bucket.gate, sha, name);
          if (execution?.plan !== planHash) continue;
          changing.add(sha);
          const issue = await previousIssue();
          if (issue) return { ok: false, refusals: [issue] };
          const outcome = await stackExecution(planCfn, execution);
          if (outcome === "applied") {
            await finishStackRecord(sha, plan);
            return {
              ok: true,
              plan_sha256: planHash,
              executed: true,
              change_set_arn: plan.change_set_arn,
            };
          }
          if (outcome === "failed") {
            try {
              await recordRefusal(state, sha, "GATE_CHANGE_SET_FAILED", null);
            } catch {
              return { ok: false, refusals: [pendingIssue] };
            }
            return { ok: false, refusals: [(await previousIssue()) ?? pendingIssue] };
          }
          return { ok: false, refusals: [outcome === "unseen" ? unknownIssue : pendingIssue] };
        }
        return null;
      },
      window: async () => {
        const window = await deps.window();
        if (!window.ok) return window;
        return {
          ...window,
          async execute(arn, name, original) {
            const stackId = executionRecords.size === 0 ? null : (await planCfn.describeChangeSet(arn, null)).stackId;
            try {
              await window.execute(arn, name, original, async (token) => {
                const refused = await previousIssue();
                if (refused !== null) throw new WriterIssue(refused);
                if (stackId === null) return;
                const issue = await observeStarting(name, stackId, async () => {
                  for (const sha of executionRecords) {
                    const won = await claimRecordExecution(bucket.gate, sha, name, {
                      plan: planHash,
                      token,
                      stackId,
                    }).catch(() => {
                      throw new WriterIssue({ code: "GATE_EXECUTE_PENDING", detail: ATTEMPT_WRITE_FAILED });
                    });
                    if (!won) throw new WriterIssue(unknownIssue);
                  }
                });
                if (issue) throw new WriterIssue(issue);
              });
              if (executingPlan && stackId !== null) {
                for (const sha of executionRecords) {
                  const operation = await readRecordExecution(bucket.gate, sha, name);
                  if (operation !== null && (await stackExecution(planCfn, operation)) === "applied")
                    await finishStackRecord(sha, executingPlan);
                }
              }
            } catch (error) {
              if (definiteExecuteDecline(error)) {
                if (changing.size > 0) {
                  try {
                    for (const sha of changing) await recordRefusal(state, sha, "GATE_CHANGE_SET_FAILED", null);
                  } catch {
                    throw new WriterIssue({
                      code: "GATE_EXECUTE_PENDING",
                      detail: "Waiting to record CloudFormation's execution outcome.",
                    });
                  }
                  throw new WriterIssue(
                    {
                      code: "GATE_CHANGE_SET_FAILED",
                      detail: "The change was not made because CloudFormation declined execution. Sign again.",
                    },
                    error,
                  );
                }
              } else if (executionRecords.size > 0 && !(error instanceof WriterIssue)) {
                const provider = error instanceof CloudFormationOutcomeUnknown ? error.sendFailure : undefined;
                throw new WriterIssue(pendingIssue, provider instanceof AwsError ? provider : undefined);
              }
              throw error;
            }
          },
        };
      },
    };
  }

  const issueAnswer = (op: "plan" | "apply" | "sweep" | "kube.plan" | "kube.apply", i: GateIssue): GateResponse =>
    refused(op, i.code, i.detail);

  async function stackExecution(cfn: CloudFormationClient, execution: RecordExecution) {
    let next: string | null = null;
    for (let page = 0; page < 10; page++) {
      const events: Awaited<ReturnType<CloudFormationClient["describeStackEvents"]>> | null = await cfn
        .describeStackEvents(execution.stackId, next)
        .catch(() => null);
      if (events === null) break;
      const event = events.items.find(
        (e) =>
          e.clientRequestToken === execution.token &&
          e.stackId === execution.stackId &&
          e.resourceType === "AWS::CloudFormation::Stack" &&
          e.logicalResourceId === execution.stackId.split("/")[1],
      );
      if (event !== undefined) {
        const status = event.resourceStatus;
        if (status === "UPDATE_COMPLETE" || status === "CREATE_COMPLETE" || status === "IMPORT_COMPLETE")
          return "applied";
        if (status?.endsWith("ROLLBACK_COMPLETE") || status?.endsWith("_FAILED")) return "failed";
        if (status?.endsWith("_IN_PROGRESS")) return "pending";
        break;
      }
      if (events.next === null) break;
      next = events.next;
    }
    const bytes = await bucket.gate.get(planKey(execution.plan)).catch(() => null);
    const plan = bytes === null ? null : storedPlan(bytes);
    if (plan?.plan_sha256 === execution.plan && plan.change_set_arn) {
      const change = await cfn.describeChangeSet(plan.change_set_arn, null).catch(() => null);
      if (change?.stackId === execution.stackId && change.changeSetId === plan.change_set_arn) {
        if (change.executionStatus === "EXECUTE_FAILED") return "failed";
        if (change.executionStatus === "EXECUTE_IN_PROGRESS") return "pending";
      }
    }
    return "unseen";
  }

  class WriterIssue extends Error {
    constructor(
      readonly issue: GateIssue,
      readonly providerFailure?: AwsError,
    ) {
      super(issue.code);
    }
  }

  function definiteAwsDecline(error: unknown): error is AwsError {
    return (
      error instanceof AwsError &&
      error.status >= 400 &&
      error.status < 500 &&
      error.kind !== "throttled" &&
      error.kind !== "malformed" &&
      error.kind !== "conflict" &&
      error.code !== "TokenAlreadyExists"
    );
  }

  const definiteExecuteDecline = (error: unknown): error is AwsError =>
    definiteAwsDecline(error) && error.operation === "ExecuteChangeSet";

  // This diagnostic belongs to the unsigned reply. Persisted plans and signed writer receipts keep their existing codes.
  const cloudFormationIssue = (error: unknown): GateIssue | null => {
    const aws =
      error instanceof WriterIssue
        ? error.providerFailure
        : error instanceof CloudFormationOutcomeUnknown
          ? error.sendFailure
          : error;
    if (!(aws instanceof AwsError) || aws.service !== "cloudformation" || aws.providerMessage === null) return null;
    return {
      code:
        error instanceof WriterIssue
          ? error.issue.code
          : error instanceof CloudFormationOutcomeUnknown
            ? "GATE_EXECUTE_PENDING"
            : "GATE_CHANGE_SET_FAILED",
      detail: `AWS operation: cloudformation:${aws.operation}\nAWS error code: ${aws.code} (HTTP ${aws.status})\nAWS message: ${awsMessageLine(aws.providerMessage)}`,
    };
  };

  /** An apply whose CloudFormation call fails is a refusal, never a thrown error: nothing else was written. */
  async function guarded(run: () => Promise<ApplyResult>, diagnostic = false): Promise<ApplyResult> {
    try {
      return await run();
    } catch (error) {
      return {
        ok: false,
        refusals: [
          (diagnostic ? cloudFormationIssue(error) : null) ??
            (error instanceof WriterIssue
              ? error.issue
              : { code: "GATE_EXECUTE_PENDING", detail: "Waiting for the stack operation to be verified." }),
        ],
      };
    }
  }

  async function folded(op: "plan" | "apply" | "sweep" | "readback"): Promise<FoldState | GateResponse> {
    try {
      const state = await foldLedger(true);
      if (state.degraded !== null || state.status !== "folded") {
        const why = degradedOf(state);
        return refused(
          op,
          "GATE_FOLD_DEGRADED",
          `the install service could not fold the ledger (${why}), so it plans nothing`,
        );
      }
      const hold = installationHold(state);
      if (hold) return refused(op, hold.code, hold.detail);
      return state;
    } catch {
      return refused(op, "GATE_FOLD_DEGRADED", "the install service could not read the ledger, so it plans nothing");
    }
  }

  async function plan(r: StackPlanAsk): Promise<GateResponse> {
    const state = await folded("plan");
    if ("ok" in state) return state;
    const defendPlan = await defendPlanFor(state, r.stack, undefined);
    // A Defend stack the fold derives nothing for is refused before any read: no licence, or no effective record.
    if (DEFEND_GATE_STACKS.includes(r.stack) && defendPlan === null) {
      return defendLicensed(state)
        ? refused("plan", "GATE_NEEDS_DEFEND", "a Defend stack needs an effective defend.enable record")
        : refused("plan", "GATE_NEEDS_DEFEND_LICENSE", DEFEND_LICENSE_WORDS);
    }
    const deps = await planDeps(state, releases(), r.index_chain, undefined, defendPlan, undefined, r.stack);
    if ("code" in deps) return issueAnswer("plan", deps);
    const out = await planStackOp(deps, {
      ...r,
      index_chain: [...r.index_chain],
      keeper_params: { ...r.keeper_params },
    }).catch((error: unknown) => {
      const issue = cloudFormationIssue(error);
      if (issue === null) throw error;
      return { ok: false as const, refusals: [issue] };
    });
    if (!out.ok) return { ok: false, op: "plan", refusals: out.refusals.slice(0, 64).map((x) => ({ ...x })) };
    return { ok: true, op: "plan", plan: JSON.parse(JSON.stringify(out.plan)) };
  }

  async function apply(plan_sha256: string): Promise<GateResponse> {
    const state = await folded("apply");
    if ("ok" in state) return state;
    // A Defend stack's plan is re-derived from the same fold and the gate's own reads.
    const held = /^[0-9a-f]{64}$/.test(plan_sha256)
      ? await bucket.gate.get(planKey(plan_sha256)).catch(() => null)
      : null;
    const stored = held === null ? null : storedPlan(held);
    if (stored?.stack === "memberAudit")
      return refused(
        "apply",
        "GATE_BOOTSTRAP_CLOSED",
        "The first signature closed the original regional forwarding plan.",
      );
    const at = stored === null ? undefined : CHANGE_SET_REGION.exec(stored.change_set_arn ?? "")?.[1];
    const defendPlan = stored === null ? null : await defendPlanFor(state, stored.stack, stored.instance, at);
    const deps = await planDeps(state, releases(), [], undefined, defendPlan, undefined, stored?.stack);
    if ("code" in deps) return issueAnswer("apply", deps);
    const out = await guarded(() => applyOp(deps, plan_sha256), true);
    if (!out.ok) return { ok: false, op: "apply", refusals: out.refusals.slice(0, 64).map((x) => ({ ...x })) };
    return {
      ok: true,
      op: "apply",
      plan_sha256: out.plan_sha256,
      executed: out.executed,
      change_set_arn: out.change_set_arn,
    };
  }

  async function defendSubscribed(topic?: ConfirmSubscriptionPlan["topic"]) {
    const subs = await collectPages((t) => subscriptions(topicArn(topic), t), {
      maxPages: 20,
      maxItems: 2000,
    });
    return new Set(
      subs
        .filter((x) => x.protocol === "email" && x.endpoint !== null)
        .map((x) => (x.endpoint as string).toLowerCase()),
    );
  }

  /** Read the actual plans' parameter inputs under the gate's role, without publishing or applying a plan. */
  async function checkReadback(r: Extract<ReadbackAsk, { check: true }>): Promise<GateResponse> {
    const op = "readback";
    const state = await foldLedger();
    const held = installationHold(state);
    if (held !== null) return refused(op, held.code, held.detail);
    const inputs = await readbackInputs(
      {
        fold: async () => state,
        hubLive: () => liveOf(cfn, "hub"),
        hubDerived: async (s) => (await readEffective(estateReads(s), s, now())).params,
      },
      r,
    );
    if ("ok" in inputs) return inputs;
    const input = reads.get(state);
    if (input === undefined) return refused(op, "GATE_FOLD_DEGRADED", "The first signature could not be read.");
    const at = Math.floor(now() / 1000) * 1000;
    const proposed = state.a17_readback
      ? state
      : fold({ ...input, commitments: { ...input.commitments, a17_readback: inputs.value } }, { early: at, late: at });
    const effective = await readEffective(estateReads(proposed), proposed, now());
    const deploy = effective.defend_deploy;
    if (deploy === null) return refused(op, "GATE_NEEDS_DEFEND", "The first signature does not enable Defend.");
    if ("refusal" in deploy) return refused(op, deploy.refusal, deploy.detail);
    if (deploy.unproved.length > 0)
      return refused(
        op,
        "GATE_PARAM_NOT_READ",
        "The install service could not verify the signed confirmation channels.",
      );
    const release_sha256 = adoptedOf(state);
    if (release_sha256 === null) return refused(op, "GATE_FOLD_DEGRADED", "The ledger names no adopted release.");
    if (release_sha256 !== r.release_sha256)
      return refused(
        op,
        "GATE_PLAN_STALE",
        "The install service adopted another release. Check the installed release, then run setup again.",
      );
    effectiveRuns.set(proposed, effective);
    const rel = releases();
    const inspect = async (
      target: FoldState,
      p: DefendStackPlan | null,
      change?: NonNullable<typeof inputs.change>,
    ) => {
      const pending = new Set<string>();
      const deps = await planDeps(
        target,
        rel,
        [],
        change?.signed ?? {},
        p,
        change?.keeper_params,
        undefined,
        undefined,
        undefined,
        pending,
      );
      if ("code" in deps) return [deps];
      const request: StackPlanRequest = {
        release_sha256,
        index_chain: [],
        ...(p === null ? { stack: "hub" as const } : defendStackOf(p)),
        keeper_params: p === null ? (change?.keeper_params ?? {}) : defendKeeperParams(p),
      };
      const loaded = await deps.release(request);
      if (!loaded.ok) return [{ code: loaded.code, detail: loaded.detail }];
      const line = loaded.release.file;
      const bytes = await bucket.get(releaseObjectKey(line.sha256));
      if (bytes === null || !fileMatches(line.name, bytes, line))
        return [
          { code: "GATE_TEMPLATE_FOREIGN" as const, detail: `${line.name}: release bytes could not be verified` },
        ];
      const result = await readStackInputs(deps, request, loaded.release, bytes);
      return result.ok
        ? []
        : result.refusals.filter(
            (refusal) => refusal.code !== "GATE_PARAM_NOT_READ" || !pending.has(refusal.detail.split(":", 1)[0] ?? ""),
          );
    };
    const topics = new Set<ConfirmSubscriptionPlan["topic"]>();
    if (deploy.pager != null) topics.add(deploy.pager.plan.topic);
    if (deploy.subscriptions.length > 0) {
      const status = await statusOf(cfn, "defend");
      if (status !== null && SETTLED_STATUSES.has(status)) topics.add(CONFIRM_TOPIC);
    }
    const issues = (
      await Promise.all([
        ...(inputs.change === null ? [] : [inspect(state, null, inputs.change)]),
        ...deploy.stacks.map((p) => inspect(proposed, p)),
        ...[...topics].map((topic) =>
          defendSubscribed(topic).then(
            () => [],
            () => [
              {
                code: "GATE_PARAM_NOT_READ" as const,
                detail: `The install service could not read ${topic} subscriptions.`,
              },
            ],
          ),
        ),
      ])
    )
      .flat()
      .slice(0, 64);
    return issues.length ? { ok: false, op, refusals: issues } : { ok: true, op, readback_sha256: inputs.value };
  }

  /** the A17 readback, the hub stack planned and applied as the bell plans it, with the readback added. */
  async function readback(r: Exclude<ReadbackAsk, { check: true }>): Promise<GateResponse> {
    const state = await folded("readback");
    if ("ok" in state) return state;
    const rel = releases();
    const held = new Map<
      string,
      { signed: Readonly<Record<string, string>>; values: Readonly<Record<string, string>> }
    >();
    // The newest event's token before the apply: a failure event counts only under the token of the operation it ran.
    let before: string | null = null;
    const hubEvents = async () => (await cfn.describeStackEvents(GATE_STACK_NAMES.hub, null)).items;
    return await recordReadback(
      {
        fold: () => ("signed" in r ? foldLedger() : Promise.resolve(state)),
        deploymentFacts: (s) => deploymentFacts(s.genesis?.defend_deployment?.facts.path_targets),
        hubLive: () => liveOf(cfn, "hub"),
        hubDerived: async (s) => (await readEffective(estateReads(s), s, now())).params,
        async plan({ keeper_params, signed }) {
          const d = await planDeps(state, rel, [], signed, undefined, keeper_params);
          if ("code" in d) return { ok: false, refusals: [d] };
          const release_sha256 = adoptedOf(state) as string;
          const out = await planStackOp(d, { release_sha256, index_chain: [], stack: "hub", keeper_params });
          if (out.ok) held.set(out.plan.plan_sha256, { signed, values: keeper_params });
          return out;
        },
        async apply(plan_sha256) {
          const h = held.get(plan_sha256);
          const d = await planDeps(state, rel, [], h?.signed ?? {}, undefined, h?.values);
          if ("code" in d) return { ok: false, refusals: [d] };
          before = await hubEvents().then(
            (e) => e[0]?.clientRequestToken ?? null,
            () => null,
          );
          return await guarded(() => applyOp(d, plan_sha256));
        },
        async denied() {
          const events = await hubEvents();
          const token = events[0]?.clientRequestToken ?? null;
          if (token === null || token === before) return null;
          const failed = events.find(
            (e) =>
              e.clientRequestToken === token &&
              e.logicalResourceId === "HubRole" &&
              e.resourceStatus === "UPDATE_FAILED",
          );
          return failed?.resourceStatusReason == null ? null : explicitDeny(failed.resourceStatusReason);
        },
      },
      r,
    );
  }

  /** `discard`: a stored plan's change set deleted. It reads no ledger and no release: the plan names its own. */
  async function discard(plan_sha256: string): Promise<GateResponse> {
    let out: Awaited<ReturnType<typeof discardOp>>;
    try {
      out = await discardOp({ readPlan: (key) => bucket.gate.get(key), discard: discardByArn }, plan_sha256);
    } catch {
      return refused(
        "discard",
        "GATE_CHANGE_SET_FAILED",
        "CloudFormation did not take the delete; nothing was applied",
      );
    }
    if (!out.ok) return { ok: false, op: "discard", refusals: out.refusals.slice(0, 64).map((x) => ({ ...x })) };
    return {
      ok: true,
      op: "discard",
      plan_sha256: out.plan_sha256,
      deleted: out.deleted,
      change_set_arn: out.change_set_arn,
    };
  }

  const bootstrapCloseObservation = () =>
    s3.getObject(config.releaseBucket, bootstrapCloseObservationKey, { maxBytes: 512 }).catch((error: unknown) => {
      if (isNotFound(error)) return null;
      throw error;
    });

  async function observeBootstrapClose(
    current: Awaited<ReturnType<typeof bootstrapCloseObservation>>,
    refusal: BootstrapCloseRefusal | null,
  ) {
    const bytes = Buffer.from(JSON.stringify(refusal));
    if (current === null) {
      if (refusal !== null) await bucket.gate.putIfAbsent(bootstrapCloseObservationKey, bytes);
    } else if (current.etag !== null && !current.body.equals(bytes)) {
      await s3.putObjectIfMatch(config.releaseBucket, bootstrapCloseObservationKey, bytes, current.etag);
    }
  }

  async function sweep(): Promise<GateResponse> {
    const state = await folded("sweep");
    if ("ok" in state) return state;
    if (installationHold(state) === null) await settleRegionalAudit();
    const rel = releases();
    const deps = await planDeps(state, rel, []);
    if ("code" in deps) return issueAnswer("sweep", deps);
    const adoptedSha = adoptedOf(state) as string;
    const adopted = rel.loaded.get(adoptedSha) as Loaded;
    const gateLive = await gateStackRead();
    const close = gateLive?.params.GateBootstrap === "yes";
    let closeThrottled = false;
    let closeCode: SweepCloseCode | undefined;
    let closePending = false;
    let closeReportedOnReadback = false;
    let closeObservationUnread = false;
    let closed = false;
    let closureRefusal: BootstrapCloseRefusal | null = null;
    if (close && timeLeftMs() > 5000) {
      const current = await bootstrapCloseObservation().catch(() => undefined);
      closeObservationUnread = current === undefined;
      const prior = readBootstrapCloseRefusal(current?.body ?? null);
      const approval = effectiveAdoptions(state).at(-1)?.body_sha256 ?? state.genesis?.commitment;
      const attemptClose = () => invokeApplier({ op: "close-bootstrap" });
      const raw =
        current === undefined
          ? null
          : prior?.inputs === undefined
            ? await attemptClose()
            : await invokeApplier({ op: "bootstrap-close-status" }).then((probe) =>
                probe === '{"ok":true}' ? attemptClose() : probe,
              );
      if (raw) {
        try {
          const answer: unknown = JSON.parse(raw);
          if (
            typeof answer === "object" &&
            answer !== null &&
            "ok" in answer &&
            answer.ok === false &&
            "code" in answer
          )
            closeCode = SWEEP_CLOSE_CODES.find((code) => code === answer.code);
        } catch {
          // A malformed reply cannot establish a refusal code.
        }
      }
      let refusal = readBootstrapCloseRefusal(raw, true);
      // Alpha.4 cannot answer the status operation. Distinguish it from a current applier's ordinary close failure.
      if (
        refusal === null &&
        prior === null &&
        raw === '{"ok":false,"code":"APPLIER_BOOTSTRAP_CLOSE_REFUSED"}' &&
        config.installedHosting.hosting === "ecs" &&
        (await invokeApplier({ op: "bootstrap-close-status" })) === '{"ok":false,"code":"APPLIER_REQUEST_INVALID"}'
      ) {
        refusal = {
          ok: false,
          code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
          configured: "eks",
          installation: "ecs",
          inputs: createHash("sha256").update("legacy-eks-only-applier").digest("hex"),
          since: now(),
          unchanged: false,
          legacy: true,
        };
      }
      if (refusal !== null) {
        const inputs =
          refusal.inputs === undefined
            ? undefined
            : createHash("sha256")
                .update(canonicalJson([approval ?? null, adoptedSha, gateLive.params, refusal.inputs]))
                .digest("hex");
        const unchanged = inputs !== undefined && inputs === prior?.inputs;
        closureRefusal = {
          ...refusal,
          ...(inputs === undefined ? {} : { inputs }),
          since: unchanged && prior !== null ? prior.since : now(),
          unchanged,
        };
      }
      closeThrottled = raw === throttleAnswer;
      closePending = applierBusy(raw);
      const accepted = raw === '{"ok":true}';
      // The hourly alarm measures the stack's held state, including when only the applier's status was read.
      const settled = accepted || bootstrapLapsed(gateLive, now()) ? await gateStackRead() : null;
      closed =
        settled !== null &&
        /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(settled.status) &&
        settled.params.GateBootstrap === "no";
      const settledYes = settled?.params.GateBootstrap === "yes" && /_(COMPLETE|FAILED)$/.test(settled.status);
      if (accepted) closePending = !closed && !settledYes;
      if (settledYes && bootstrapLapsed(settled, now())) {
        closeReportedOnReadback = accepted;
        reports.bootstrapCloseFailed?.(accepted ? "settled_yes" : "refused");
      }
      if (current !== undefined && (closureRefusal !== null || closed)) {
        // A failed observation write leaves Install's last record intact. The sweep still reports this answer.
        await observeBootstrapClose(current, closed ? null : closureRefusal).catch(() => undefined);
      } else if (closeCode === undefined) {
        closureRefusal = prior;
      }
    } else if (close && /_(COMPLETE|FAILED)$/.test(gateLive.status) && bootstrapLapsed(gateLive, now())) {
      reports.bootstrapCloseFailed?.("settled_yes");
    } else if (gateLive?.params.GateBootstrap === "no") {
      await bootstrapCloseObservation()
        .then((current) => observeBootstrapClose(current, null))
        .catch(() => undefined);
    }
    const result = await sweepExpiry({
      async stacks() {
        const out: SweepStack[] = [];
        for (const stack of BELL_STACKS) {
          const live = await liveOf(cfn, stack);
          if (live === null) continue;
          const line = adopted.release.text.files.find((f) => f.name === templateFile(stack));
          const bytes = line === undefined ? null : await bucket.get(releaseObjectKey(line.sha256));
          if (line === undefined || bytes === null || !fileMatches(line.name, bytes, line)) continue;
          out.push({ stack, live, template: parseTemplateStrict(bytes) });
        }
        return out;
      },
      adopted_release_sha256: adoptedSha,
      timeBoxed: adopted.params?.time_boxed.filter((name) => name !== "GateBootstrap") ?? [],
      signed: (stack, name) =>
        signedState(state.install_records.params, stack, state.genesis?.commitment ?? null).get(name)?.value_sha256 ??
        null,
      plan: (r) => planStackOp(deps, r),
      apply: (sha) => guarded(() => applyOp(deps, sha)),
    });
    // On ECS, every sweep also reads the cluster back against the stack (ecs-runtime.ts): there is no admission.
    const rollout = onEcs ? await journalAdoption().catch(() => undefined) : undefined;
    const { current, previous } = runtimeReadbackReleases(adoptedSha, rollout);
    const readback = await runtimeReadbackIssues(
      rel.loaded.has(current) ? current : adoptedSha,
      previous ? rel.known(previous)?.release : undefined,
    );
    return {
      ok: true,
      op: "sweep",
      reverts: [
        ...(close ? [{ stack: "gate" as const, params: ["GateBootstrap"], plan_sha256: null, applied: closed }] : []),
        ...result.reverts.map((x) => ({ ...x, params: [...x.params] })),
      ],
      issues: [
        ...(close && !closed && !closeReportedOnReadback
          ? [
              closureRefusal !== null
                ? { code: closureRefusal.code, detail: bootstrapCloseSentence(closureRefusal) }
                : closeCode !== undefined
                  ? {
                      code: closeCode,
                      detail: `${closeCode}: Bootstrap remains open. Check the gate stack change in the applier log.`,
                    }
                  : closeThrottled
                    ? throttleIssue
                    : closePending
                      ? {
                          code: "GATE_EXECUTE_PENDING" as const,
                          detail: "The bootstrap closure is pending on wardensec-gate.",
                        }
                      : {
                          code: "GATE_CHANGE_SET_FAILED" as const,
                          detail: closeObservationUnread
                            ? "The install service could not read the last bootstrap close check."
                            : "The independent applier could not close the bootstrap window.",
                        },
            ]
          : []),
        ...result.issues,
        ...readback,
      ]
        .slice(0, 64)
        .map((x) => ({ ...x })),
    };
  }

  // ---- release adoption (through the hands) -------------------------------------------------
  //
  // An effective release.adopt is rendered with the gate's own values, before any stack moves; every input not yet
  // read is named by the render's GATE_PARAM_NOT_READ, so nothing moves and the journal says why.

  // The hands answer within their own timeout (a dry run, an apply or a settle's wait), so the head waits that long
  // and the round trip, never the ten-second default.
  const handsInvoke: HandsInvoke = (payload) =>
    lambdaClient({ ...opts, deadlineMs: HANDS_INVOKE_DEADLINE_MS }).invoke(
      "wardensec-gate-kube",
      "live",
      JSON.parse(payload) as Record<string, unknown>,
    );
  /** Keeps a union's measurement of the cluster controllers in gate/cluster.json, for R11. */
  const keepControllers = async (kube_plan_sha256: string, m: ControllerMeasurement): Promise<void> => {
    const measured_at = new Date(now()).toISOString();
    reports.clusterRecord?.(
      await recordControllers(
        { s3, bucket: config.releaseBucket, clusterArn: config.clusterArn },
        { kube_plan_sha256, measured_at, ...m },
      ),
    );
  };

  /** All render inputs come from the gate's own checked stack reads on this plan or re-plan. */
  async function stackOutputs(
    bootstrap?: Map<GateStack, ReadStack>,
  ): Promise<(Pick<RuntimeEnv, "outputs" | "runtimeStack"> & { residentDefend: boolean }) | StackOutputError> {
    let residentDefend = false;
    const outputs: ValueEnv["outputs"] = {};
    let runtimeStack: RuntimeEnv["runtimeStack"];
    for (const key of [
      "base",
      "hub",
      onEcs ? "runtime" : "cluster",
      "edge",
      "gate",
    ] as const satisfies readonly StackKey[]) {
      try {
        const s = (await outputCfn.describeStacks(STACK_NAMES[key], null)).items[0];
        if (key === "cluster" && s) {
          const flags = s.parameters.filter((p) => p.key === "DefendEnabled");
          if (flags.length > 1 || flags.some((p) => p.value !== "yes" && p.value !== "no"))
            throw new StackOutputError("Invalid cluster Defend setting.");
          residentDefend = flags[0]?.value === "yes";
        }
        if (key === "runtime" && s) runtimeStack = { partition, stack: s };
        else if (s !== undefined) outputs[key] = Object.fromEntries(s.outputs.map((o) => [o.key, o.value ?? ""]));
        if (bootstrap && s && PRE_GENESIS_STACKS.includes(key)) {
          if (new Set(s.parameters.map(({ key }) => key)).size !== s.parameters.length)
            throw new Error("duplicate publication source parameter");
          bootstrap.set(key, preGenesisRead(key, STACK_NAMES[key], templateFile(key), stackParameters(s).params));
        }
      } catch (e) {
        return e instanceof StackOutputError
          ? e
          : new StackOutputError(
              `${STACK_NAMES[key]}: expected a settled stack for install ${config.installId}; no stack was read`,
            );
      }
    }
    return { outputs, residentDefend, ...(runtimeStack && { runtimeStack }) };
  }

  /**
   * The parameters the gate planned, as `params:planned`: after genesis the signed state its own fold holds; before
   * genesis the live parameters of the stacks it applied in its bootstrap window, each hashed here, a time-boxed one at
   * its closed form (planned-params.ts TIME_BOXED_CLOSED). A parameter a
   * stack holds that the release's template does not carry (a hub on the previous template) is left out; a stack the
   * release lists no template for leaves the set unread, and the reason names it.
   */
  async function plannedParamsOf(
    state: FoldState | null,
    l: Loaded,
    bootstrap?: ReadonlyMap<GateStack, ReadStack>,
  ): Promise<PlannedRead> {
    const stacks: ReadStack[] = [];
    if (state !== null) {
      for (const stack of new Set(state.install_records.params.map((p) => p.stack))) {
        const recorded = state.install_records.params.filter((p) => p.stack === stack);
        const changed = recorded.filter((p) => p.by !== null);
        if (changed.length) {
          const actual = await stackRead(cfn, GATE_STACK_NAMES[stack]).catch(() => null);
          if (
            !actual ||
            actual.params.InstallId !== config.installId ||
            !SETTLED_STATUSES.has(actual.status) ||
            !changed.every(
              (p) =>
                actual.params[p.name] !== undefined && paramSha256(actual.params[p.name] as string) === p.value_sha256,
            )
          ) {
            return { ok: false, notRead: `parameters of ${stack}: the signed change has no settled stack readback` };
          }
        }
        stacks.push({
          stack,
          stackName: GATE_STACK_NAMES[stack as GateStack] ?? stack,
          file: templateFile(stack as GateStack),
          params: recorded.map((p) => ({ name: p.name, value_sha256: p.value_sha256, value: p.shown })),
        });
      }
    } else {
      // Never the ECS stack: it carries this snapshot's reference (InstallParams), and the kernel's genesis signs no stack
      // it does not list (STACK_TEMPLATES).
      for (const stack of PRE_GENESIS_STACKS) {
        const sampled = bootstrap?.get(stack);
        if (sampled) {
          stacks.push(sampled);
        } else if (!bootstrap || stack !== "cluster") {
          const live = await liveOf(cfnOfStack(GATE_STACK_NAMES[stack]), stack);
          if (live !== null) stacks.push(preGenesisRead(stack, GATE_STACK_NAMES[stack], templateFile(stack), live));
        }
      }
    }
    return plannedParams(l.params, stacks);
  }

  /**
   * The gate's own values for a release, from which renderRelease derives the four documents (install/gate-docs.ts).
   * What it cannot read stays unread and refuses the render. On ECS (`hosting` "ecs") there is no cluster or hands to
   * read: the documents' estate is the gate's region, and no hub endpoint service is reached outside the egress proxy
   * (the ECS tasks' NO_PROXY names the task address and their own stack's endpoints and S3 gateway, which the egress
   * document leaves off its allowlist: ecs-workload-render.ts ECS_DIRECT_SERVICES).
   */
  async function gateValueEnv(
    state: FoldState | null,
    l: Loaded,
    sha: string,
    delivery: Delivery,
  ): Promise<RuntimeEnv | GateIssue> {
    const { hosting } = config.installedHosting;
    const bootstrap = state === null && hosting === "ecs" ? new Map<GateStack, ReadStack>() : undefined;
    const input = await stackOutputs(bootstrap);
    if (input instanceof StackOutputError) return outputIssue(input);
    const digest = input.outputs.gate?.ApprovedEksReadersSha256;
    let approvedEksReaders: ValueEnv["approvedEksReaders"];
    if (digest) {
      try {
        if (hosting !== "ecs" || !/^[a-f0-9]{64}$/.test(digest)) throw new Error("reader receipt digest");
        const { body } = await s3.getObject(config.releaseBucket, `sha256/${digest}`, {
          maxBytes: EKS_READER_PLAN_MAX_BYTES,
        });
        if (createHash("sha256").update(body).digest("hex") !== digest) throw new Error("reader receipt bytes");
        const proofs = readEksReaderProofs(JSON.parse(body.toString("utf8")));
        if (
          !proofs.length ||
          proofs.some((proof) => proof.installId !== config.installId || clusterOfArn(proof.arn).account !== account)
        )
          throw new Error("reader receipt scope");
        approvedEksReaders = proofs;
      } catch {
        return { code: "GATE_PARAM_NOT_READ", detail: "The approved EKS reader receipts could not be verified." };
      }
    }
    const estate: ValueEnv["estate"] =
      hosting === "ecs"
        ? { "gate.region": { ok: true, value: region }, "network.endpointServices": { ok: true, value: [] } }
        : await pinReads({
            region,
            clusterArn: config.clusterArn,
            eks: eksClient(opts),
            ec2: (await reader()).ec2,
            handsRead: async (what) => JSON.parse(await handsInvoke(JSON.stringify({ op: "read", what }))),
            vpceIds: input.outputs.hub?.VpceIds ?? null,
          });
    estate["authority.watchAccounts"] = namedAccountsRead(state, account as string, now());
    const lines: Partial<ReturnType<typeof releaseLines>> = releaseLines(l.release.text, {}, sha);
    const bundle = await releaseBundle(bucket.release, sha, builtInRoot, hooks.allowTestRoots === true);
    if (bundle === null) delete lines.bundle;
    else lines.bundle = bundle;
    const gitops = state?.install_records.params.find((p) => p.name === GITOPS_PARAM);
    const eso = state?.install_records.params.find((p) => p.name === ESO_PARAM);
    const keeper: ValueEnv["keeper"] = {
      ...(config.ownerEmail === "" ? {} : { ownerEmail: config.ownerEmail }),
      // The delivery is the signed choice's own hash (adopt.ts deliveryOf); its clear value only when it was shown.
      ...(delivery === "setup"
        ? { gitopsServiceAccount: "" }
        : gitops?.shown !== undefined && gitops.shown !== null
          ? { gitopsServiceAccount: gitops.shown }
          : {}),
      // The External Secrets controller: none signed is the release's default (""); a signed one only by its clear value.
      ...(eso === undefined
        ? { esoServiceAccount: "" }
        : eso.shown !== undefined && eso.shown !== null
          ? { esoServiceAccount: eso.shown }
          : {}),
    };
    const planned = await plannedParamsOf(state, l, bootstrap);
    const { residentDefend, ...stacks } = input;
    return {
      context: {
        region,
        accountId: account as string,
        ...(hosting === "ecs" ? { hosting } : {}),
        ...(residentDefend && { residentDefend }),
      },
      ...stacks,
      estate,
      release: lines,
      keeper,
      docs: {},
      ...(approvedEksReaders ? { approvedEksReaders } : {}),
      ...(planned.ok ? { params: planned.params } : { paramsUnread: planned.notRead }),
    };
  }

  // ---- the ECS stack (ecs-runtime.ts) ---------------------------------------------------------------------------------

  /** On ECS hosting the gate has no cluster: the ECS stack is planned only there, the cluster stack only on EKS. */
  const hostingIssue = (stack: GateStack): GateIssue | null => hostingRefusal(stack, onEcs);

  /** The ECS stack plan's reads and writes for one loaded release: its chart, its values, its documents. */
  async function readChartArchive(release: VerifiedRelease) {
    const expected = release.text.chart.tgz_sha256;
    try {
      const object = await s3.getObject(config.releaseBucket, `sha256/${expected}`, { maxBytes: MAX_CHART_BYTES });
      const observed = createHash("sha256").update(object.body).digest("hex");
      return expected === observed ? object.body : mismatch("chart archive", expected, observed);
    } catch (e) {
      return missingObject(e) ? mismatch("chart archive", "present", "absent") : unread("chart archive");
    }
  }

  type PreparedRelease = PlanRelease & {
    readonly renderEnv?: RuntimeEnv;
    readonly publication?: RuntimePlanPorts["publication"];
  };

  /** Bind the checked inputs to this plan before the gate writes even its private template copy. */
  async function prepareRuntime(
    request: StackPlanRequest,
    state: FoldState | null,
    loaded: Loaded,
    release: PlanRelease,
  ): Promise<{ ok: true; release: PreparedRelease } | ({ ok: false } & GateIssue)> {
    if (request.stack !== "runtime" || (state === null && request.keeper_params.Workload !== "on"))
      return { ok: true, release };
    const publication = request.runtime_publication;
    if (
      state === null &&
      loaded.release.manifest.files["wardensec-applier.zip"] !== undefined &&
      (request.preview !== true || publication === undefined)
    )
      return {
        ok: false,
        code: "GATE_PLAN_STALE",
        detail: "The protected runtime preview requires the approved source hashes. Run warden setup go again.",
      };
    // The protected preview samples its sources after verifying the runtime template.
    if (state === null && publication !== undefined) return { ok: true, release: { ...release, publication } };
    const env = await gateValueEnv(state, loaded, loaded.release.release_sha256, "setup");
    if ("code" in env) return { ok: false, ...env };
    return { ok: true, release: { ...release, renderEnv: env, ...(publication === undefined ? {} : { publication }) } };
  }

  async function hubNetworkOutputs(needGroup: boolean) {
    const runtime = onEcs ? await stackWithOutputs(STACK_NAMES.runtime).catch(() => null) : null;
    const outputs = { ...runtime?.outputs };
    // The original runtime stack created the group but did not expose its ID as an output.
    if (runtime && needGroup && outputs.EndpointSecurityGroupId === undefined) {
      const groups = await cfn.describeStackResources(STACK_NAMES.runtime, "EndpointsGroup").catch(() => []);
      const group = groups[0];
      if (
        groups.length === 1 &&
        group?.logicalResourceId === "EndpointsGroup" &&
        group.resourceType === "AWS::EC2::SecurityGroup" &&
        SETTLED_STATUSES.has(group.resourceStatus) &&
        group.physicalResourceId
      )
        outputs.EndpointSecurityGroupId = group.physicalResourceId;
    }
    return outputs;
  }

  /** Network facts for older hubs and workload inputs for the ECS runtime. */
  const stackFactsOf =
    (state: FoldState | null, l: Loaded, onProof?: (proof: AdoptionProof) => void, onSample?: (stack: Stack) => void) =>
    async (
      prepared: PreparedRelease,
      stack: GateStack,
      template: Json,
      requested: Readonly<Record<string, string>>,
    ) => {
      // Earlier snapshots predate these bindings. Carry any signed value and derive only the missing ones.
      if (stack === "hub" && state !== null) {
        const declared = defaultsOf(template);
        const missing = ["EcsChecksSubnetId", "EcsEndpointSecurityGroupId"].filter(
          (name) =>
            declared.has(name) && !state.install_records.params.some((p) => p.stack === "hub" && p.name === name),
        );
        if (missing.length) {
          const outputs = await hubNetworkOutputs(missing.includes("EcsEndpointSecurityGroupId"));
          const derive = deriveParam({
            context: { region, accountId: account as string, hosting: onEcs ? "ecs" : "eks" },
            outputs: { runtime: outputs },
            estate: {},
            docs: {},
            keeper: {},
            release: {},
          });
          const values: Record<string, string> = {};
          for (const name of missing) {
            const got = derive(name);
            if (!got.ok)
              return {
                ok: false,
                refusals: [{ code: "GATE_PARAM_NOT_READ", detail: got.notRead }],
              } satisfies StackFacts;
            values[name] = got.value;
          }
          return { ok: true, values } satisfies StackFacts;
        }
      }
      if (stack !== "runtime") return { ok: true, values: {} } satisfies StackFacts;
      const ports: RuntimePlanPorts = {
        chart: () => readChartArchive(l.release),
        async env() {
          const sample =
            prepared.renderEnv ??
            (state === null && prepared.publication !== undefined
              ? await gateValueEnv(null, l, prepared.release_sha256, "setup")
              : null);
          if (sample && !("code" in sample) && sample.runtimeStack) onSample?.(sample.runtimeStack.stack);
          return (
            sample ?? {
              code: "GATE_PARAM_NOT_READ",
              detail: "wardensec-ecs: expected verified stack outputs for the workload plan; none were read",
            }
          );
        },
        putDoc: runtimeDocStore(s3, config.releaseBucket),
        publicationBucket: config.releaseBucket,
        ...(prepared.publication === undefined ? {} : { publication: prepared.publication }),
      };
      if (state === null) return runtimeFacts(ports, l.release, template, requested);
      const params = prepared.renderEnv?.runtimeStack?.stack.parameters;
      const snapshotRef = params?.find((p) => p.key === "InstallParams")?.value;
      const installParams =
        snapshotRef == null ? null : await readEcsSnapshot(s3, config.releaseBucket, snapshotRef).catch(() => null);
      if (installParams == null || !params?.some((p) => p.key === "Workload" && p.value === "on")) {
        return {
          ok: false,
          refusals: [
            { code: "GATE_PARAM_NOT_READ", detail: "not read: the installed ECS runtime's first-signature snapshot" },
          ],
        } satisfies StackFacts;
      }
      const result = await runtimeFacts({ ...ports, installParams }, l.release, template, {
        ...requested,
        Workload: "on",
      });
      if (!result.ok && result.proof) onProof?.(result.proof);
      return result;
    };
  const ecsRead = ecsReadClient(opts);
  const ecsReady = ecsReadyClient(opts);
  async function readRuntimeTaskDefinition(id: string): Promise<string | null> {
    const rows = await cfn.describeStackResources(STACK_NAMES.runtime, id);
    return rows.find((r) => r.logicalResourceId === id)?.physicalResourceId ?? null;
  }

  /**
   * The readback: the cluster held to the ECS stack, the stack's image to the release `sha` names (the adopted one
   * after genesis; before it, the one the stack itself names). No ECS stack, or one with Workload off, has nothing to
   * read back; on EKS there is no ECS stack.
   */
  async function runtimeReadbackIssues(adopted: string | null, previous?: VerifiedRelease): Promise<GateIssue[]> {
    if (!onEcs) return [];
    return await stackReadbackIssues(
      {
        live: async () => (await stackRead(cfn, STACK_NAMES.runtime))?.params ?? null,
        release: async (sha) => {
          const l = await releases().full(sha);
          return "code" in l ? null : l.release;
        },
        ports: {
          stackTaskDefinition: readRuntimeTaskDefinition,
          ecs: ecsRead,
        },
      },
      adopted,
      previous,
    );
  }

  async function installImageIssue(l: Loaded): Promise<(GateIssue & { proof: AdoptionProof }) | null> {
    if (!usesInstallImage(l.release.text)) return null;
    try {
      await verifyRegistryImage(
        releaseImageClient(
          { ...opts, dnsSuffix: region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com" },
          account as string,
          imageRepository(config.installId),
        ),
        l.release.text.image,
      );
      return null;
    } catch (e) {
      const cause = e instanceof ImageIntegrityError ? `: ${e.message}` : "";
      return {
        proof:
          e instanceof ImageIntegrityError ? mismatch("release image", "present", "absent") : unread("release image"),
        code: "RELEASE_IMAGE_MISSING",
        detail: `the signed image is unavailable or could not be verified in the install repository${cause}. Run A03 and retry before rollout.`,
      };
    }
  }

  const installedRuntime = async () => {
    const live = await stackRead(cfn, STACK_NAMES.runtime);
    return live?.params.InstallId === config.installId && live.params.Workload === "on" ? live : null;
  };
  // CloudFormation leaves a stack in UPDATE_ROLLBACK_COMPLETE after it has put the earlier version back. The stack is
  // settled and accepts a new update. The callers still prove which release, image, tasks and services run.
  const runtimeSettled = (status: string) => stackPhase(status) === "ready" || status === "UPDATE_ROLLBACK_COMPLETE";

  async function ecsHealthAt(
    release: VerifiedRelease,
    outgoing = false,
    previous?: VerifiedRelease,
  ): Promise<AdoptionProof> {
    let read: AdoptionRead = "runtime stack";
    try {
      const live = await installedRuntime();
      const image = release.text.image;
      if (!usesInstallImage(release.text)) return mismatch("release format", "present", "absent");
      if (!live || !runtimeSettled(live.status)) return unread(read);
      const size = footprintSizeOf(live.params.FootprintSize);
      if (size === null) return unread(read);
      for (const [key, expected] of [
        ["ReleaseSha256", release.release_sha256],
        ["ImageDigest", image.index],
      ] as const) {
        const observed = live.params[key];
        if (!observed || !/^(sha256:)?[0-9a-f]{64}$/.test(observed)) return unread(read);
        if (observed !== expected) return mismatch(read, expected, observed);
      }
      read = "task definitions";
      // Only an outgoing, verified template may predate the preview service. A missing task in
      // the current release is never evidence of an older install.
      let legacy = false;
      if (outgoing && !Object.hasOwn(live.params, "PushStagedSecretArn")) {
        const file = templateFile("runtime");
        const expected = release.text.canon.find((line) => line.name === file);
        const original = await cfn.getTemplate(STACK_NAMES.runtime, { stage: "Original" });
        const bytes = Buffer.from(original.templateBody);
        if (!expected || !canonMatches(file, bytes, expected)) return unread(read);
        const body = parseTemplateStrict(bytes) as { Resources?: Record<string, Json> };
        legacy = !!body.Resources && !body.Resources.PreviewTaskDefinition && !body.Resources.PreviewService;
      }
      const serviceNames = ECS_SERVICES.filter((name) => !legacy || name !== "wardensec-preview");
      const definitions = new Map<string, string>();
      for (const { id, short } of Object.values(ECS_WORKLOADS)) {
        if (legacy && short === "preview") continue;
        const family = `wardensec-${short}`;
        const arn = await readRuntimeTaskDefinition(`${id}TaskDefinition`);
        if (!arn || !runtimeTaskDefinitionMatches(arn, family)) return unread(read);
        definitions.set(family, arn);
      }
      read = "ECS service counts";
      const services = await ecsReady.describeServices(ECS_CLUSTER, serviceNames);
      if (services.length !== serviceNames.length) return unread(read);
      for (const name of serviceNames) {
        const service = services.find((s) => s.name === name);
        if (service?.status !== "ACTIVE" || service.deployments.length !== 1) return unread(read);
        const [primary] = service.deployments;
        if (primary?.status !== "PRIMARY" || primary.rolloutState !== "COMPLETED") return unread(read);
        const definition = definitions.get(name) as string;
        for (const arn of [service.taskDefinition, primary.taskDefinition]) {
          if (arn !== definition) return mismatch("task definitions", paramSha256(definition), paramSha256(arn));
        }
        const desired = expectedCount(name, size);
        if (service.desired !== desired) return mismatch(read, String(desired), String(service.desired));
        if (service.running !== desired || service.pending !== 0) return unread(read);
      }
      read = "workload listing";
      const [tasks, stopping] = await Promise.all([
        readTasks(ecsReady, ECS_CLUSTER, { desired: "RUNNING" }),
        readTasks(ecsReady, ECS_CLUSTER, { desired: "STOPPED" }),
      ]);
      if (stopping.some((t) => t.lastStatus !== "STOPPED")) return unread(read);
      const allowed = new Set(releaseDigests(release));
      let draining = false;
      for (const task of tasks) {
        if (task.lastStatus !== "RUNNING" || task.healthStatus === "UNHEALTHY") return unread(read);
        const expected = definitions.get(familyOf(task.taskDefinition));
        if (!expected) return mismatch("task definitions", "absent", "present");
        const older = expected !== task.taskDefinition;
        if (
          older &&
          (!previous || !(await outgoingScanner(ecsRead, task.taskDefinition, expected, previous.text.image.index)))
        )
          return mismatch("task definitions", paramSha256(expected), paramSha256(task.taskDefinition));
        const permitted = older && previous ? new Set(releaseDigests(previous)) : allowed;
        if (!task.containers.length) return unread("running container image digests");
        for (const c of task.containers) {
          if (!c.imageDigest) return unread("running container image digests");
          if (!permitted.has(c.imageDigest))
            return mismatch(
              "running container image digests",
              older && previous ? previous.text.image.index : image.index,
              c.imageDigest,
            );
        }
        if (older) draining = true;
      }
      if (draining) return unread("workload listing");
      for (const name of serviceNames) {
        if (tasks.filter((t) => t.taskDefinition === definitions.get(name)).length !== expectedCount(name, size))
          return unread(read);
      }
      return proven;
    } catch {
      return unread(read);
    }
  }

  // Hold delivery until the versioned object, stack template, and aliases for this hosting agree.
  async function signedGateArchiveStore(file: FileLine): Promise<ReturnType<typeof gateArchiveStore>> {
    try {
      const archive = await s3.getObject(config.releaseBucket, releaseObjectKey(file.sha256), { maxBytes: file.bytes });
      return fileMatches(file.name, archive.body, file) ? gateArchiveStore(parseTemplateStrict(archive.body)) : null;
    } catch {
      return null;
    }
  }

  async function gateAtRelease(release: VerifiedRelease): Promise<AdoptionProof> {
    const zip = release.text.files.find((f) => f.name === GATE_ZIP_FILE);
    const canon = release.text.canon.find((f) => f.name === templateFile("gate"));
    if (zip === undefined || canon === undefined) return mismatch("release format", "present", "absent");
    let read: AdoptionRead = "gate stack";
    try {
      const live = await stackRead(cfn, STACK_NAMES.gate);
      if (!live || !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(live.status))
        return unread(read);
      const version = live.params.GateZipVersion;
      if (!isGateZipVersion(version)) return unread(read);
      for (const [key, expected] of Object.entries({
        Hosting: config.installedHosting.hosting,
        GateZipKey: "stock",
        GateZipSha256: zip.sha256,
        ReleaseBucket: config.releaseBucket,
        InstallId: config.installId,
      })) {
        const actual = live.params[key];
        if (actual === undefined) return unread(read);
        if (actual !== expected)
          return key === "GateZipSha256" && SHA256_HEX.test(actual)
            ? mismatch(read, expected, actual)
            : mismatch(read, paramSha256(expected), paramSha256(actual));
      }
      const template = await cfn.getTemplate(STACK_NAMES.gate, { stage: "Original" });
      const bytes = canonTemplate(Buffer.from(template.templateBody));
      const templateHash = createHash("sha256").update(bytes).digest("hex");
      if (templateHash !== canon.sha256) return mismatch(read, canon.sha256, templateHash);
      read = "gate package";
      const storage = gateArchiveStore(JSON.parse(bytes.toString("utf8")));
      if (storage === null) return unread(read);
      const archive = await gateArchiveProof(
        s3,
        {
          account: account as string,
          storeRegion: region,
          installId: config.installId,
          releaseBucket: config.releaseBucket,
          protected: storage === "deployment",
        },
        zip,
        version,
      );
      if (archive.kind !== "proven") return archive;
      return gateAliasProof(aliasReads, zip.sha256, config.installedHosting);
    } catch {
      return unread(read);
    }
  }

  async function podsAtRelease(sha: string): Promise<RolloutProof | null> {
    try {
      const a = JSON.parse(await handsInvoke(JSON.stringify({ op: "rollout", release_sha256: sha })));
      if (
        a?.ok !== true ||
        a.op !== "rollout" ||
        a.release_sha256 !== sha ||
        typeof a.proof?.scheduled !== "boolean" ||
        (a.proof.egressConfigSha16 !== undefined &&
          (typeof a.proof.egressConfigSha16 !== "string" || !/^[a-f0-9]{16}$/.test(a.proof.egressConfigSha16))) ||
        (a.proof.mismatch !== undefined &&
          (!isAdoptionMismatch(a.proof.mismatch) ||
            (a.proof.mismatch.read !== "pod census" && a.proof.mismatch.read !== "pod census differences"))) ||
        !ROLLOUT_COMPONENTS.every((c) => ["settled", "failed", "pending"].includes(a.proof?.[c]))
      )
        return null;
      return a.proof;
    } catch {
      return null;
    }
  }

  async function stableIssue(sha: string): Promise<GateCode | AdoptionProof | null> {
    const fresh = await checkStocked(bucket.release, {
      release_sha256: sha,
      index_chain: [],
      builtInRoot,
      allowTestRoots: hooks.allowTestRoots === true,
      now: now(),
    }).catch(() => null);
    if (!fresh) return unread("release history");
    return !fresh.ok ? fresh.code : fresh.entry.channel === "stable" ? null : "GATE_RELEASE_CANDIDATE";
  }

  // Effective approvals include refused and rolled-back deliveries. Only a completed
  // delivery or the founding release is a candidate for the live predecessor checks.
  async function previousRelease(state: FoldState, record: string | null) {
    const history = effectiveAdoptions(state);
    const position = history.findIndex((a) => a.body_sha256 === record);
    for (let i = position - 1; i >= 0; --i) {
      const prior = history[i];
      if (!prior) continue;
      if (prior.body_sha256 === null || (await recordDecision(bucket.gate, prior.body_sha256))?.outcome === "applied")
        return prior.release_sha256;
    }
    return undefined;
  }

  async function hubStaged(target: SignedRelease, prior: SignedRelease): Promise<boolean> {
    const file = templateFile("hub");
    if (target.facts.files.get(file) === prior.facts.files.get(file)) return true;
    const expected = target.release.text.canon.find((line) => line.name === file);
    const name = STACK_NAMES.hub;
    try {
      const live = await describedStack(cfn, name, false);
      if (
        !expected ||
        live?.stackName !== name ||
        !live.stackId.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/${name}/`) ||
        stackPhase(live.stackStatus) !== "ready" ||
        stackParameters(live).params.InstallId !== config.installId
      )
        return false;
      const { templateBody } = await cfn.getTemplate(live.stackId, { stage: "Original" });
      return canonMatches(file, Buffer.from(templateBody), expected);
    } catch {
      return false;
    }
  }

  function hasBootstrapAccessPolicy(bytes: Uint8Array): boolean {
    const resources = templateResourcesForEdge(bytes);
    const entry = resources.HandsAccessEntry;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
    const p = entry.Properties;
    return (
      !!p &&
      typeof p === "object" &&
      !Array.isArray(p) &&
      !!p.AccessPolicies &&
      canonicalJson(p.AccessPolicies).includes('"Bootstrap"')
    );
  }
  function templateResourcesForEdge(bytes: Uint8Array): Record<string, Json> {
    const template = parseTemplateStrict(bytes);
    if (
      !template ||
      typeof template !== "object" ||
      Array.isArray(template) ||
      !template.Resources ||
      typeof template.Resources !== "object" ||
      Array.isArray(template.Resources)
    )
      throw new Error("EdgeTemplateUnread");
    return template.Resources;
  }
  async function signedEdgeCutover(
    state: FoldState,
    rel: ReturnType<typeof releases>,
    target: Loaded,
    previous?: string,
  ): Promise<"complete" | "pending"> {
    const targetFile = target.release.text.files.find((f) => f.name === EDGE_FILE);
    const targetCanon = target.release.text.canon.find((f) => f.name === EDGE_FILE);
    const latest = await latestEdgeTransfer(bucket.gate, config.installId);
    const completed =
      latest?.complete &&
      latest.intent.release === target.release.release_sha256 &&
      latest.intent.predecessor === previous;
    let intent = latest && (!latest.complete || completed) ? latest.intent : null;
    if (intent && previous && intent.predecessor !== previous) throw new Error("EdgeTransferConflict");
    const priorSha = intent?.predecessor ?? previous;
    if (!priorSha || priorSha === target.release.release_sha256) return intent ? "pending" : "complete";
    const prior = await rel.history(priorSha);
    if ("code" in prior || !targetFile || !targetCanon) throw new Error("EdgeReleaseUnread");
    const oldFile = prior.release.text.files.find((f) => f.name === EDGE_FILE);
    const oldCanon = prior.release.text.canon.find((f) => f.name === EDGE_FILE);
    if (!oldFile || !oldCanon) throw new Error("EdgeReleaseUnread");
    if (!intent && oldFile.sha256 === targetFile.sha256) return "complete";
    const live = await readEdge();
    if (!["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(live.status)) return "pending";
    const parameters: Record<string, string> = {};
    for (const [k, v] of Object.entries(live.params)) {
      if (typeof v !== "string" || v === "****") throw new Error("EdgeParameterUnread");
      parameters[k] = v;
    }
    const [oldBody, newBody] = await Promise.all([
      bucket.get(releaseObjectKey(oldFile.sha256)),
      bucket.get(releaseObjectKey(targetFile.sha256)),
    ]);
    if (
      !oldBody ||
      !newBody ||
      !fileMatches(EDGE_FILE, oldBody, oldFile) ||
      !fileMatches(EDGE_FILE, newBody, targetFile)
    )
      throw new Error("EdgeReleaseUnread");
    if (!intent && replacementShape(oldBody, parameters) === replacementShape(newBody, parameters)) return "complete";
    const input = reads.get(state);
    const signed = input === undefined ? null : signedReleaseDeployment(state, input);
    const approved =
      signed && signed.releaseSha256 === target.release.release_sha256
        ? await loadDeploymentReview(bucket.release, signed.releaseSha256, signed.commitment)
        : null;
    const phases = approved && edgeCutover(approved.intents);
    if (!signed || !approved || !phases) throw new Error("EdgeSignedPhaseMissing");
    const from = intent?.from ?? live.generation;
    for (const [index, phase] of EDGE_PHASES.entries()) {
      const row = phases[index];
      const before = phases[index - 1];
      if (
        !row ||
        row.region !== region ||
        row.account !== account ||
        row.install_id !== config.installId ||
        row.template_sha256 !== (index < 2 ? oldFile : targetFile).sha256 ||
        !Object.entries(changedEdgeParams(phase, from, from + 1)).every(([k, v]) => row.parameters[k] === v) ||
        (before &&
          row.before_sha256 !==
            startingStateSha256({
              stack_id: live.stack,
              template_sha256: (index <= 2 ? oldCanon : targetCanon).sha256,
              parameters: before.parameters,
            }))
      )
        throw new Error("EdgeSignedPhaseMissing");
    }
    if (!intent) {
      const actual = await cfn.getTemplate(live.stack, { stage: "Original" });
      if (
        !canonMatches(EDGE_FILE, Buffer.from(actual.templateBody), oldCanon) ||
        phases[0]?.before_sha256 !==
          startingStateSha256({ stack_id: live.stack, template_sha256: oldCanon.sha256, parameters }) ||
        live.traffic !== "active" ||
        live.protection !== "on"
      )
        throw new Error("EdgePredecessorUnproved");
      const candidate: EdgeTransfer = {
        v: 1,
        install: config.installId,
        stack: live.stack,
        release: target.release.release_sha256,
        predecessor: priorSha,
        template: targetCanon.sha256,
        from: live.generation,
        to: live.generation + 1,
        previousAlb: live.alb,
        groups: live.groups,
      };
      const read = await readEdgeTransfer(candidate, target.release.release_sha256);
      if (
        !read.protected ||
        !read.settled ||
        read.stack !== live.stack ||
        read.alb !== live.alb ||
        read.routing !== "active" ||
        read.template !== oldCanon.sha256 ||
        read.generation !== live.generation ||
        read.groups.length !== 2 ||
        !live.groups.every((arn) => read.groups.some((g) => g.arn === arn)) ||
        !read.groups.every((g) => g.balancers.length === 1 && g.balancers[0] === live.alb)
      )
        throw new Error("EdgePredecessorUnproved");
      await beginEdgeTransfer(bucket.gate, candidate);
      intent = candidate;
    }
    if (
      intent.release !== target.release.release_sha256 ||
      intent.stack !== live.stack ||
      intent.template !== targetCanon.sha256
    )
      throw new Error("EdgeTransferConflict");
    const held = intent;
    if (completed) {
      const observed = await readEdgeTransfer(held, held.release);
      return observed.settled && (await confirmEdgeTransfer(bucket.gate, held, observed)) ? "complete" : "pending";
    }
    return advanceEdgeTransfer(
      bucket.gate,
      held,
      () => readEdgeTransfer(held, held.release),
      async (phase) => {
        const index = EDGE_PHASES.indexOf(phase);
        const intent = phases[index];
        if (!intent) throw new Error("EdgeSignedPhaseMissing");
        const prior = phases[index - 1];
        if (prior && !(await readReleaseApplied(state, signed.approvalSha256, prior)))
          throw new Error("EdgeDeploymentPending");
        const remaining = timeLeftMs() - 5000;
        if (remaining <= 0) throw new Error("EdgeDeploymentPending");
        const observed = await readReleaseEvidence(state, signed.approvalSha256, intent);
        if (observed.evidence) return;
        if (!observed.submissionOpen) throw new Error("EdgeDeploymentPending");
        const response = await invokeApplier({
          op: "apply",
          intent: canon(intent),
          approval_sha256: signed.approvalSha256,
          intent_hashes: approved.intents.map(deploymentIntentSha256),
        });
        if (!appliedReply(response) || !(await readAppliedReply(signed.approvalSha256, intent)))
          throw new Error("EdgeDeploymentPending");
      },
    );
  }

  async function releaseStacksReady(
    state: FoldState,
    rel: ReturnType<typeof releases>,
    target: Loaded,
    previous?: string,
  ) {
    const sha = target.release.release_sha256;
    return (
      (await signedReleaseStacksSettled(state, sha, "before-edge")) &&
      (await signedEdgeCutover(state, rel, target, previous)) === "complete" &&
      (await signedReleaseStacksSettled(state, sha, "edge"))
    );
  }

  async function adoptDeps(state: FoldState, rel: ReturnType<typeof releases>): Promise<AdoptionStepDeps> {
    for (const a of effectiveAdoptions(state)) await rel.history(a.release_sha256).catch(() => null);
    const adoptedSha = adoptedOf(state);
    const binding = adoptedSha === null ? undefined : rel.loaded.get(adoptedSha);
    const factsOf = (sha: string) => rel.known(sha)?.facts ?? null;
    // The release this step would deliver is held to the index as well; the ones before it, to their signatures.
    const walk = bindingAdoption(effectiveAdoptions(state), (sha) => rel.known(sha) !== undefined, factsOf);
    const bound = walk.ok ? walk.binding?.adoption.release_sha256 : undefined;
    const vouched = (sha: string) =>
      sha === bound || sha === adoptedSha ? rel.loaded.has(sha) : rel.known(sha) !== undefined;
    const hasDigestEvidence = (sha: string) => {
      const l = rel.known(sha);
      return l !== undefined && usesInstallImage(l.release.text);
    };
    const proves = new Map<SignedRelease, Promise<AdoptionProof>>();
    const gateAt = (l: SignedRelease) => {
      const known = proves.get(l) ?? gateAtRelease(l.release);
      proves.set(l, known);
      return known;
    };
    const stagedTemplates = new Set([templateFile("address"), templateFile("org"), templateFile("hubGlobal")]);
    const stagedGate = async (target: Loaded, previous?: string): Promise<AdoptionProof> => {
      const result = await gateAt(target);
      const prior = previous && previous !== target.release.release_sha256 ? rel.known(previous) : undefined;
      if (result.kind === "proven" && prior && !(await hubStaged(target, prior))) return unread("hub stack");
      if (result.kind !== "mismatch" || result.read !== "gate stack" || !prior) return result;
      // The bell can precede setup's stack transition. Verify the predecessor before waiting for staging.
      const installed = await gateAt(prior);
      return installed.kind === "proven" ? unread("gate stack") : installed.kind === "unread" ? installed : result;
    };
    const sameStacks = (a: SignedRelease, b: SignedRelease, retainGate: boolean) =>
      differingStackTemplates(a.facts, b.facts, retainGate).length === 0;
    const chartFailure = (proof: AdoptionProof) => ({
      ok: false as const,
      code: "GATE_ADOPT_HEALTH_UNPROVEN" as const,
      detail: "Could not verify the release chart.",
      proof,
    });
    const render = async (sha: string, delivery: Delivery, previous?: string): Promise<RenderOutcome> => {
      const l = await rel.full(sha);
      if ("code" in l) return chartFailure(unread("release history"));
      const image = await installImageIssue(l);
      if (image !== null) return { ok: false, ...image };
      const tgz = l.release.text.chart.tgz_sha256;
      const archive = await readChartArchive(l.release);
      if ("kind" in archive) return chartFailure(archive);
      let chart: ReturnType<typeof chartFilesOf>;
      try {
        chart = chartFilesOf(archive, tgz);
      } catch {
        return chartFailure(unread("chart archive"));
      }
      const keeper_values = state.install_records.params
        .filter((p) => p.name === GITOPS_PARAM)
        .map((p) => ({ name: p.name, value_sha256: p.value_sha256, record_ref: p.by }));
      const env = await gateValueEnv(state, l, sha, delivery);
      if ("code" in env) return { ok: false, ...env };
      const r = renderRelease({
        chart,
        env,
        cluster_arn: config.clusterArn,
        release_sha256: sha,
        delivery,
        keeper_values,
      });
      if (!r.ok) return r;
      const objects = delivery === "setup" ? r.render.objects.map(rolloutRole) : r.render.objects;
      if (previous === undefined || previous === sha || !rel.known(previous)) {
        return { ok: true, render: { ...r.render, objects } };
      }
      return {
        ok: true,
        render: {
          ...r.render,
          objects,
          previous_release_sha256: previous,
          values_sha256: createHash("sha256")
            .update(r.render.values_sha256 + previous)
            .digest("hex"),
        },
      };
    };
    const baseline = async (record: string | null, measure: () => Promise<string | null | AdoptionProof>) => {
      const key = record === null ? null : `gate/rollout-baseline/${record}.txt`;
      const decode = (bytes: Uint8Array | null) => {
        const held = bytes === null ? "" : Buffer.from(bytes).toString("utf8");
        return SHA256_HEX.test(held) && hasDigestEvidence(held) ? held : null;
      };
      const held = key === null ? null : decode(await bucket.gate.get(key));
      if (held !== null) return held;
      const running = await measure();
      if (key === null || typeof running !== "string") return running;
      if ((await bucket.gate.putIfAbsent(key, Buffer.from(running))) === "put") return running;
      return decode(await bucket.gate.get(key));
    };

    const delivery = deliveryOf(state.install_records.params);
    const stageReads = async (sha: string) => {
      try {
        const rendered = await render(sha, delivery);
        if (!rendered.ok) return rendered.proof ?? unread("installed gate");
        const hash = await storeRender(bucket.gate, rendered.render);
        const record = effectiveAdoptions(state)
          .filter((a) => a.release_sha256 === adoptedSha)
          .at(-1)?.body_sha256;
        if (record) {
          const issue = await beginAttempt(bucket.gate, attemptKey(record, `prepare-${sha}`), hash);
          if (issue) return (await rolloutAccess()) ? proven : unread("workload listing");
        }
        const a = JSON.parse(await handsInvoke(JSON.stringify({ op: "rollout.prepare", render_sha256: hash })));
        return a?.ok === true && a.op === "rollout.prepare" && a.render_sha256 === hash
          ? proven
          : unread("workload listing");
      } catch {
        return unread("workload listing");
      }
    };
    return {
      head: { store: bucket.gate, invoke: handsInvoke, controllers: keepControllers },
      render,
      hasDigestEvidence,
      running: (sha, record) =>
        baseline(record, async () => {
          if (onEcs) {
            const live = await installedRuntime().catch(() => null);
            const runningSha = live?.params.ReleaseSha256 ?? "";
            const running = rel.known(runningSha);
            if (!running) return unread("runtime stack");
            const proof = await ecsHealthAt(running.release, runningSha !== sha);
            return proof.kind === "proven" ? runningSha : proof;
          }
          const target = rel.loaded.get(sha);
          if (target === undefined) return unread("release history");
          const previous = await previousRelease(state, record);
          if (previous && !rel.known(previous)) return unread("release history");
          const gate = await stagedGate(target, previous);
          if (gate.kind !== "proven") return gate;
          const staged = await stageReads(sha);
          if (staged.kind !== "proven") return staged;
          const found: string[] = [];
          for (const [candidate, l] of rel.all()) {
            if (!hasDigestEvidence(candidate)) continue;
            if (candidate !== sha) {
              if (binding === undefined) continue;
              const differences = differingStackTemplates(l.facts, binding.facts, true);
              if (differences.length && candidate !== previous) continue;
              // The old pods can still be serving after the signed infrastructure updates have settled.
              // The hub is checked by stagedGate. Require delivery evidence for the other stack intents.
              if (
                differences.some((name) => stagedTemplates.has(name)) &&
                !(await signedReleaseStacksSettled(state, sha, "before-edge"))
              )
                continue;
              if (differences.includes(EDGE_FILE)) {
                const old = l.release.text.canon.find((line) => line.name === EDGE_FILE);
                const incoming = target.release.text.canon.find((line) => line.name === EDGE_FILE);
                const live = await readEdge();
                const original = await cfn.getTemplate(live.stack, { stage: "Original" });
                const bytes = Buffer.from(original.templateBody);
                if (!old || !incoming) continue;
                if (
                  !canonMatches(EDGE_FILE, bytes, old) &&
                  (!canonMatches(EDGE_FILE, bytes, incoming) ||
                    (await pendingEdgeTransfer(bucket.gate, config.installId)) ||
                    !(await signedReleaseStacksSettled(state, sha)))
                )
                  continue;
              }
            }
            const proof = await podsAtRelease(candidate);
            if (!proof) return unread("pod census");
            if (
              proof.mismatch === undefined &&
              proof.scheduled === true &&
              ROLLOUT_COMPONENTS.every((c) => proof[c] === "settled")
            )
              found.push(candidate);
          }
          return found.length === 1 ? (found[0] ?? null) : unread("pod census");
        }),
      ...(onEcs
        ? {
            runtime: async (sha: string, previous?: string) => {
              const stopped = (refusal: GateCode) => ({
                plan_sha256: null,
                executed: false,
                refusal,
                decidedBy: gateDecision as typeof gateDecision,
              });
              const target = rel.loaded.get(sha);
              const from = previous === undefined ? target : rel.known(previous);
              if (
                target === undefined ||
                from === undefined ||
                sha !== adoptedSha ||
                !usesInstallImage(target.release.text)
              )
                return stopped("GATE_OP_UNAVAILABLE");
              const stable = await stableIssue(sha);
              if (stable !== null)
                return typeof stable === "string"
                  ? stopped(stable)
                  : { ...stopped("GATE_ADOPT_HEALTH_UNPROVEN"), proof: stable };
              const gate = await stagedGate(target, previous);
              if (gate.kind !== "proven") return { ...stopped("GATE_ADOPT_HEALTH_UNPROVEN"), proof: gate };
              try {
                if (!(await releaseStacksReady(state, rel, target, previous)))
                  return stopped("GATE_DEPLOY_NOT_SETTLED");
              } catch {
                return stopped("GATE_EXECUTE_PENDING");
              }
              const live = await installedRuntime().catch(() => null);
              if (live === null) return { ...stopped("GATE_ADOPT_HEALTH_UNPROVEN"), proof: unread("runtime stack") };
              if (!runtimeSettled(live.status ?? "")) return stopped("GATE_DEPLOY_NOT_SETTLED");
              if (live.params.ReleaseSha256 !== sha && live.params.ReleaseSha256 !== previous) {
                const actual = live.params.ReleaseSha256;
                return {
                  ...stopped("GATE_ADOPT_HEALTH_UNPROVEN"),
                  proof:
                    actual && SHA256_HEX.test(actual) && previous
                      ? mismatch("runtime stack", previous, actual)
                      : unread("runtime stack"),
                };
              }
              const issue = await installImageIssue(target);
              if (issue !== null) return { ...stopped(issue.code), proof: issue.proof };
              const ledger = reads.get(state);
              const approved = ledger === undefined ? null : signedReleaseDeployment(state, ledger);
              if (approved === null || approved.releaseSha256 !== sha) return stopped("GATE_OP_UNAVAILABLE");
              const review = await loadDeploymentReview(bucket.release, sha, approved.commitment).catch(() => null);
              const runtime = review?.intents.find(
                ({ target, region: at }) =>
                  target.kind === "stack" && target.name === STACK_NAMES.runtime && at === region,
              );
              if (!review || !runtime) return stopped("GATE_OP_UNAVAILABLE");
              const plan_sha256 = deploymentIntentSha256(runtime);
              const observed = await readReleaseEvidence(state, approved.approvalSha256, runtime);
              if (live.params.ReleaseSha256 === sha) {
                const original = await cfn.getTemplate(STACK_NAMES.runtime, { stage: "Original" }).catch(() => null);
                const canonical = target.release.text.canon.find(({ name }) => name === templateFile("runtime"));
                if (!original || !canonical) return stopped("GATE_DEPLOY_NOT_SETTLED");
                if (
                  paramSha256(canonTemplate(Buffer.from(original.templateBody)).toString()) !== canonical.sha256 ||
                  canonicalJson(live.params) !== canonicalJson(runtime.parameters)
                )
                  return stopped("GATE_PLAN_STALE");
                if (observed.evidence) return { plan_sha256, executed: false, refusal: null };
              }
              const remaining = timeLeftMs() - 5000;
              if ("negative" in observed && observed.negative) {
                const issue = mappedDeploymentRefusal(
                  observed.negative,
                  runtime.target.name,
                  false,
                  observed.refusalReason,
                );
                return { plan_sha256, executed: false, refusal: issue.code, decidedBy: issue.decidedBy };
              }
              if (!observed.submissionOpen || remaining <= 0) return stopped("GATE_DEPLOY_NOT_SETTLED");
              const response = await invokeApplier({
                op: "apply",
                intent: canon(runtime),
                approval_sha256: approved.approvalSha256,
                intent_hashes: review.intents.map(deploymentIntentSha256),
              });
              const result = response === null ? null : (JSON.parse(response) as { ok?: boolean; code?: string });
              if (appliedReply(response) && (await readAppliedReply(approved.approvalSha256, runtime)))
                return { plan_sha256, executed: true, refusal: null };
              const read = await readDeploymentEvidence(approved.approvalSha256, runtime);
              if ("negative" in read && read.negative) {
                const issue = mappedDeploymentRefusal(read.negative, runtime.target.name, false, read.refusalReason);
                return { plan_sha256, executed: false, refusal: issue.code, decidedBy: issue.decidedBy };
              }
              if (result?.code === "APPLIER_REPLAY") return stopped("GATE_ATTEMPT_UNKNOWN");
              if (result?.code === "APPLIER_CHANGE_SET_REFUSED" || result?.code === "APPLIER_ATTEMPT_UNSETTLED") {
                const current = await gateAtRelease(target.release);
                if (current.kind !== "proven") return { ...stopped("GATE_ADOPT_HEALTH_UNPROVEN"), proof: current };
              }
              return { plan_sha256, executed: false, refusal: "GATE_EXECUTE_PENDING" };
            },
          }
        : {}),
      async stacks(sha, previous) {
        if (delivery === "gitops" && !(await rolloutAccess())) {
          const stage = await stageReads(sha);
          if (stage.kind !== "proven") return stage;
        }
        const issue = await stableIssue(sha);
        if (issue !== null) return typeof issue === "string" ? [issue] : issue;
        const target = rel.loaded.get(sha);
        if (target === undefined || binding === undefined) return ["GATE_OP_UNAVAILABLE"];
        if (sha !== adoptedSha && !sameStacks(target, binding, false)) return ["GATE_OP_UNAVAILABLE"];
        if (previous !== undefined && !hasDigestEvidence(previous))
          return mismatch("release format", "present", "absent");
        const gate = await stagedGate(target, previous);
        if (gate.kind !== "proven") return gate;
        try {
          return (await releaseStacksReady(state, rel, target, previous)) ? [] : ["GATE_DEPLOY_NOT_SETTLED"];
        } catch {
          return ["GATE_EXECUTE_PENDING"];
        }
      },
      facts: factsOf,
      vouched,
      deliverable: rel.deliverable,
      indexMinimum: () => binding?.index_minimum ?? Number.MAX_SAFE_INTEGER,
      async egressConfig(hosts, sha) {
        if (onEcs || delivery !== "setup") return null;
        // Read parameters and outputs together, from the settled stacks owned by this installation.
        const hub = await stackWithOutputs(STACK_NAMES.hub);
        if (
          !hub ||
          hub.params.WebhookHosts !== hosts ||
          hub.outputs.WebhookHosts !== hosts ||
          hub.params.ProxiedRegions !== hub.outputs.ProxiedRegions
        )
          return null;
        if (hub.outputs.FlowLogsEnabled === "on") {
          const bucket = state.install_records.params.find((p) => p.stack === "hub" && p.name === "FlowLogBucket");
          if (
            !hub.params.FlowLogBucket ||
            hub.params.FlowLogsSensor !== "on" ||
            paramSha256(hub.params.FlowLogBucket) !== bucket?.value_sha256
          )
            return null;
        }
        const edge = await stackWithOutputs(STACK_NAMES.edge);
        if (!edge) return null;
        const pins = await endpointPins({
          region,
          ec2: (await reader()).ec2,
          vpceIds: hub.outputs.VpceIds ?? null,
        });
        const ips = pins["network.vpceIps"];
        if (!ips?.ok) return null;
        const resolved = resolveEgress({
          context: { region, accountId: account as string },
          outputs: { hub: hub.outputs, edge: edge.outputs },
          estate: {
            "gate.region": { ok: true, value: region },
            "authority.watchAccounts": namedAccountsRead(state, account as string, now()),
            ...pins,
          },
          docs: {},
          keeper: {},
          release: {},
        });
        if (!resolved.ok) return null;
        const applied = await readAppliedChart(
          async (key, maxBytes) => (await s3.getObject(config.releaseBucket, key, { maxBytes })).body,
          config.clusterArn,
        );
        return egressTarget(applied, sha, configSha16(resolved.value as Record<string, string>), ips.value);
      },
      health: async (sha, previous) => {
        if (onEcs) {
          const l = rel.known(sha);
          if (l === undefined) return unread("release history");
          const gate = await gateAt(l);
          if (gate.kind !== "proven") return gate;
          const prior = previous && previous !== sha ? rel.known(previous)?.release : undefined;
          if (previous && previous !== sha && !prior) return unread("release history");
          return ecsHealthAt(l.release, false, prior);
        }
        if (!rel.known(sha)) return unread("release history");
        if (!hasDigestEvidence(sha)) return mismatch("release format", "present", "absent");
        const proof = await podsAtRelease(sha);
        if (proof === null) return unread("pod census");
        if (ROLLOUT_COMPONENTS.some((c) => proof[c] === "failed")) return "failed";
        if (proof.mismatch) return { kind: "mismatch", ...proof.mismatch };
        return proof.scheduled && ROLLOUT_COMPONENTS.every((c) => proof[c] === "settled")
          ? { ...proven, egressConfigSha16: proof.egressConfigSha16 }
          : unread("pod census");
      },
      tellOwner: adoptionPager(
        (subject, text) => sns.publish(topicArn(PAGER_TOPIC), text, { subject }),
        async (code, messageId) => {
          const at = now();
          const key = `gate/adoption-notices/${at}-${code}.json`;
          await bucket.gate.putIfAbsent(
            key,
            Buffer.from(JSON.stringify({ at, code, accepted: messageId !== null, messageId })),
          );
        },
      ),
    };
  }

  async function rollbackTarget(state: FoldState, sha: string): Promise<ReleaseRefAnswer | GateIssue> {
    if (state.status !== "folded" || state.degraded !== null) {
      return { code: "GATE_FOLD_DEGRADED", detail: "the signed approval history could not be read" };
    }
    const input = { builtInRoot, allowTestRoots: hooks.allowTestRoots === true };
    const checked = await checkStocked(bucket.release, { ...input, release_sha256: sha, index_chain: [], now: now() });
    if (!checked.ok) return checked;
    if (checked.entry.channel !== "stable")
      return { code: "GATE_RELEASE_CANDIDATE", detail: "rollback needs a released target" };
    const history = effectiveAdoptions(state);
    const facts = new Map([[sha, releaseFacts(checked.release)]]);
    for (const a of history) {
      if (facts.has(a.release_sha256)) continue;
      const r = await verifyStocked(bucket.release, a.release_sha256, builtInRoot, input.allowTestRoots);
      if (!r.ok) return { code: r.code, detail: r.detail };
      facts.set(a.release_sha256, releaseFacts(r.release));
    }
    const factsOf = (h: string) => facts.get(h) ?? null;
    const result = bindingAdoption(history, (h) => facts.has(h), factsOf);
    const current = result.ok ? result.binding : null;
    // The return can be approved again, so it is judged from the release that ran before the first of its approvals.
    const replaced = result.ok ? result.replaced : null;
    const from = replaced?.facts;
    const voided = result.ok
      ? result.void.filter((v) => v.adoption.release_sha256 === sha).at(-1)?.issues[0]
      : undefined;
    if (voided !== undefined && current?.adoption.release_sha256 !== sha) return voided;
    const adopted = adoptedOf(state);
    if (current?.adoption.release_sha256 !== sha || adopted !== sha) {
      // Diagnose an incompatible signed return before asking for an approval that cannot take effect.
      if (current !== null && current.adoption.release_sha256 === adopted && from?.release_sha256 === sha) {
        const issue = judgeRollback({
          target: from,
          binding: current.facts,
          index_minimum: checked.index.minimum,
          below_floor: false,
        }).issues[0];
        if (issue?.code === "ROLLBACK_SCHEMA") return issue;
      }
      return {
        code: "GATE_NEEDS_ADOPTION",
        detail: "approve this exact release in Version and wait for the rollback adoption to take effect",
      };
    }
    // The release that is installed counts too: the one in force before this return may never have been delivered.
    const left = leftBehind(history, history.indexOf(current.adoption), factsOf, await installedCode());
    const newest = left.reduce<ReleaseFacts | undefined>((best, { release_sha256 }) => {
      const f = factsOf(release_sha256);
      return f !== null && f.seq > (best?.seq ?? 0) ? f : best;
    }, from);
    if (replaced === null || newest === undefined || current.facts.seq >= newest.seq) {
      return { code: "GATE_OP_UNAVAILABLE", detail: "the effective adoption is not a return from a newer release" };
    }
    const issue = judgeRollback({
      target: current.facts,
      binding: newest,
      index_minimum: checked.index.minimum,
      below_floor: replaced.by.below_floor,
    }).issues[0];
    if (issue !== undefined) return issue;
    const { version, seq, rollback_floor } = current.facts;
    return { release_sha256: sha, version, seq, rollback_floor };
  }

  // A release is stored under its own hash, so its facts never change.
  const signedFacts = new Map<string, ReleaseFacts>();
  async function readSignedFacts(sha: string): Promise<ReleaseFacts | null> {
    const known = signedFacts.get(sha);
    if (known !== undefined) return known;
    const read = await verifyStocked(bucket.release, sha, builtInRoot, hooks.allowTestRoots === true).catch(() => null);
    if (!read?.ok) return null;
    const facts = releaseFacts(read.release);
    signedFacts.set(sha, facts);
    return facts;
  }

  /**
   * Why an effective return to an older release is not handed over yet, or null. Its wait can outlast what was true when
   * it was signed, and a record signed outside the console was never judged there. Once the older install service is
   * in place there is nothing left to hold.
   */
  async function heldReturn(
    state: FoldState,
    console = consoleStatus,
  ): Promise<{ readonly approval: string; readonly issue: GateIssue } | null> {
    const newest = effectiveAdoptions(state).at(-1);
    if (!newest?.body_sha256) return null;
    // The approval whose requests are queued: two adoptions of one release can take effect out of ledger order.
    const input = reads.get(state);
    const signed = input === undefined ? null : signedReleaseDeployment(state, input);
    const approval = signed?.approvalSha256 ?? newest.body_sha256;
    if ((await recordDecision(bucket.gate, approval).catch(() => null)) !== null) return null;
    const issue = await returnHold(state, signed?.approvalSha256 ?? null, {
      facts: readSignedFacts,
      console,
      installed: installedCode,
      // The local clock may run ahead by this much before anything calls it skewed.
      early: () => now() - CLOCK_SKEW_LIMIT_MS,
    });
    if (issue === null) return null;
    if (signed !== null) {
      const review = await loadDeploymentReview(bucket.release, signed.releaseSha256, signed.commitment).catch(
        () => null,
      );
      const handover = review?.intents.find(({ target }) => target.name === STACK_NAMES.gate);
      const sent = handover && (await readReleaseEvidence(state, approval, handover));
      if (sent && (sent.evidence || ("negative" in sent && sent.negative))) return null;
    }
    return { approval, issue };
  }

  /** The hash of the code this install service's stack names; null when it was not read or the stack is not settled. */
  async function installedCode(): Promise<string | null> {
    const live = await gateStackRead().catch(() => null);
    return live !== null && runtimeSettled(live.status) ? (live.params.GateZipSha256 ?? null) : null;
  }

  /** The status of the stack the console runs in, for a return: null when it was not read, undefined on EKS. */
  async function consoleStatus(): Promise<string | null | undefined> {
    if (!onEcs) return undefined;
    const live = await stackRead(cfn, STACK_NAMES.runtime).catch(() => null);
    return live?.params.InstallId === config.installId ? live.status : null;
  }

  /**
   * The same judgment just before the install service's own update is sent, on a ledger read for it: a record signed
   * since this pass began counts too. "moved" when another approval carries the plan, or the ledger was not read.
   */
  async function heldAtHandover(approval: string): Promise<Awaited<ReturnType<typeof heldReturn>> | "moved"> {
    // Read first, so that no slower read stands between the ledger and the update.
    const status = await consoleStatus();
    const fresh = await foldLedger().catch(() => null);
    const input = fresh === null ? undefined : reads.get(fresh);
    if (fresh === null || input === undefined || installationHold(fresh) !== null) return "moved";
    if (signedReleaseDeployment(fresh, input)?.approvalSha256 !== approval) return "moved";
    return heldReturn(fresh, () => Promise.resolve(status));
  }

  async function rollback(sha: string, phase: "plan" | "apply"): Promise<GateResponse> {
    const folded = await foldLedger();
    const hold = installationHold(folded);
    if (hold) return refused("rollback", hold.code, hold.detail);
    const target = await rollbackTarget(folded, sha);
    if ("code" in target) return refused("rollback", target.code, target.detail);
    const held = await heldReturn(folded);
    if (held !== null) return refused("rollback", held.issue.code, held.issue.detail);
    if (phase === "apply") {
      const result = await bell(sha);
      if (!result.ok) return { ...result, op: "rollback" };
    }
    return { ok: true, op: "rollback", release: target, hosting: onEcs ? "ecs" : "eks" };
  }

  /** Whether the live alias has moved off the version this invocation runs; an unread alias counts as moved. */
  async function replaced(): Promise<boolean> {
    const running = (context() as { functionVersion?: unknown } | null)?.functionVersion;
    if (running === undefined) return false;
    return (await lambda.getAlias("wardensec-gate", "live").catch(() => null))?.functionVersion !== running;
  }

  async function bell(rollbackSha?: string): Promise<GateResponse> {
    applierThrottled = false;
    adoptionFinished.clear();
    let poolId: string | null;
    try {
      poolId = await outputOf(outputCfn, "edge", "UserPoolId");
    } catch (e) {
      const issue = outputIssue(e);
      return refused("reconcile", issue.code, issue.detail);
    }
    const exportKeyIssue = await syncSbomKey();
    if (exportKeyIssue) return refused("reconcile", exportKeyIssue.code, exportKeyIssue.detail);
    lastSignInCallbacks = undefined;
    const adminSettings = poolId ? await syncSignIn() : null;
    if (adminSettings) return refused("reconcile", adminSettings.code, adminSettings.detail);
    // the cluster's endpoint and CA for the hands and retire-kube, which hold no EKS read; a record that cannot be
    // written leaves the last one.
    if (!onEcs) {
      reports.clusterRecord?.(
        await writeClusterRecord({
          eks: eksClient(opts),
          s3,
          bucket: config.releaseBucket,
          clusterArn: config.clusterArn,
        }),
      );
    }
    let opening: ReturnType<typeof openChannels> | null = null;
    let state: FoldState | null = null;
    const effective = new Map<string, Readonly<Record<string, string>>>();
    const wantedValues = new Map<string, Readonly<Record<string, string>>>();
    // the Defend stack each Defend plan of this run was planned for, so its apply re-reads the same facts.
    const defendPlans = new Map<string, DefendStackPlan>();
    const rel = releases();
    let rollbackRefusal: GateIssue | null = null;
    // Why the signed Defend change this pass sent is not in place yet.
    let stagedWait: string | null = null;
    let stagedDefendApproval: string | undefined;
    // This invocation keeps its old renderer even after CloudFormation moves the live alias.
    let yieldToGate = false;
    let returnHeld: Awaited<ReturnType<typeof heldReturn>> = null;
    const expectedOutcomes = new Map<
      string,
      { hashes: Set<string>; intents: Map<string, DeploymentIntent>; scopes: Map<string, readonly string[]> }
    >();
    function expectOutcome(approval: string, intent: DeploymentIntent, hashes: readonly string[]) {
      const expected = expectedOutcomes.get(approval) ?? {
        hashes: new Set<string>(),
        scopes: new Map<string, readonly string[]>(),
        intents: new Map<string, DeploymentIntent>(),
      };
      const commitment = deploymentIntentSetSha256(hashes);
      if (!commitment) return;
      expected.scopes.set(commitment, hashes);
      for (const hash of hashes) expected.hashes.add(hash);
      expected.intents.set(deploymentIntentSha256(intent), intent);
      expectedOutcomes.set(approval, expected);
    }
    const verifiedFailure = (approval: string, code?: GateCode, hash?: string) =>
      failureFromEvidence(state, approval, expectedOutcomes.get(approval)?.intents.values(), code, hash);
    async function verifiedOutcome(approval: string) {
      if (await subscriptionRefused(approval).catch(() => true)) return null;
      const expected = expectedOutcomes.get(approval);
      if (!expected || expected.intents.size !== expected.hashes.size) return Promise.resolve(null);
      const input = state && reads.get(state);
      if (!state || !input) return null;
      const signed = signedScopeBody(state, input, approval);
      const phase = typeof signed.expires === "string" && Date.parse(signed.expires) <= now() ? "expiry" : "apply";
      const complete = scopeUnion(approvedScopeLists(signed, [...expected.scopes.values()], phase));
      if (complete.length !== expected.hashes.size || complete.some((hash) => !expected.hashes.has(hash))) return null;
      const remaining = timeLeftMs() - 5000;
      if (remaining <= 0) return Promise.resolve(null);
      return readVerifiedApproval(Math.min(remaining, 890_000), approval, complete, [...expected.intents.values()]);
    }
    const deploymentStatus = new Map<string, "applied" | "pending">();
    const regionalRequests = new Map<string, string>();
    let regionalScopeRead = false;
    const noticePending = new Set<string>();
    let standaloneMember: Awaited<ReturnType<typeof keeperMemberDeployment>> = null;
    let requiredMemberApproval: string | null = null;
    let memberAlreadyCurrent = false;
    async function channelRequest(state: FoldState, input: FoldInput): Promise<DeploymentRequest | null> {
      if (account === null) return null;
      const approved = keeperChannelDeployment(state, input);
      if (approved === null || (await refusedRecord(bucket.gate, approved.approval)) !== null) return null;
      const { channels, deployment, approval } = approved;
      const intentKey = `gate/applier/channel-intents/${approval}.json`;
      const prior = await bucket.gate.get(intentKey);
      const previous = prior === null ? null : readDeploymentIntent(Buffer.from(prior).toString("utf8"));
      if (previous !== null && deploymentIntentSha256(previous) === deployment.intent_sha256) {
        expectOutcome(approval, previous, [deployment.intent_sha256]);
        const read = await readDeploymentEvidence(approval, previous);
        if (read.evidence) {
          deploymentStatus.set(deploymentRecordKey(approval, previous), "applied");
          return null;
        }
        if (!read.submissionOpen) {
          if ("negative" in read && read.negative) {
            const issue = mappedDeploymentRefusal(read.negative, previous.target.name, true, read.refusalReason);
            await persistRecipientRefusal(state, issue, issue.decidedBy);
          }
          deploymentStatus.set(deploymentRecordKey(approval, previous), "pending");
          return null;
        }
      }
      const open = openChannels(state);
      const channel_openings: DeploymentChannelOpening[] = [];
      for (const { channel_id } of emailRoutes(channels)) {
        const proof = await open(channel_id);
        if (proof === null) return null;
        channel_openings.push({ channel_id, nonce: proof.nonce, address: proof.address });
      }
      const addresses = provedChannelOpenings(channels, channel_openings);
      if (addresses === null) return null;
      // Independently reopen the signed addresses. The console's host projection is only for review.
      const opened = await effectiveWebhookHosts(state, bucket.get);
      if (typeof opened === "string") return null;
      const webhookHosts = channelHostList(state, channels, opened);
      if (webhookHosts === null) return null;
      if (previous !== null && deploymentIntentSha256(previous) === deployment.intent_sha256) {
        if (previous.parameters.WebhookHosts !== webhookHosts) return null;
        return {
          op: "apply",
          intent: canon(previous),
          approval_sha256: approval,
          intent_hashes: [deployment.intent_sha256],
          channel_openings,
        };
      }
      const release = await rel.full(deployment.release_sha256);
      if ("code" in release) return null;
      const file = release.release.text.files.find(({ name }) => name === "wardensec-hub.yaml");
      if (!file) return null;
      const template = await bucket.get(releaseObjectKey(file.sha256));
      const live = await describedStack(cfn, STACK_NAMES.hub, false);
      if (template === null || live === null) return null;
      const before = stackParameters(live).params;
      const plan = channelSlots(channels, before, addresses, webhookHosts);
      if (plan === null || canon(plan.placements) !== canon(deployment.placements)) {
        await recipientRefusal(state, { code: "GATE_PARAM_TRANSITION", detail: "The approved alert slots moved." });
        return null;
      }
      const proposed = planLiveDeployment(
        live,
        { account, region, installId: config.installId },
        release.release,
        "hub",
        template,
        (values) => {
          Object.assign(values, plan.values);
          return true;
        },
        deployment.nonce,
      );
      if (proposed === null) return null;
      const intent = { ...proposed, before_sha256: deployment.before_sha256 };
      if (deploymentIntentSha256(intent) !== deployment.intent_sha256) {
        await recipientRefusal(state, { code: "GATE_PARAM_TRANSITION", detail: "The approved alert slots moved." });
        return null;
      }
      const alerts = new Set((before.AlertTopicSubscriptions ?? "").split(","));
      if (
        (plan.values.AlertTopicSubscriptions ?? "").split(",").some((address) => address && !alerts.has(address)) &&
        !(await noticeAlarmAddition(approval))
      ) {
        noticePending.add(approval);
        deploymentStatus.set(deploymentRecordKey(approval, intent), "pending");
        return null;
      }
      const cached = await bucket.gate.putIfAbsent(intentKey, Buffer.from(canon(intent))).catch(() => null);
      if (cached !== "put" && cached !== "exists") return null;
      return {
        op: "apply",
        intent: canon(intent),
        approval_sha256: approval,
        intent_hashes: [deployment.intent_sha256],
        channel_openings,
      };
    }
    const ledger = async () => {
      expectedOutcomes.clear();
      deploymentStatus.clear();
      regionalRequests.clear();
      regionalScopeRead = false;
      stagedWait = null;
      stagedDefendApproval = undefined;
      returnHeld = null;
      state = await foldLedger(true);
      opening = openChannels(state);
      if (rollbackSha === undefined && installationHold(state) === null) {
        const input = reads.get(state);
        const requests = input === undefined ? [] : keeperDeploymentRequests(state, input, now());
        if (input !== undefined) {
          const channels = await channelRequest(state, input).catch(() => null);
          if (channels !== null) requests.push(channels);
        }
        let transferApproval: string | undefined;
        let stagedExpires: number | undefined;
        requiredMemberApproval = null;
        standaloneMember =
          input === undefined
            ? null
            : await keeperMemberDeployment(
                state,
                input,
                now(),
                async (commitment) => {
                  const key = memberReviewKey(config.installId, commitment);
                  const held = await s3.getObject(`wardensec-state-${account}-${config.installId}`, key, {
                    maxBytes: MEMBER_REVIEW_BYTES,
                  });
                  return held.body;
                },
                (approval) => {
                  requiredMemberApproval = approval;
                },
              ).catch(() => null);
        if (standaloneMember !== null) {
          const { review, approvalSha256 } = standaloneMember;
          const intent_hashes = review.intents.map(deploymentIntentSha256);
          for (const intent of memberExecutionOrder(review.intents))
            requests.push({ op: "apply", intent: canon(intent), approval_sha256: approvalSha256, intent_hashes });
        }
        const defend =
          input === undefined
            ? null
            : keeperDefendStages(state, input)
                .filter(
                  ({ status, deployment, approvalSha256 }) =>
                    status === "applied" &&
                    (now() < deployment.expires_ms ||
                      (deployment.stage === "activate" && state?.defend.on?.by === approvalSha256)),
                )
                .at(-1);
        if (defend != null) {
          const review = await readDefendReview(defend);
          if (review !== null) {
            stagedDefendApproval = defend.approvalSha256;
            const intent_hashes = review.intents.map(deploymentIntentSha256);
            stagedExpires = defend.deployment.expires_ms;
            // The hub's triggers follow the verifier, writer and cluster placement.
            const ordered = memberExecutionOrder(review.intents).sort(
              (a, b) => defendStageRank(a) - defendStageRank(b),
            );
            for (const intent of ordered)
              requests.push({
                op: "apply",
                intent: canon(intent),
                approval_sha256: defend.approvalSha256,
                intent_hashes,
              });
          }
        }
        // Defend stays on through an upgrade. What the earlier release turned on is verified here and never sent again.
        const activated =
          input === undefined
            ? undefined
            : keeperDefendStages(state, input, true).find(
                ({ status, deployment, approvalSha256, historical }) =>
                  historical &&
                  status === "applied" &&
                  deployment.stage === "activate" &&
                  approvalSha256 === state?.defend.on?.by,
              );
        const activation = activated === undefined ? null : await readDefendReview(activated);
        if (activated !== undefined && activation !== null) {
          const hashes = activation.intents.map(deploymentIntentSha256);
          for (const intent of activation.intents) expectOutcome(activated.approvalSha256, intent, hashes);
        }
        regionalScopeRead = input !== undefined;
        // A signed review can still be waiting for quorum, its time lock or a notice before it enters requests.
        if (input) {
          for (const decision of state.decisions) {
            if (decision.kind !== "release.adopt" && decision.kind !== "install.params") continue;
            if (decision.status !== "pending" && decision.status !== "locked" && !decision.notice_held) continue;
            try {
              const body = signedScopeBody(state, input, decision.body_sha256);
              const commitment = body.deployment_intents_sha256;
              if (typeof commitment !== "string") continue;
              const sha = body.release_sha256;
              if (typeof sha !== "string") throw Error("missing release");
              const waiting =
                decision.kind === "release.adopt"
                  ? await loadDeploymentReview(bucket.release, sha, commitment)
                  : readDeploymentReview(Buffer.from(canon(body.deployment_intents)), sha);
              if (!waiting || waiting.commitment !== commitment) throw Error("unread review");
              for (const intent of waiting.intents)
                if (intent.target.kind === "stack" && memberAuditRegion(intent.target.name) === intent.region)
                  regionalRequests.set(deploymentRecordKey(decision.body_sha256, intent), intent.region);
            } catch {
              regionalScopeRead = false;
              break;
            }
          }
        }
        const adoption = input === undefined ? null : signedReleaseDeployment(state, input);
        if (adoption !== null) {
          const review = await loadDeploymentReview(bucket.release, adoption.releaseSha256, adoption.commitment).catch(
            () => null,
          );
          if (review === null) regionalScopeRead = false;
          if (review !== null) {
            // The runtime stack is not among the requests below, and a failed stack closes the approval for all of them.
            // The same plan signed again waits for the rollback that its earlier approval left.
            for (const approval of [...earlierAdoptions(state, adoption.approvalSha256), adoption.approvalSha256]) {
              const refused = await refusedRecord(bucket.gate, approval);
              if (refused !== null)
                await continueRefusedAdoption(
                  {
                    store: bucket.gate,
                    now,
                    timeLeftMs,
                    continueRollback: continueOrLog,
                    notRead: (error) => logRollbackNotContinued(null, error),
                  },
                  refused,
                  review.intents,
                );
            }
            if (edgeCutover(review.intents)) transferApproval = adoption.approvalSha256;
            const intent_hashes = review.intents.map(deploymentIntentSha256);
            for (const intent of review.intents) expectOutcome(adoption.approvalSha256, intent, intent_hashes);
            for (const intent of memberExecutionOrder(review.intents).filter(
              ({ target }) => !(onEcs && target.name === STACK_NAMES.runtime),
            ))
              requests.push({
                op: "apply",
                intent: canon(intent),
                approval_sha256: adoption.approvalSha256,
                intent_hashes,
              });
          }
        }
        for (const { approval_sha256, intent, intent_hashes } of requests) {
          const tuple = readDeploymentIntent(intent);
          if (tuple !== null) {
            expectOutcome(approval_sha256, tuple, intent_hashes);
            // Reserve even operations behind a held sibling, before the submission loop can stop early.
            const key = deploymentRecordKey(approval_sha256, tuple);
            deploymentStatus.set(key, "pending");
            if (tuple.target.kind === "stack" && memberAuditRegion(tuple.target.name) === tuple.region)
              regionalRequests.set(key, tuple.region);
          }
        }
        returnHeld = await heldReturn(state);
        const heldApprovals = new Set<string>(returnHeld === null ? [] : [returnHeld.approval]);
        /**
         * An upgrade runs in the order of its signed plan. When one of its stacks is not proven updated, for any reason,
         * no later stack, Region or account starts in this pass. The next pass begins again with the same stack.
         */
        const holdUpgrade = (approval: string) => {
          if (approval === adoption?.approvalSha256) heldApprovals.add(approval);
        };
        let sealed =
          stagedDefendApproval && config.deployRoleSuffix === "V2" ? await (await maintenance()).sealedPlan() : null;
        for (const request of requests) {
          if (yieldToGate) break;
          if (heldApprovals.has(request.approval_sha256)) continue;
          const intent = readDeploymentIntent(request.intent);
          if (intent === null) continue;
          // Only the physical transfer may submit its phases, after proving the predecessor.
          if (request.approval_sha256 === transferApproval && intent.target.name === STACK_NAMES.edge) continue;
          const staged = request.approval_sha256 === stagedDefendApproval;
          if ((await refusedRecord(bucket.gate, request.approval_sha256)) !== null) continue;
          const record = deploymentRecordKey(request.approval_sha256, intent);
          const observed =
            request.approval_sha256 === adoption?.approvalSha256
              ? await readReleaseEvidence(state, request.approval_sha256, intent)
              : await readDeploymentEvidence(request.approval_sha256, intent);
          if (observed.status === "failed") await continueOrLog(intent);
          const member = intent.target.kind === "member-instances";
          if (observed.evidence) {
            if ((staged || member) && !(await targetSettled(intent))) {
              if (staged) break;
              heldApprovals.add(request.approval_sha256);
              continue;
            }
            // An applied outcome normally skips the writer. A sealed window still requires a
            // fresh authorized invocation, even when this was the last tuple of the approval.
            if (staged && sealed === request.approval_sha256 && intent.target.kind === "stack") {
              const response = await invokeApplier({ ...request });
              if (!response || !appliedReply(response)) break;
              sealed = null;
            }
            deploymentStatus.set(record, "applied");
            continue;
          }
          const currentState = state;
          const publishNegative = async (read: typeof observed) => {
            if (!("negative" in read && read.negative)) return;
            const code = read.negative.code;
            if (
              code === "APPLIER_CHANGE_SET_FAILED" &&
              !verifiesTerminalFailure(read.negative, request.approval_sha256)
            )
              return;
            if (
              code !== "APPLIER_PAGER_ROUTE_REQUIRED" &&
              !independentDeployments.get(currentState)?.has(request.approval_sha256)
            )
              return;
            const issue = mappedDeploymentRefusal(
              read.negative,
              intent.target.name,
              request.channel_openings !== undefined,
              read.refusalReason,
            );
            if (request.channel_openings !== undefined)
              await persistRecipientRefusal(currentState, issue, issue.decidedBy);
            else await recordRefusal(currentState, request.approval_sha256, issue.code, issue.decidedBy);
          };
          if (!observed.submissionOpen) {
            if (!("negative" in observed && observed.negative)) heldApprovals.add(request.approval_sha256);
            if (staged) break;
            await publishNegative(observed);
            continue;
          }
          if (staged && stagedExpires !== undefined && now() >= stagedExpires) break;
          const remaining = timeLeftMs() - 5000;
          if (remaining <= 0) {
            if (staged) break;
            holdUpgrade(request.approval_sha256);
            continue;
          }
          const gateUpdate =
            adoption?.approvalSha256 === request.approval_sha256 && intent.target.name === STACK_NAMES.gate;
          const beforeGate = gateUpdate ? await gateStackRead() : null;
          const signIn = await prepareSignedSignIn(state, intent, request).catch(signInUnread("reconcile"));
          if (signIn !== null) {
            if (staged) break;
            holdUpgrade(request.approval_sha256);
            continue;
          }
          // Earlier requests of this pass took time, and after this one the older release decides.
          const handover = gateUpdate ? await heldAtHandover(request.approval_sha256) : null;
          if (handover !== null) {
            if (handover !== "moved") returnHeld = handover;
            heldApprovals.add(request.approval_sha256);
            continue;
          }
          // An unsettled StackSet operation must not let its dependent Region start on this pass.
          if (member) heldApprovals.add(request.approval_sha256);
          const response = await invokeApplier({ ...request });
          if (gateUpdate) {
            // Reapproval of an unchanged package is safe to finish in the same invocation.
            yieldToGate =
              !beforeGate ||
              !SETTLED_STATUSES.has(beforeGate.status) ||
              !intent.parameters.GateZipSha256 ||
              beforeGate.params.GateZipSha256 !== intent.parameters.GateZipSha256 ||
              beforeGate.params.GateZipVersion !== intent.parameters.GateZipVersion ||
              beforeGate.params.ReleaseSha256 !== intent.parameters.ReleaseSha256;
          }
          if (response !== null && appliedReply(response)) {
            const verified = await readAppliedReply(request.approval_sha256, intent);
            deploymentStatus.set(record, verified ? "applied" : "pending");
            if (!verified) holdUpgrade(request.approval_sha256);
            if (staged || member) {
              if (verified && (await targetSettled(intent))) heldApprovals.delete(request.approval_sha256);
              else if (staged) break;
            }
          } else if (
            response === null ||
            response === throttleAnswer ||
            applierBusy(response) ||
            response === '{"ok":false,"code":"APPLIER_ATTEMPT_UNSETTLED"}' ||
            response === '{"ok":false,"code":"APPLIER_EVIDENCE_UNREAD"}' ||
            response === '{"ok":false,"code":"APPLIER_REPLAY"}'
          ) {
            deploymentStatus.set(record, "pending");
            holdUpgrade(request.approval_sha256);
            if (staged) {
              stagedWait = applierBusy(response) ? "The deployment applier is busy." : STAGED_UNFINISHED;
              break;
            }
          } else {
            const settled = await readDeploymentEvidence(request.approval_sha256, intent);
            if (settled.evidence) deploymentStatus.set(record, "applied");
            else {
              holdUpgrade(request.approval_sha256);
              await publishNegative(settled);
            }
            if (staged) {
              if (!settled.evidence) stagedWait = STAGED_UNFINISHED;
              break;
            }
          }
        }
      }
      if (rollbackSha !== undefined) {
        const checked = installationHold(state) ?? (await rollbackTarget(state, rollbackSha));
        if ("code" in checked) {
          rollbackRefusal = checked;
          throw new Error("rollback consent changed");
        }
      }
      return state;
    };
    const door: DoorDeps | undefined =
      poolId === null || !POOL_ID.test(poolId)
        ? undefined
        : {
            poolId,
            cognito: cognitoClient(opts),
            store: bucket.gate,
            peopleKey: makePeopleKeyReader((n) => sm.getSecretString(n), config.installId, SHA256_HEX),
            now,
            ownerAddress: async () => (config.ownerEmail === "" ? null : config.ownerEmail),
            ownerConsoleReady: makeOwnerConsoleReady({
              onEcs,
              installedRuntime,
              ecsFullRelease: (sha) => rel.full(sha),
              ecsHealthAt,
              hubReleaseSha: async () => (await stackRead(cfn, STACK_NAMES.hub))?.params.ReleaseSha256,
              podsAtRelease,
            }),
            pager: {
              publish: (subject, text) => sns.publish(topicArn(PAGER_TOPIC), text, { subject }).then(() => undefined),
              confirmed: async () =>
                pagerConfirmed(
                  await collectPages((t) => subscriptions(topicArn(PAGER_TOPIC), t), { maxPages: 20, maxItems: 2000 }),
                ),
            },
          };
    let globalRead: Awaited<ReturnType<typeof ownedWatchGlobal>> = null;
    let enabledRegions: Promise<string[]> | undefined;
    const readEnabledRegions = () => (enabledRegions ??= enabledRegionNames());
    const memberRegions = [...new Set([GLOBAL_REGION, config.homeRegion])];
    const memberFenceOverrides = new Map<string, string>();
    const memberLive = new Map<string, string>();
    const memberProtections = new Map<string, Readonly<Record<string, string>>>();
    let identities: ReadonlyMap<string, string> | null = null;
    const readIdentities = async () => {
      identities = null;
      identities = await principals();
      return identities;
    };
    const publishesReview = (folded: FoldState) =>
      retainedPlanAnchor(folded) !== null &&
      (folded.defend.off_by !== null || folded.decisions.some((d) => d.defend_preparation_expires_ms !== undefined));
    const deps: ReconcileDeps = {
      store: bucket.gate,
      now,
      timeLeftMs,
      sleep: clock.sleep,
      async sealedWait() {
        if (!stagedDefendApproval || yieldToGate || config.deployRoleSuffix !== "V2") return null;
        return (await (await maintenance()).sealedPlan()) === stagedDefendApproval ? SEALED_WAIT_MS : null;
      },
      fold: ledger,
      verifiedOutcome,
      verifiedFailure,
      memberApproval: () => requiredMemberApproval,
      currentRefusals: (folded) => currentRefusals.get(folded) ?? [],
      returnHold: () => returnHeld?.issue ?? null,
      preserveSlots,
      holdRefusedParam: (folded, p) => writers.get(folded)?.held.set(`${p.stack}.${p.name}`, "fixed"),
      async readPagerTests(folded) {
        const topic = topicArn(PAGER_TOPIC);
        const key = (hash: string, step: string) => `gate/alert-tests/${hash}/${step}.json`;
        const records: JournalRecord[] = [];
        for (const test of alertTests(folded, "pager")) {
          const at = await publishAlertTest(test, {
            now,
            acceptedAt: async (hash) => alertTestTime(await bucket.gate.get(key(hash, "receipt"))),
            confirmedRoute: async () =>
              (
                await collectPages((token) => subscriptions(topic, token), {
                  maxPages: 10,
                  maxItems: 1000,
                })
              ).some((sub) => sub.topicArn === topic && sub.subscriptionArn.startsWith(`${topic}:`)),
            claim: async (hash) => (await bucket.gate.putIfAbsent(key(hash, "claim"), Buffer.from("{}"))) === "put",
            publish: async () => {
              await sns.publish(topic, ALERT_TEST_MAIL.message, { subject: ALERT_TEST_MAIL.subject });
            },
            accept: async (hash, at) => {
              await bucket.gate.putIfAbsent(key(hash, "receipt"), Buffer.from(String(at)));
            },
          }).catch(() => null);
          if (at !== null) records.push({ record_sha256: test.body_sha256, outcome: "applied", published_at_ms: at });
        }
        return records;
      },
      recipientWait: (record) =>
        noticePending.has(record)
          ? { code: "GATE_EXECUTE_PENDING", detail: "The alert addition notice could not be verified." }
          : null,
      recipientRecord,
      derived: (state, eff) => {
        effectiveRuns.set(state, eff);
      },
      recipientRefusal,
      async parameterExecution(sha, stack) {
        const name = GATE_STACK_NAMES[stack];
        const status = deploymentStatusFor(deploymentStatus, sha, name);
        if (status !== undefined) return status;
        const operation = await readRecordExecution(bucket.gate, sha, name);
        if (operation === null) return null;
        const outcome = await stackExecution(cfnIn(stack === "hubGlobal" ? GLOBAL_REGION : region), operation);
        return outcome === "unseen" ? { nonce: executionNonce(operation) } : outcome;
      },
      signedBaseline,
      parameterStartingHash(folded, stack, name, sha) {
        return writers.get(folded)?.signedBefore.get(`${sha}:${stack}.${name}`);
      },
      async parameterWaiting(sha, stack) {
        const name = GATE_STACK_NAMES[stack];
        const intents = [...(expectedOutcomes.get(sha)?.intents.values() ?? [])].filter(
          ({ target }) => target.kind === "stack" && target.name === name,
        );
        const [intent] = intents;
        if (intent === undefined || intents.length !== 1) return false;
        const read = await readDeploymentEvidence(sha, intent);
        return read.submissionOpen === true && !read.evidence;
      },
      parameterRefusals: (folded) => writers.get(folded)?.refusals ?? [],
      signInCallbacks: () => lastSignInCallbacks,
      degraded: degradedOf,
      homeRegion: config.homeRegion,
      clusterArn: config.clusterArn,
      onEcs,
      enabledRegions: readEnabledRegions,
      async reviewIdentities(folded) {
        // While Defend is on, the run read them already and says itself when it could not.
        if (folded.defend.on !== null || !publishesReview(folded)) return true;
        return (await readIdentities().catch(() => null)) !== null;
      },
      channelOpening(channel_id) {
        return opening?.(channel_id) ?? Promise.resolve(null);
      },
      stacks: ["hub", "hubGlobal", ...BELL_STACKS.filter((stack) => stack !== "hub")],
      live: async (stack) => {
        if (stack !== "hubGlobal") return liveOf(cfn, stack);
        if (state === null) return null;
        const sha = adoptedOf(state);
        if (sha === null) return null;
        const release = await rel.full(sha);
        if ("code" in release || !release.params?.templates.get(templateFile("hubGlobal"))?.has(RECON_GLOBAL_PARAM))
          return null;
        globalRead = null;
        globalRead = await ownedWatchGlobal(release.release);
        return globalRead?.params ?? null;
      },
      async extraParams(folded, live) {
        const sha = adoptedOf(folded);
        if (sha === null) return [];
        const release = await rel.full(sha);
        if ("code" in release || release.params === null) return [];
        const out: EffectiveParam[] = [];
        const hub = await live("hub").catch(() => null);
        if (
          release.params.templates.get(templateFile("hub"))?.has("ReconEnabled") &&
          hub !== null &&
          (Object.hasOwn(hub, "ReconEnabled") || signedHubRecon(folded) === "yes")
        )
          out.push({ stack: "hub", name: "ReconEnabled", value: signedHubRecon(folded), rows: [] });
        if (release.params.templates.get(templateFile("hubGlobal"))?.has(RECON_GLOBAL_PARAM)) {
          const target = reconHubRegion(folded, region);
          const global = await live("hubGlobal").catch(() => null);
          if (target !== "" || (global !== null && Object.hasOwn(global, RECON_GLOBAL_PARAM)))
            out.push({ stack: "hubGlobal", name: RECON_GLOBAL_PARAM, value: target, rows: ["scope.regions"] });
        }
        return out;
      },
      observedGlobalStack: () => globalRead,
      observeStacks: () =>
        observeInstallStacks({
          now,
          onEcs,
          region,
          globalRegion: GLOBAL_REGION,
          readEnabledRegions,
          clientFor: (targetRegion) => cloudFormationClient({ ...opts, region: targetRegion, deadlineMs: 2_500 }),
          statusOf,
        }),
      stackStatus: (stack) => statusOf(stack === "hubGlobal" ? cfnIn(GLOBAL_REGION) : cfn, stack),
      async parameterReadback(stack) {
        if (stack !== "hubGlobal") {
          const live = await stackRead(cfn, GATE_STACK_NAMES[stack]);
          return live !== null && isParameterStack(stack) && live.params.InstallId !== config.installId ? null : live;
        }
        const sha = state === null ? null : adoptedOf(state);
        if (sha === null) throw new Error("no adopted release for the global readback");
        const release = await rel.full(sha);
        if ("code" in release) throw new Error("the adopted release could not be read");
        if (!release.params?.templates.get(templateFile("hubGlobal"))?.has(RECON_GLOBAL_PARAM)) return null;
        return ownedWatchGlobal(release.release);
      },
      async plan({ stack, keeper_params, signed }) {
        if (state === null) return { ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no fold" }] };
        const d = await planDeps(state, rel, [], signed, undefined, keeper_params);
        if ("code" in d) return { ok: false, refusals: [d] };
        const release_sha256 = adoptedOf(state) as string;
        if (stack === "hub") {
          const record = effectiveAdoptions(state)
            .filter((a) => a.release_sha256 === release_sha256)
            .at(-1);
          const previous = await previousRelease(state, record?.body_sha256 ?? null);
          const prior = previous === undefined ? undefined : rel.known(previous);
          const target = rel.loaded.get(release_sha256);
          if (previous && (!prior || !target || !(await hubStaged(target, prior)))) {
            return {
              ok: false,
              refusals: [{ code: "GATE_EXECUTE_PENDING", detail: HUB_UPDATE_PENDING }],
            };
          }
        }
        let pending: GatePlan | null = null;
        for (const row of state.install_records.params) {
          if (!row.by || row.stack !== stack || writers.get(state)?.finished.has(row.by)) continue;
          const operation = await readRecordExecution(bucket.gate, row.by, GATE_STACK_NAMES[stack]);
          if (operation === null) continue;
          const bytes = await bucket.gate.get(planKey(operation.plan));
          const stored = bytes === null ? null : storedPlan(bytes);
          if (stored?.plan_sha256 === operation.plan && stored.stack === stack) pending = stored;
          break;
        }
        const out =
          pending === null
            ? await planStackOp(d, { release_sha256, index_chain: [], stack, keeper_params })
            : { ok: true as const, plan: pending };
        // The apply re-checks the plan against the same effective state it was planned from.
        if (out.ok) {
          effective.set(out.plan.plan_sha256, signed);
          wantedValues.set(out.plan.plan_sha256, keeper_params);
        }
        return out;
      },
      async apply(plan_sha256) {
        if (state === null) return { ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no fold" }] };
        const d = await planDeps(
          state,
          rel,
          [],
          effective.get(plan_sha256),
          defendPlans.get(plan_sha256),
          wantedValues.get(plan_sha256),
        );
        if ("code" in d) return { ok: false, refusals: [d] };
        return await guarded(() => applyOp(d, plan_sha256));
      },
      principals: readIdentities,
      async defendActivated(record) {
        if (state === null) return false;
        const input = reads.get(state);
        if (input === undefined) return false;
        const { first, following } = signedDefendStages(state, input);
        if (first === undefined || following?.approvalSha256 !== record) return false;
        return (await pendingDefendStage(first, false)) === null && (await pendingDefendStage(following)) === null
          ? true
          : "pending";
      },
      async observeDefend() {
        const input = state === null ? undefined : reads.get(state);
        if (state !== null && input !== undefined) {
          const { first, following } = signedDefendStages(state, input);
          if (
            first !== undefined &&
            (!following || (await pendingDefendStage(first, false)) || (await pendingDefendStage(following)))
          )
            return { stacks: "partial", since_ms: null };
        }
        return observeDefendDeployment(
          cfn,
          lambda,
          outputScope,
          onEcs ? "ecs" : "eks",
          config.authorityBucket,
          state?.install?.genesis_hash ?? null,
          async (name) => {
            const record = state?.defend.on?.by ?? state?.install?.genesis_hash;
            return record == null ? null : ((await readRecordExecution(bucket.gate, record, name))?.stackId ?? null);
          },
        );
      },
      async defendCreateFailure() {
        for (const name of DEFEND_CREATE_STACKS) {
          const stack = await describedStack(cfn, name, false);
          if (
            stack === null ||
            !FAILED_CREATE.has(stack.stackStatus) ||
            !stack.tags.some((tag) => tag.key === "wardensec:install" && tag.value === config.installId)
          )
            continue;
          const events = await collectPages((token) => cfn.describeStackEvents(stack.stackId, token), {
            maxPages: 5,
            maxItems: 500,
          }).catch(() => []);
          const failures = events.reverse().filter((event) => event.resourceStatus === "CREATE_FAILED");
          const first =
            failures.find(
              (event) => event.resourceType !== "AWS::CloudFormation::Stack" && event.resourceStatusReason,
            ) ?? failures.find((event) => event.resourceStatusReason);
          const reason = redactString(first?.resourceStatusReason ?? "")
            .replace(/[\p{Cc}\p{Cf}]/gu, " ")
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 240);
          return { stack: name, reason: reason || stack.stackStatus };
        }
        return null;
      },
      // (B11): Defend after a signed defend.enable, off after a defend.disable.
      defendDeploy: {
        async earlier(p, record) {
          const operation = await readRecordExecution(bucket.gate, record, p.stack_name);
          return operation === null ? null : stackExecution(cfnIn(p.region), operation);
        },
        async status(p) {
          return (await stackRead(cfnIn(p.region), p.stack_name))?.status ?? null;
        },
        async live(p) {
          const s = await stackRead(cfnIn(p.region), p.stack_name);
          return s === null ? null : NEEDS_DELETE.has(s.status ?? "") ? {} : s.params;
        },
        async plan(p) {
          if (state === null) return { ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED", detail: "no fold" }] };
          const d = await planDeps(state, rel, [], {}, p);
          if ("code" in d) return { ok: false, refusals: [d] };
          const release_sha256 = adoptedOf(state) as string;
          const out = await planStackOp(d, {
            release_sha256,
            index_chain: [],
            ...defendStackOf(p),
            keeper_params: defendKeeperParams(p),
          });
          if (out.ok) {
            effective.set(out.plan.plan_sha256, {});
            defendPlans.set(out.plan.plan_sha256, p);
          }
          return out;
        },
        subscribed: defendSubscribed,
        async confirmed(topic) {
          // SNS lists an unconfirmed subscription as "PendingConfirmation" (or "Deleted"): neither delivers anything.
          const subs = await collectPages((t) => subscriptions(topicArn(topic), t), {
            maxPages: 20,
            maxItems: 2000,
          });
          return new Set(
            subs
              .filter((x) => x.protocol === "email" && x.endpoint !== null && x.subscriptionArn.startsWith("arn:"))
              .map((x) => (x.endpoint as string).toLowerCase()),
          );
        },
        async subscribe(sub, appliedId) {
          // ConfirmWatcherRule reads the user agent, so the keeper's confirmation request does not page.
          if (!/^[0-9a-f]{64}$/.test(appliedId)) return "pending";
          try {
            await sns.subscribe(topicArn(sub.topic), "email", sub.endpoint, {
              userAgent: `${CONFIRM_SUBSCRIBE_AGENT}${appliedId}`,
            });
            return true;
          } catch (error) {
            return definiteAwsDecline(error) &&
              error.service === "sns" &&
              error.operation === "Subscribe" &&
              safeRequestId(error.requestId)
              ? false
              : "pending";
          }
        },
      },
      // the member-defend StackSet's instances, when an organisation estate has one; the bell never creates it.
      memberDefend: {
        async earlier(record) {
          if (requiredMemberApproval === record && standaloneMember === null) return "pending";
          if (standaloneMember?.approvalSha256 === record) {
            let noChange = true;
            for (const intent of standaloneMember.review.intents) {
              const observed = await readDeploymentEvidence(record, intent);
              if ("negative" in observed && observed.negative) {
                const issue = mappedDeploymentRefusal(
                  observed.negative,
                  intent.target.name,
                  false,
                  observed.refusalReason,
                );
                if (!state) return "pending";
                await recordRefusal(state, record, issue.code, issue.decidedBy);
                return issue.code;
              }
              if (!observed.evidence) return "pending";
              noChange &&= observed.status === "already-current";
            }
            memberAlreadyCurrent = noChange;
            return true;
          }
          const steps = [
            "member-yes",
            "member-no",
            ...memberRegions.flatMap((r) => [`member-${r}-yes`, `member-${r}-no`]),
          ];
          for (const step of steps) {
            const started = await bucket.gate.get(attemptKey(record, step));
            if (started === null) continue;
            const token = JSON.parse(Buffer.from(started).toString()).token;
            if (typeof token !== "string" || !/^wd-[0-9a-f]{40}$/.test(token)) return "GATE_ATTEMPT_UNKNOWN";
            const op = await cfn.describeStackSetOperation(MEMBER_DEFEND_STACK_NAME, token).catch(() => null);
            if (!op) return "GATE_ATTEMPT_UNKNOWN";
            if (op.status === "FAILED" || op.status === "STOPPED") return false;
            if (op.status !== "SUCCEEDED") return "pending";
          }
          return true;
        },
        async live() {
          let listed: Awaited<ReturnType<typeof cfn.listStackInstances>>["items"];
          try {
            listed = await collectPages((t) => cfn.listStackInstances(MEMBER_DEFEND_STACK_NAME, t), {
              maxPages: 10,
              maxItems: 1000,
            });
          } catch (e) {
            if (e instanceof AwsError && e.code === "StackSetNotFoundException") return null;
            throw e;
          }
          const members = listed.filter((i) => memberRegions.includes(i.region) && i.account !== account);
          if (members.length && state !== null) {
            const scope = latestMemberScopeDecision(state);
            const ledger = reads.get(state);
            const activation = ledger === undefined ? undefined : signedDefendStages(state, ledger).following;
            if (scope !== undefined && standaloneMember?.approvalSha256 !== scope.body_sha256) {
              if (activation?.approvalSha256 !== scope.body_sha256 || (await pendingDefendStage(activation)))
                return "pending" as const;
            }
          }
          const out = new Map<string, MemberDefendRead>();
          memberLive.clear();
          memberFenceOverrides.clear();
          memberProtections.clear();
          for (const i of members) {
            const key = `${i.account}/${i.region}`;
            const d = await cfn.describeStackInstance(MEMBER_DEFEND_STACK_NAME, i.account, i.region);
            const enabled = d.overrides.DefendEnabled ?? "";
            if (d.status !== "CURRENT") memberAlreadyCurrent = false;
            if (!observeMemberInstance(out, i.account, i.region, d.status, enabled)) return "pending" as const;
            if (d.status !== "CURRENT") continue;
            memberLive.set(key, enabled);
            memberProtections.set(key, d.overrides);
            if (
              d.overrides.FencePolicyArn !== undefined &&
              d.overrides.MemberExecutionRoleName === "Wardensec-MemberExec"
            )
              memberFenceOverrides.set(key, d.overrides.FencePolicyArn);
          }
          return out;
        },
        protections: (member) => {
          const held = memberRegions.map((r) => memberProtections.get(`${member}/${r}`));
          return held.every((p) => p !== undefined) ? held : [];
        },
        fenceReady: (member) =>
          memberRegions.every(
            (r) =>
              memberFenceOverrides.get(`${member}/${r}`) ===
              `arn:${partition}:iam::${member}:policy/${FENCE_POLICY_PATH}-${config.installId}`,
          ),
        async update(instances) {
          if (state === null) return "pending";
          const ledger = reads.get(state);
          const adoption = ledger === undefined ? null : signedReleaseDeployment(state, ledger);
          const review =
            standaloneMember?.review ??
            (adoption === null
              ? null
              : await loadDeploymentReview(bucket.release, adoption.releaseSha256, adoption.commitment).catch(
                  () => null,
                ));
          const approvalSha256 = standaloneMember?.approvalSha256 ?? adoption?.approvalSha256;
          if (review === null || approvalSha256 === undefined || approvalSha256 === returnHeld?.approval)
            return "pending";
          const desired = new Map(
            instances.flatMap(({ account, enabled }) =>
              memberRegions
                .map((region) => [`${account}/${region}`, enabled] as const)
                .filter(([key, value]) => memberLive.get(key) !== value),
            ),
          );
          const plans = [];
          for (const intent of review.intents) {
            if (intent.target.kind !== "member-instances") continue;
            const region = intent.target.instance_region ?? intent.region;
            const targets = intent.target.accounts.map((member) => `${member}/${region}` as const);
            if (!targets.every((target) => desired.get(target) === intent.parameters.DefendEnabled)) continue;
            for (const target of targets) desired.delete(target);
            plans.push(intent);
          }
          if (desired.size !== 0) return "pending";
          const intent_hashes = review.intents.map(deploymentIntentSha256);
          for (const intent of memberExecutionOrder(plans)) {
            const remaining = timeLeftMs() - 5000;
            if (remaining <= 0) return "pending";
            const response = await invokeApplier({
              op: "reconcile-member",
              plan: { op: "apply", intent: canon(intent), approval_sha256: approvalSha256, intent_hashes },
            });
            if (
              response === null ||
              response === throttleAnswer ||
              applierBusy(response) ||
              response === '{"ok":false,"code":"APPLIER_EVIDENCE_UNREAD"}' ||
              response === '{"ok":false,"code":"APPLIER_ATTEMPT_UNSETTLED"}'
            )
              return "pending";
            if (response !== '{"ok":true}') {
              const observed = await readReleaseEvidence(state, approvalSha256, intent);
              if ("negative" in observed && observed.negative) {
                const issue = mappedDeploymentRefusal(
                  observed.negative,
                  intent.target.name,
                  false,
                  observed.refusalReason,
                );
                if (!state) return "pending";
                await recordRefusal(state, approvalSha256, issue.code, issue.decidedBy);
                return issue.code;
              }
              if (!observed.evidence) return "pending";
            }
            if (!(await readReleaseApplied(state, approvalSha256, intent)) || !(await targetSettled(intent)))
              return "pending";
          }
          return true;
        },
      },
      ...(door === undefined ? {} : { door }),
      pushStaged: pushStagedPort({ get: bucket.get, secrets: sm, installId: config.installId }),
      ecsEgressHub: () => stackWithOutputs(STACK_NAMES.hub),
      async adopt(input, seq) {
        const folded = state;
        if (folded === null) throw new Error("the reconcile trigger folded nothing");
        const adoptions = effectiveAdoptions(folded);
        const latest = adoptions.find((a) => a.body_sha256 === returnHeld?.approval) ?? adoptions.at(-1);
        if (latest?.body_sha256) {
          const prior = input.last?.record_sha256 === latest.body_sha256 ? input.last : starting(latest, input.now_ms);
          if (returnHeld?.approval === latest.body_sha256)
            return { adoption: { ...prior, phase: "applying", code: returnHeld.issue.code }, plans: [], record: null };
          if (yieldToGate || (await replaced())) {
            return { adoption: { ...prior, code: "GATE_DEPLOY_NOT_SETTLED" }, plans: [], record: null };
          }
        }
        const deps = await adoptDeps(folded, rel);
        return adoptionStep(deps, { ...input, adoptions }, async (target, measure) => {
          const sha = target.body_sha256;
          if (!sha) return measure();
          const last = input.last?.record_sha256 === sha ? input.last : starting(target, input.now_ms);
          const prior = await recordDecision(bucket.gate, sha);
          if (prior?.outcome === "applied" && !(await signedReleaseStacksSettled(folded, target.release_sha256)))
            return {
              adoption: { ...last, phase: "applying", code: "GATE_DEPLOY_NOT_SETTLED" },
              plans: [],
              record: null,
            };
          if (await unreadRefusal(folded, prior))
            return { adoption: { ...last, phase: "applying", code: "GATE_EXECUTE_PENDING" }, plans: [], record: null };
          if (prior?.outcome === "refused" && last.phase === "rolled_back") return measure();
          if (prior?.outcome === "refused")
            return {
              adoption: { ...last, phase: "held", code: prior.refusal ?? null },
              plans: [],
              record: { record_sha256: sha, refusal: prior.refusal ?? null },
            };
          if (prior?.outcome === "applied") return measure();
          const held = (code: GateCode) => ({
            adoption: { ...last, code },
            plans: [],
            record: { record_sha256: sha, refusal: code },
          });
          const finish = await observationAttempt(bucket.gate, sha);
          if (typeof finish === "string") return held(attemptCode(finish));
          const result = await measure();
          const record = result.record;
          const terminal = record && adoptionDecision(record).record;
          try {
            if (terminal?.outcome === "refused" && record && "refusal" in record && !record.decidedBy) {
              await finish(null, seq);
              return { adoption: { ...last, code: "GATE_EXECUTE_PENDING" }, plans: [], record: null };
            }
            await finish(
              terminal?.outcome === "refused" || target.rollback || result.adoption?.phase === "rolled_back"
                ? terminal
                : null,
              record && "proof" in record && record.proof.kind === "unread" ? seq : undefined,
              record && "proof" in record ? gateDecision : record?.decidedBy,
            );
          } catch {
            return held("GATE_ATTEMPT_UNKNOWN");
          }
          return result;
        });
      },
    };
    const result = await reconcile(deps);
    const current = state as FoldState | null;
    if (result.ok && current && regionalScopeRead && installationHold(current) === null && rollbackSha === undefined) {
      const waiting = new Set<string>();
      for (const [key, target] of regionalRequests) if (deploymentStatus.get(key) !== "applied") waiting.add(target);
      const auditReconcile = await reconcileRegionalAudit(
        { ...regionalAuditBase(), describeStack: (target, stackName) => cfnIn(target).describeStacks(stackName, null) },
        current,
        waiting,
      );
      if (auditReconcile.throttled) applierThrottled = true;
    }
    if (result.ok && current && identities !== null && publishesReview(current)) {
      await defendPlan({}, identities).catch(() => null);
    }
    const issue = rollbackRefusal as GateIssue | null;
    if (applierThrottled)
      return refused(rollbackSha === undefined ? "reconcile" : "rollback", throttleIssue.code, throttleIssue.detail);
    if (stagedWait !== null) return refused("reconcile", "GATE_EXECUTE_PENDING", stagedWait);
    if (
      memberAlreadyCurrent &&
      requiredMemberApproval !== null &&
      (await verifiedOutcome(requiredMemberApproval)) !== null &&
      result.ok &&
      result.op === "reconcile"
    )
      return {
        ...result,
        notices: [
          ...result.notices.slice(0, 63),
          { code: "GATE_ALREADY_CURRENT", detail: "Member Defend is already in the approved state." },
        ],
      };
    return issue === null ? result : refused("rollback", issue.code, issue.detail);
  }

  const rolloutAccess = async () => {
    try {
      const a = JSON.parse(await handsInvoke(JSON.stringify({ op: "read", what: "rollout.access" })));
      return a?.ok === true && a.op === "read" && a.what === "rollout.access";
    } catch {
      return false;
    }
  };

  async function readAdmission(l: Loaded): Promise<ImagesPolicyRead> {
    const foreign = (detail: string): ImagesPolicyRead => ({ read: true, policy: "foreign", detail });
    const unread = { read: false, why: "the install service could not read the images policy" } as const;
    try {
      const a = JSON.parse(await handsInvoke(JSON.stringify({ op: "read", what: "admission" })));
      if (a?.ok !== true || a.op !== "read" || a.what !== "admission" || !Array.isArray(a.objects)) return unread;
      const live = (kind: string, name: string) =>
        a.objects.find((o: { name?: unknown; kind?: unknown }) => o?.name === name && o.kind === kind);
      const policyKind = "ValidatingAdmissionPolicy";
      const bindingKind = "ValidatingAdmissionPolicyBinding";
      const policy = live(policyKind, IMAGES_POLICY);
      if (policy === undefined) return unread;
      if (policy.present !== true) return { read: true, policy: "absent" };
      const binding = live(bindingKind, IMAGES_POLICY);
      if (binding?.present !== true) return foreign("the wardensec-images binding is missing");
      if (live(policyKind, "wardensec-guard")?.present !== true)
        return foreign("the wardensec-guard policy is missing");
      const repo = usesInstallImage(l.release.text)
        ? installImageRepositoryUri(account as string, region, config.installId)
        : cacheRepositoryOf(config.clusterArn);
      const lists = Object.fromEntries(admissionAccounts.map((sa) => [sa, [`${repo}@${l.release.text.image.index}`]]));
      const chart = await chartOf(l);
      const file = "admission-images.yaml";
      const template = chart?.templates.get(file);
      if (chart === null || template === undefined) {
        return { read: false, why: "the release's images policy template could not be read" };
      }
      const objects = yamlDocuments(
        renderNodes(
          parseTemplate(template, file),
          {
            namespace: HANDS_NAMESPACE,
            chartVersion: chartVersionOf(chart.chartYaml),
            values: {
              genesis: { releaseSha256: l.release.release_sha256 },
              aws: { installId: config.installId },
              admission: { allowedImageRefsBySa: lists },
            },
          },
          file,
        ),
        file,
      ) as { kind: string; metadata?: { name?: string }; spec?: Record<string, unknown> }[];
      const journal = await journalAdoption();
      if (journal?.release_sha256 === l.release.release_sha256) {
        const previous = journal.phase === "rolling_back" ? journal.rolled_back_from : journal.previous_sha256;
        if (previous && previous !== l.release.release_sha256) {
          const prior = await releases().full(previous);
          if ("code" in prior) return unread;
          const repository = usesInstallImage(prior.release.text)
            ? installImageRepositoryUri(account as string, region, config.installId)
            : cacheRepositoryOf(config.clusterArn);
          for (const [i, obj] of objects.entries())
            objects[i] = listOutgoingGeneration(obj, {
              sha256: previous,
              image: `${repository}@${prior.release.text.image.index}`,
            }) as typeof obj;
        }
      }
      const renderedSpec = (kind: string) =>
        objects.find((o) => o.kind === kind && o.metadata?.name === IMAGES_POLICY)?.spec;
      const expected = renderedSpec(policyKind);
      const expectedBinding = renderedSpec(bindingKind);
      if (expected === undefined || expectedBinding === undefined)
        return { read: false, why: "the release did not render the wardensec-images policy and binding" };
      if (binding.spec?.policyName !== expectedBinding.policyName)
        return foreign("the wardensec-images binding points to a different policy");
      if (!isDeepStrictEqual(binding.spec?.validationActions, expectedBinding.validationActions))
        return foreign("the wardensec-images binding has different actions from the release's Deny action");
      if (!isDeepStrictEqual(binding.spec, expectedBinding))
        return foreign("the wardensec-images binding has a different scope");
      if (Object.hasOwn(policy.spec, "variables") || Object.hasOwn(expected, "variables"))
        return foreign("the wardensec-images policy declares unsupported admission variables");
      for (const field of ["failurePolicy", "validations"] as const) {
        if (!isDeepStrictEqual(policy.spec[field], expected[field]))
          return foreign(
            `the wardensec-images policy has different ${field === "validations" ? "validation rules" : "failure handling"}`,
          );
      }
      const spec = policy.spec;
      if (findUndeclared(policyKind, { spec: expected }, { spec }).length > 0)
        return foreign("the wardensec-images policy has different match rules or scope");
      const active = selectedImages(policy.spec, live("Namespace", HANDS_NAMESPACE)?.spec);
      if (!active) return foreign("the namespace has no valid scanner generation");
      return {
        read: true,
        policy: "present",
        lists: Object.entries(active).map(([service_account, refs]) => ({ service_account, refs: [...refs] })),
      };
    } catch {
      return unread;
    }
  }

  async function kubeAdmission(release: string | undefined, founded: boolean): Promise<GateResponse> {
    try {
      const sha =
        release ??
        (founded
          ? (await adoption()).adopted?.release_sha256
          : (await runningReleases((await gateStackRead())?.params.GateZipSha256))[0]);
      if (sha !== undefined) {
        const l = await releases().full(sha);
        if (!("code" in l)) {
          // The hands reach the cluster by gate/cluster.json. Before the first kube.plan and the first post-genesis
          // bell nothing has written it, and setup's private-path proof before A05 reads through here: write it first.
          if (!onEcs) {
            reports.clusterRecord?.(
              await writeClusterRecord({
                eks: eksClient(opts),
                s3,
                bucket: config.releaseBucket,
                clusterArn: config.clusterArn,
              }),
            );
          }
          const read = await readAdmission(l);
          if (!read.read) return refused("kube.admission", "GATE_KUBE_REFUSED", read.why);
          return {
            ok: true,
            op: "kube.admission",
            policy: read.policy,
            images: read.policy === "present" ? [...read.lists].map((x) => ({ ...x, refs: [...x.refs] })) : [],
            ...(read.policy === "foreign" && read.detail !== undefined ? { detail: read.detail } : {}),
          };
        }
      }
    } catch {
      // Without the verified chart the live rules cannot be checked.
    }
    return refused(
      "kube.admission",
      "GATE_KUBE_REFUSED",
      "the install service could not read the release's images policy",
    );
  }

  async function gitopsState(
    rel: ReturnType<typeof releases>,
    journal: Awaited<ReturnType<typeof journalAdoption>>,
    settled: string | null,
    effective: string | null,
  ) {
    if (!(await rolloutAccess())) return { state: "grants_required" as const, target: null };
    if (
      journal === undefined ||
      journal.kube_plan_sha256 === null ||
      (journal.release_sha256 !== effective && journal.rolled_back_from !== effective)
    )
      return { state: "baseline_required" as const, target: null };
    const l = await rel.full(journal.release_sha256);
    if ("code" in l) return { state: "baseline_required" as const, target: null };
    const { version } = l.facts;
    if (
      settled !== journal.release_sha256 &&
      (journal.phase === "applying" || !(await bucketUnionRecords(bucket.gate).completed(journal.kube_plan_sha256)))
    ) {
      return { state: "admission_pending" as const, target: version };
    }
    try {
      const reference = (r: SignedRelease) =>
        `${
          usesInstallImage(r.release.text)
            ? installImageRepositoryUri(account as string, region, config.installId)
            : cacheRepositoryOf(config.clusterArn)
        }@${r.release.text.image.index}`;
      const target = reference(l);
      const from = journal.phase === "rolling_back" ? journal.rolled_back_from : journal.previous_sha256;
      const previous = from === null ? null : await rel.history(from);
      const refs =
        settled === journal.release_sha256
          ? [target]
          : previous === null || "code" in previous
            ? []
            : [...new Set([target, reference(previous)])];
      const a = JSON.parse(await handsInvoke(JSON.stringify({ op: "read", what: "admission" })));
      const policies = ["wardensec-images", "wardensec-guard"].every((name) => {
        const spec = a.objects.find(
          (o: { name?: unknown; kind?: unknown; present?: unknown }) =>
            o.name === name && o.kind === "ValidatingAdmissionPolicy" && o.present === true,
        )?.spec;
        const binding = a.objects.find(
          (o: { name?: unknown; kind?: unknown; present?: unknown }) =>
            o.name === name && o.kind === "ValidatingAdmissionPolicyBinding" && o.present === true,
        )?.spec;
        const selection = a.objects.find(
          (o: { name?: unknown; kind?: unknown; present?: unknown }) =>
            o.kind === "Namespace" && o.name === HANDS_NAMESPACE && o.present === true,
        )?.spec;
        const lists = selectedImages(spec, selection);
        return (
          spec?.failurePolicy === "Fail" &&
          binding?.policyName === name &&
          binding.matchResources?.namespaceSelector?.matchLabels?.["kubernetes.io/metadata.name"] === HANDS_NAMESPACE &&
          Array.isArray(binding.matchResources?.resourceRules) &&
          binding.matchResources.resourceRules.length > 0 &&
          binding.matchResources.resourceRules.every((rule: { scope?: unknown }) => rule.scope === "Namespaced") &&
          Array.isArray(binding.validationActions) &&
          binding.validationActions.includes("Deny") &&
          lists !== null &&
          lists.wardensec?.length === 1 &&
          lists.wardensec[0] === target &&
          ["wardensec-console", "wardensec-egress"].every(
            (sa) => lists[sa]?.length === refs.length && refs.every((ref) => lists[sa]?.includes(ref)),
          )
        );
      });
      if (a.ok === true && a.what === "admission" && refs.length > 0 && policies) {
        return {
          state: settled === journal.release_sha256 ? ("settled" as const) : ("ready" as const),
          target: version,
        };
      }
    } catch {
      // No complete admission read means the pipeline must wait.
    }
    return { state: "admission_pending" as const, target: version };
  }

  const journalAdoption = async () =>
    (
      await readJournalAdoption({
        get: bucket.gate.get,
        list: async (prefix, max) => (await bucket.gate.list(prefix, max)).map((o) => o.key),
      })
    )?.adoption;

  async function verifiedReleaseFailure(
    state: FoldState,
  ): Promise<Pick<RuntimeAnswer, "deployment_rollback" | "deployment_state_changed">> {
    const input = reads.get(state);
    const approved = input && signedReleaseDeployment(state, input);
    if (!approved) return {};
    const review = await loadDeploymentReview(bucket.release, approved.releaseSha256, approved.commitment).catch(
      () => null,
    );
    if (review === null) return {};
    // EKS can remain in the applying phase without a refusal journal row. Only the applier can prove closure.
    for (const intent of review.intents) {
      const observed = await readReleaseEvidence(state, approved.approvalSha256, intent);
      if (verifiesStateChange(observed, approved.approvalSha256, deploymentIntentSha256(intent)))
        return { deployment_state_changed: approved.releaseSha256 };
      // An update whose rollback had to be continued stays recorded as failed. The live stack shows that it is back.
      if (intent.target.kind !== "stack" || (observed.status !== "rolled-back" && observed.status !== "failed"))
        continue;
      const live = await stackRead(cfnIn(intent.region), intent.target.name).catch(() => null);
      if (live?.status === "UPDATE_ROLLBACK_COMPLETE")
        return {
          deployment_rollback: {
            release_sha256: approved.releaseSha256,
            name: intent.target.name,
            region: intent.region,
          },
        };
    }
    return {};
  }

  async function runtime(): Promise<GateResponse> {
    const state = await foldLedger();
    if (state.status !== "folded" || state.degraded !== null) {
      return refused("runtime", "GATE_FOLD_DEGRADED", "the signed approval history could not be read");
    }
    try {
      if (await edgeStillPending(adoptedOf(state))) return refused("runtime", "GATE_EXECUTE_PENDING", EDGE_MAINTENANCE);
    } catch {
      return refused("runtime", "GATE_EXECUTE_PENDING", EDGE_READBACK_UNAVAILABLE);
    }

    const rel = releases();
    const failure = await verifiedReleaseFailure(state);
    if (onEcs) {
      const live = await installedRuntime().catch(() => null);
      const sha = live?.params.ReleaseSha256;
      if (sha === undefined || !effectiveAdoptions(state).some((a) => a.release_sha256 === sha))
        return { ok: true, op: "runtime", running: [], settled_sha256: null, health: null, ...failure };
      const l = await rel.history(sha);
      if ("code" in l || (await ecsHealthAt(l.release)).kind !== "proven")
        return { ok: true, op: "runtime", running: [], settled_sha256: null, health: null, ...failure };
      const journal = await journalAdoption();
      const gateProof = adoptedOf(state) === sha ? await gateAtRelease(l.release) : null;
      if (gateProof?.kind === "unread" && gateProof.read === "gate package")
        return refused(
          "runtime",
          "GATE_ADOPT_HEALTH_UNPROVEN",
          activeReleaseReadUnverified("install service package", l.release.text.release),
        );
      const settled =
        rel.loaded.has(sha) &&
        adoptedOf(state) === sha &&
        journal?.release_sha256 === sha &&
        (journal.phase === "settled" || journal.phase === "rolled_back") &&
        gateProof?.kind === "proven" &&
        (await signedReleaseStacksSettled(state, sha));
      const t = l.release.text;
      const release = { release_sha256: sha, version: t.release, seq: t.seq, rollback_floor: t.rollback_floor };
      return {
        ok: true,
        op: "runtime",
        ...failure,
        running: RELEASE_COMPONENTS.map((component) => ({ component, release })),
        settled_sha256: settled ? sha : null,
        health: settled ? "ok" : null,
      };
    }
    const refs = new Map<string, ReleaseRefAnswer>();
    const proofs = new Map<string, RolloutProof>();
    for (const a of effectiveAdoptions(state).slice(-8)) {
      const sha = a.release_sha256;
      if (refs.has(sha)) continue;
      const l = await rel.history(sha);
      if ("code" in l || !usesInstallImage(l.release.text)) continue;
      const t = l.release.text;
      refs.set(sha, { release_sha256: sha, version: t.release, seq: t.seq, rollback_floor: t.rollback_floor });
      const proof = await podsAtRelease(sha);
      if (proof !== null) proofs.set(sha, proof);
    }
    const gitops = deliveryOf(state.install_records.params) === "gitops";
    if (proofs.size === 0 && !gitops && !failure.deployment_rollback && !failure.deployment_state_changed)
      return refused("runtime", "GATE_KUBE_REFUSED", "live pod identity could not be read");
    const running: RuntimeAnswer["running"] = [];
    for (const component of RELEASE_COMPONENTS) {
      const matches = [...proofs].filter(([, p]) => p[component] === "settled");
      const release = matches.length === 1 ? refs.get(matches[0]?.[0] ?? "") : undefined;
      if (release !== undefined) running.push({ component, release });
    }
    const journal = await journalAdoption();
    const candidate = journal?.phase === "settled" || journal?.phase === "rolled_back" ? journal.release_sha256 : null;
    let gateCurrent = true;
    if (candidate !== null) {
      const release = await rel.full(candidate);
      if ("code" in release) gateCurrent = false;
      else {
        const file = release.release.text.files.find(({ name }) => name === templateFile("gate"));
        const storage = file ? await signedGateArchiveStore(file) : null;
        if (storage === null)
          return refused(
            "runtime",
            "GATE_ADOPT_HEALTH_UNPROVEN",
            activeReleaseReadUnverified("signed Gate template", release.release.text.release),
          );
        if (storage === "deployment") {
          const gateProof = await gateAtRelease(release.release);
          if (gateProof.kind === "unread" && gateProof.read === "gate package")
            return refused(
              "runtime",
              "GATE_ADOPT_HEALTH_UNPROVEN",
              activeReleaseReadUnverified("install service package", release.release.text.release),
            );
          gateCurrent = gateProof.kind === "proven";
        }
      }
    }
    const settled =
      candidate !== null &&
      gateCurrent &&
      proofs.get(candidate)?.mismatch === undefined &&
      proofs.get(candidate)?.scheduled === true &&
      proofs.get(candidate)?.preview === "settled" &&
      running.length === RELEASE_COMPONENTS.length &&
      running.every((r) => r.release.release_sha256 === candidate) &&
      (await signedReleaseStacksSettled(state, candidate))
        ? candidate
        : null;
    const effective = adoptedOf(state);
    return {
      ok: true,
      op: "runtime",
      ...failure,
      running,
      settled_sha256: settled,
      health:
        settled !== null
          ? "ok"
          : [...proofs].some(
                ([sha, proof]) => sha === effective && ROLLOUT_COMPONENTS.some((c) => proof[c] === "failed"),
              )
            ? "failed"
            : null,
      ...(gitops ? { gitops: await gitopsState(rel, journal, settled, effective) } : {}),
    };
  }

  /** the binding adoption and the effective one before it, each loaded and verified by the gate. */
  async function adoption(): Promise<{ adopted: ReleaseRefAnswer | null; previous_adopted: ReleaseRefAnswer | null }> {
    const state = await foldLedger();
    const none = { adopted: null, previous_adopted: null };
    if (state.degraded !== null || state.status !== "folded") return none;
    const adoptedSha = adoptedOf(state);
    if (adoptedSha === null) return none;
    const rel = releases();
    const ref = (l: SignedRelease | GateIssue): ReleaseRefAnswer | null => {
      if ("code" in l) return null;
      const t = l.release.text;
      return {
        release_sha256: l.release.release_sha256,
        version: t.release,
        seq: t.seq,
        rollback_floor: t.rollback_floor,
      };
    };
    // The adopted release is named even once revoked: setup reads it to prepare the move off it.
    const adopted = ref(await rel.history(adoptedSha));
    // The adoption of another release than the binding one that took effect last.
    const earlier = effectiveAdoptions(state)
      .filter((a) => a.release_sha256 !== adoptedSha)
      .at(-1);
    // The earlier one is offered as a release to go back to, so the index must still allow it.
    const previous = earlier === undefined ? null : ref(await rel.full(earlier.release_sha256));
    return { adopted, previous_adopted: previous };
  }

  // ---- before genesis: the bootstrap window (mode.ts) -----------------------------------
  //
  // The installer's session holds no stack write, so the first install's stack acts are planned by setup and applied
  // here, under Wardensec-Deploy, while GateBootstrap is "yes" and 72 hours have not passed since A02 created this
  // stack. Nothing is folded: every value is the installer's request (marked `pre_genesis`, so the card says whose word
  // it is), and genesis's snapshot binds them afterwards.

  const regionOfStack = (name: string) =>
    memberAuditRegion(name) ?? (name === STACK_NAMES.hubGlobal ? GLOBAL_REGION : region);
  const cfnOfStack = (name: string) => cfnIn(regionOfStack(name));
  const cfnOfArn = (arn: string) => cfnIn(CHANGE_SET_REGION.exec(arn)?.[1] ?? region);
  const receiptScope = outputScope;
  const scopedReceipt = (name: string) => ({ ...receiptScope, region: regionOfStack(name) });

  async function gateStackRead(): Promise<(GateStackRead & { status: string }) | null> {
    try {
      const s = (await cfn.describeStacks(STACK_NAMES.gate, null)).items[0];
      if (s === undefined) return null;
      return {
        params: Object.fromEntries(s.parameters.map((p) => [p.key, p.value ?? ""])),
        created_ms: s.creationTime.getTime(),
        status: s.stackStatus,
      };
    } catch {
      return null;
    }
  }

  async function bootstrapIssue(
    stillPreGenesis?: () => Promise<boolean>,
    narrowing = false,
  ): Promise<GateIssue | null> {
    if (stillPreGenesis !== undefined && !(await stillPreGenesis()))
      return { code: "GATE_BOOTSTRAP_CLOSED", detail: "The install service could no longer verify bootstrap mode." };
    const current = bootstrapWindow(await gateStackRead(), now());
    return current.open || narrowing ? null : current.issue;
  }

  async function bootstrapDeps(
    release_sha256: string,
    index_chain: readonly string[],
    planStackOf: GateStack | null,
    checkLastStep = false,
    stillPreGenesis?: () => Promise<boolean>,
  ): Promise<ApplyDeps | GateIssue> {
    const gateLive = await gateStackRead();
    const window = bootstrapWindow(gateLive, now());
    // after the 72 hours, with GateBootstrap still "yes", only the gate stack's narrowing is admitted.
    const narrowing = !window.open && bootstrapLapsed(gateLive, now());
    if (!window.open && !(narrowing && planStackOf === "gate")) return window.issue;
    if (gateLive === null)
      return { code: "GATE_BOOTSTRAP_CLOSED", detail: "the install service could not read its own stack" };
    const loaded = await releases().full(release_sha256, index_chain);
    if ("code" in loaded) return loaded;
    const zip = loaded.release.text.files.find((f) => f.name === GATE_ZIP_FILE);
    if (zip === undefined || zip.sha256 !== gateLive.params.GateZipSha256) {
      return {
        code: "GATE_OP_UNAVAILABLE",
        detail: "before the first signature the install service plans only for the release whose gate zip it runs",
      };
    }
    // What A06c sets on the gate stack, as the gate reads it: the hub's bucket and the cluster's node role.
    const reads: { authorityBucket: string | null; nodeRoleArn: string | null } = {
      authorityBucket: null,
      nodeRoleArn: null,
    };
    const plannedLive = new Map<GateStack, Record<string, string> | null>();
    let hubReviewCreatedAt: number | undefined;
    let auditParams: Record<string, string> = {};
    // Both planning and rechecking require AWS's before/after proof for any recovery-policy removal.
    const narrowed = (input: CfnPlanInput, result: CfnPlanResult): CfnPlanResult => {
      const close =
        input.stackName === STACK_NAMES.gate &&
        gateLive.params.GateBootstrap === "yes" &&
        input.params.some((p) => p.name === "GateBootstrap" && p.value === "no");
      return narrowing || close
        ? narrowBootstrapPlan(result, onEcs || !hasBootstrapAccessPolicy(input.templateBytes))
        : result;
    };
    let held: Readonly<Record<string, string>> = {};
    const deps: ApplyDeps = {
      installId: config.installId,
      deployRoleArn,
      random,
      async release(r) {
        if (narrowing && r.stack !== "gate") {
          return { ok: false, code: "GATE_BOOTSTRAP_CLOSED", detail: "after the bootstrap window only its narrowing" };
        }
        if (r.stack !== "memberAudit" && !preGenesisStacks(onEcs).includes(r.stack)) {
          return {
            ok: false,
            code: "GATE_OP_UNAVAILABLE",
            detail: `before the first signature the install service plans only the stacks a first install creates, not ${GATE_STACK_NAMES[r.stack]}`,
          };
        }
        if (r.release_sha256 !== release_sha256) {
          return { ok: false, code: "GATE_OP_UNAVAILABLE", detail: "the plan names another release" };
        }
        const file = templateFile(r.stack);
        const line = loaded.release.text.files.find((f) => f.name === file);
        const canon = loaded.release.text.canon.find((c) => c.name === file);
        if (line === undefined || canon === undefined) {
          return { ok: false, code: "GATE_RELEASE_UNSIGNED", detail: `the release carries no template ${file}` };
        }
        if (r.stack === "gate") {
          try {
            reads.authorityBucket = await outputOf(outputCfn, "hub", "AuthorityBucketName");
            if (!onEcs) reads.nodeRoleArn = await outputOf(outputCfn, "cluster", "NodeInstanceRoleArn");
          } catch (e) {
            return { ok: false, ...outputIssue(e) };
          }
        }
        if (r.stack === "memberAudit") {
          const hub = await stackWithOutputs(STACK_NAMES.hub).catch(() => null);
          const target = r.instance;
          if (
            target === undefined ||
            target === region ||
            hub === null ||
            !hub.params.RegionalAuditRegions?.split(",").includes(target)
          ) {
            return {
              ok: false,
              code: "GATE_DRIFT",
              detail: "The installed hub did not approve forwarding from that Region.",
            };
          }
          auditParams = {
            InstallId: config.installId,
            HubAccountId: outputScope.account,
            HubRegion: region,
            GlobalRegion: GLOBAL_REGION,
            HubClusterName: "",
            TrailLogGroupName: hub.params.TrailLogGroupName ?? "",
            StateBucketName: hub.outputs.StateBucketName ?? "",
            VpceIds: "",
            NatEgressCidrs: "",
            ReconEnabled: "no",
            RegionalAuditOnly: "yes",
          };
        }
        const sampledRuntime = r.stack === "runtime" && r.keeper_params.Workload === "on";
        if (!plannedLive.has(r.stack) && !sampledRuntime) {
          const name = stackNameOf(r.stack, r.instance) as string;
          if (r.stack === "memberAudit") {
            const owned = await cfnOfStack(name)
              .describeStacks(name, null)
              .catch((e: unknown) => {
                if (e instanceof AwsError && e.code === "ValidationError" && /does not exist/i.test(e.message))
                  return null;
                throw e;
              });
            const row = owned?.items[0];
            if (
              owned !== null &&
              (owned.next !== null ||
                owned.items.length !== 1 ||
                row === undefined ||
                row.stackName !== name ||
                row.roleArn !== deployRoleArn ||
                row.tags.filter((tag) => tag.key === "wardensec:install" && tag.value === config.installId).length !==
                  1)
            )
              return {
                ok: false,
                code: "GATE_DRIFT",
                detail: "The existing regional stack could not be verified as part of this install.",
              };
          }
          const live = await stackRead(cfnOfStack(name), name, r.stack === "hub");
          if (live?.status === "REVIEW_IN_PROGRESS") hubReviewCreatedAt = live.createdAt;
          plannedLive.set(r.stack, live?.status === "REVIEW_IN_PROGRESS" ? null : (live?.params ?? null));
        }
        return prepareRuntime(r, null, loaded, {
          release_sha256,
          file: line,
          canon,
          neverReplace: loaded.neverReplace.get(file) ?? [],
        });
      },
      copy: (nonce, line) => copyForPlan(bucket.copies, nonce, line),
      templateUrl: (copy) => templateUrl(config.releaseBucket, region, copy),
      stackFacts: stackFactsOf(null, loaded, undefined, (stack) => {
        plannedLive.set("runtime", stackParameters(stack).params);
      }),
      params(_release, stack, template, requested, stackOwn = {}) {
        const live = plannedLive.get(stack) ?? null;
        // A value the apply re-reads from the change set stands for itself (apply.ts re-derives from it). The fact
        // parameters no request may carry are the gate's own: its install, its release bucket, the hub's bucket.
        const declared = new Set(defaultsOf(template).keys());
        const facts: Record<string, string> = {
          ...administratorNetworkFacts(stack, gateLive.params),
          InstallId: config.installId,
          DeployRoleSuffix: config.deployRoleSuffix ?? "",
          ReleaseBucket: config.releaseBucket,
          AuthorityBucket: reads.authorityBucket ?? live?.AuthorityBucket ?? "",
          ...(stack === "hubGlobal" ? { [RECON_GLOBAL_PARAM]: "" } : {}),
          ...(stack === "hub"
            ? {
                [SILENCE_COUNTS_FROM]: bootstrapSilenceCountsFrom(
                  live,
                  held[SILENCE_COUNTS_FROM],
                  hubReviewCreatedAt ?? now(),
                ),
              }
            : {}),
        };
        const own = Object.fromEntries(Object.entries(facts).filter(([name]) => declared.has(name)));
        if (narrowing) {
          // The narrowing carries every value as live: the hub's bucket, and the change set's values on re-derive.
          if (stack !== "gate" || live === null) {
            return {
              ok: false,
              refusals: [{ code: "GATE_BOOTSTRAP_CLOSED", detail: "after the window only the install service" }],
            };
          }
          const asked = { ...own, AuthorityBucket: live.AuthorityBucket ?? "", ...held, ...requested };
          const pins = narrowingPins(asked, live, [...declared]);
          if (pins.length > 0) return { ok: false, refusals: pins };
          return planParams({
            stack,
            template,
            target: loaded.params,
            adopted: null,
            targetAdopted: true,
            mode: "pre_genesis",
            requested: asked,
            live,
            derive: () => ({ ok: false, notRead: "before the first signature a derived value is the request's" }),
            signed: () => null,
            derivedFromRequest: true,
          });
        }
        // The ECS stack's values the gate sets itself (ecs-runtime.ts) stand over any request, as its facts do.
        const asked = { ...held, ...requested, ...own, ...stackOwn, ...(stack === "memberAudit" ? auditParams : {}) };
        if (stack === "gate") {
          const pins =
            live?.GateBootstrap === "yes" && asked.GateBootstrap === "no"
              ? narrowingPins({ ...live, ...asked }, live, [...declared])
              : gateStackPins(asked, live ?? {}, reads);
          if (pins.length > 0) return { ok: false, refusals: pins };
        }
        return planParams({
          stack,
          template,
          target: loaded.params,
          adopted: null,
          targetAdopted: true,
          mode: "pre_genesis",
          requested: asked,
          live,
          derive: () => ({ ok: false, notRead: "before the first signature a derived value is the request's" }),
          signed: () => null,
          derivedFromRequest: true,
        });
      },
      consent: (_release, stack, paramNew) =>
        decideConsent({
          mode: "pre_genesis",
          plan: { kind: "stack", stack },
          target: loaded.facts,
          adopted: null,
          running: [],
          facts: (sha) => (sha === release_sha256 ? loaded.facts : null),
          adoptions: [],
          vouched: (sha) => sha === release_sha256,
          index_minimum: loaded.index_minimum,
          derived: null,
          param_new: paramNew,
          defend_enabled: false,
          defend_licensed: false,
        }),
      cfn: async (input) => narrowed(input, await inspectStack(cfnOfStack(input.stackName), input)),
      prepareOriginalCreate: (plan, arn, name) =>
        prepareOriginalCreate(bucket.gate, cfnOfArn(arn), scopedReceipt(name), plan, arn, name),
      recordOriginalCreateCompletion: (arn, name, original) =>
        recordOriginalCreateCompletion(bucket.gate, cfnOfArn(arn), scopedReceipt(name), arn, name, original),
      putPlan: (key, bytes) => bucket.gate.putIfAbsent(key, bytes),
      discard: discardByArn,
      readPlan: (key) => bucket.gate.get(key),
      readCopy: bucket.readCopy,
      recheck: async (input, cs) =>
        narrowed(input, await recheckStack(cfnPort(cfnOfStack(input.stackName)), input, cs, clock)),
      async changeSetParameters(arn) {
        const d = await cfnOfArn(arn).describeChangeSet(arn, null);
        held = Object.fromEntries(d.parameters.map((p) => [p.ParameterKey, p.ParameterValue]));
        return held;
      },
      window: unsignedStackApply,
      ...(checkLastStep || stillPreGenesis !== undefined
        ? {
            async beforeExecute(): Promise<GateIssue | null> {
              if (!checkLastStep) return bootstrapIssue(stillPreGenesis, narrowing);
              const t = loaded.release.text;
              if (onEcs) {
                let live: Awaited<ReturnType<typeof stackWithOutputs>>;
                try {
                  live = await stackWithOutputs(STACK_NAMES.runtime);
                } catch (e) {
                  return outputIssue(e);
                }
                const why = await bootstrapCloseProof({
                  hosting: "ecs",
                  stack: async () => (live === null ? null : { ...live, parameters: live.params }),
                  reads: {
                    ...ecsReady,
                    async stackTaskDefinitions() {
                      const arns = await Promise.all(ECS_TASK_DEFINITIONS.map(readRuntimeTaskDefinition));
                      return new Map(arns.flatMap((arn) => (arn === null ? [] : [[familyOf(arn), arn]])));
                    },
                  },
                  region,
                  now: new Date(now()),
                  release: t,
                });
                return why === null ? bootstrapIssue(stillPreGenesis, narrowing) : { code: "GATE_DRIFT", detail: why };
              }
              const index = t.image.index;
              const imageRef = usesInstallImage(t)
                ? `${installImageRepositoryUri(account as string, region, config.installId)}@${index}`
                : undefined;
              const why = await bootstrapCloseProof({
                hosting: "eks",
                readPolicy: () => readAdmission(loaded),
                image: { index, ...(imageRef === undefined ? {} : { imageRef }) },
              });
              return why === null
                ? bootstrapIssue(stillPreGenesis, narrowing)
                : { code: "GATE_KUBE_DRIFT", detail: why };
            },
          }
        : {}),
    };
    const priorCheck = deps.beforeExecute;
    return { ...deps, beforeExecute: async (p) => (await priorCheck?.(p)) ?? (await syncSignIn(p)) ?? syncSbomKey(p) };
  }

  const describeAuditRule = async (target: string, ruleName: string) => {
    try {
      const rule = await eventsClient({ ...opts, region: target }).describeRule(ruleName);
      return { name: rule.name, arn: rule.arn, state: rule.state };
    } catch (error) {
      if (error instanceof AwsError && error.code === "ResourceNotFoundException") return null;
      throw error;
    }
  };

  const regionalAuditBase = (): Omit<RegionalAuditGatePorts, "describeStack"> => ({
    account: account ?? "",
    partition,
    homeRegion: region,
    installId: config.installId,
    deployRoleArn,
    now,
    random,
    sleep: (ms) => clock.sleep(ms),
    timeLeftMs,
    readHub: () => stackWithOutputs(STACK_NAMES.hub),
    describeRule: describeAuditRule,
    listReceipts: (prefix, limit) => bucket.gate.list(prefix, limit),
    getReceipt: (key) => bucket.gate.get(key),
    putReceipt: (key, body) => bucket.gate.putIfAbsent(key, body),
    ...regionalAuditLastAttemptStore(s3, config.releaseBucket),
    invokeApplier,
    throttleAnswer,
  });

  const writeAuditReceipt = (
    target: string,
    state: RegionalAuditReceipt["state"],
    cause: string | null,
    id: string | null = null,
  ) => writeRegionalAuditReceipt(regionalAuditBase(), target, state, cause, id);

  const approvedAuditRegion = (target: string) => isApprovedAuditRegion(regionalAuditBase(), target);

  const observeRegionalAudit = (target: string, settle = false) =>
    observeRegionalAuditStack(
      { ...regionalAuditBase(), describeStack: (r, stackName) => cfnIn(r).describeStacks(stackName, null) },
      target,
      settle,
    );

  const settleRegionalAudit = () =>
    settleRegionalAuditStacks({
      ...regionalAuditBase(),
      describeStack: (r, stackName) => cfnIn(r).describeStacks(stackName, null),
    });

  async function bootstrapPlan(r: StackPlanAsk): Promise<GateResponse> {
    const deps = await bootstrapDeps(r.release_sha256, r.index_chain, r.stack);
    if ("code" in deps) return issueAnswer("plan", deps);
    if (r.stack === "runtime" && r.preview === true) {
      const loaded = await deps.release(r);
      if (!loaded.ok) return refused("plan", loaded.code, loaded.detail);
      const line = loaded.release.file;
      const bytes = await bucket.get(releaseObjectKey(line.sha256));
      if (bytes === null || !fileMatches(line.name, bytes, line))
        return refused("plan", "GATE_TEMPLATE_FOREIGN", "The verified runtime template is unavailable.");
      const inputs = await readStackInputs(deps, r, loaded.release, bytes);
      if (!inputs.ok) return { ok: false, op: "plan", refusals: [...inputs.refusals] };
      const nonce = Buffer.from(random(32)).toString("hex");
      return {
        ok: true,
        op: "plan",
        plan: JSON.parse(JSON.stringify(stackInputsPreview(loaded.release, inputs, nonce))),
      };
    }
    const out = await planStackOp(deps, {
      ...r,
      index_chain: [...r.index_chain],
      keeper_params: { ...r.keeper_params },
    }).catch(async (error: unknown) => {
      if (
        r.stack !== "memberAudit" ||
        r.instance === undefined ||
        r.preview === true ||
        !(await approvedAuditRegion(r.instance))
      )
        throw error;
      await writeAuditReceipt(r.instance, "failed", "REGION_READ_FAILED").catch(() => undefined);
      return {
        ok: false as const,
        refusals: [
          {
            code: "GATE_CHANGE_SET_FAILED" as const,
            detail: "The Region's stack request failed. Inspect the regional stack events.",
          },
        ],
      };
    });
    if (
      r.stack === "memberAudit" &&
      r.instance !== undefined &&
      r.preview !== true &&
      (await approvedAuditRegion(r.instance))
    ) {
      const cause = !out.ok ? out.refusals[0]?.code : out.plan.refusals[0]?.code;
      if (out.ok && cause === undefined && out.plan.changes.length === 0)
        await observeRegionalAudit(r.instance).catch(() => undefined);
      else if (cause !== undefined) await writeAuditReceipt(r.instance, "failed", cause).catch(() => undefined);
    }
    if (!out.ok) return { ok: false, op: "plan", refusals: out.refusals.slice(0, 64).map((x) => ({ ...x })) };
    const signIn = await syncSignIn(out.plan);
    if (signIn) return refused("plan", signIn.code, signIn.detail);
    return { ok: true, op: "plan", plan: JSON.parse(JSON.stringify(out.plan)) };
  }

  async function bootstrapApply(
    plan_sha256: string,
    stillPreGenesis?: () => Promise<boolean>,
    backstop = false,
  ): Promise<GateResponse> {
    // The plan names its release; the window and the release are judged again at the apply.
    let release_sha256: string | null = null;
    let planStackOf: GateStack | null = null;
    let closes = false;
    let auditRegion: string | undefined;
    try {
      const bytes = SHA256_HEX.test(plan_sha256) ? await bucket.gate.get(`gate/plans/${plan_sha256}.json`) : null;
      const v =
        bytes === null
          ? null
          : (JSON.parse(new TextDecoder().decode(bytes)) as {
              release_sha256?: unknown;
              stack?: unknown;
              instance?: unknown;
            });
      release_sha256 = typeof v?.release_sha256 === "string" ? v.release_sha256 : null;
      planStackOf = v?.stack === "gate" ? "gate" : null;
      if (v?.stack === "memberAudit" && typeof v.instance === "string") auditRegion = v.instance;
      if (planStackOf === "gate" && bytes !== null) {
        const plan = storedPlan(bytes);
        closes = plan?.params.some((p) => p.name === "GateBootstrap" && p.value_sha256 === paramSha256("no")) ?? false;
      }
    } catch {
      release_sha256 = null;
    }
    if (release_sha256 === null) return refused("apply", "GATE_PLAN_STALE", "no plan by that hash");
    const sha = release_sha256;
    const run = async () => {
      const deps = await bootstrapDeps(sha, [], planStackOf, closes && !backstop, stillPreGenesis);
      if ("code" in deps) return { ok: false, refusals: [deps] } as const;
      return guarded(() => applyOp(deps, plan_sha256));
    };
    const out = closes
      ? await withBootstrapLease(run, async (result) => {
          if (!result.ok || !result.executed) return true;
          return (await gateStackRead())?.params.GateBootstrap === "no";
        })
      : await run();
    if (auditRegion !== undefined && (await approvedAuditRegion(auditRegion))) {
      const target = auditRegion;
      if (!out.ok)
        await writeAuditReceipt(target, "failed", out.refusals[0]?.code ?? "APPLY_REFUSED").catch(() => undefined);
      else if (out.executed) await observeRegionalAudit(target).catch(() => undefined);
    }
    if (!out.ok) return { ok: false, op: "apply", refusals: out.refusals.slice(0, 64).map((x) => ({ ...x })) };
    return {
      ok: true,
      op: "apply",
      plan_sha256: out.plan_sha256,
      executed: out.executed,
      change_set_arn: out.change_set_arn,
    };
  }

  // ---- before genesis: the sweep narrows a lapsed bootstrap ---
  //
  /**
   * Every stocked release whose gate zip this gate runs, in sha order (at most the stock cap). More than one can carry
   * the zip, and only the one whose template the stack runs plans a pure narrowing, so the sweep tries each.
   */
  async function runningReleases(gateZipSha256: string | undefined): Promise<string[]> {
    if (gateZipSha256 === undefined || !SHA256_HEX.test(gateZipSha256)) return [];
    let keys: readonly string[] = [];
    try {
      keys = await bucket.release.list("stock/");
    } catch {
      return [];
    }
    const shas = keys
      .map((k) => /^stock\/([0-9a-f]{64})\.txt$/.exec(k)?.[1])
      .filter((x): x is string => x !== undefined)
      .sort()
      .slice(0, MAX_STOCKED_RELEASES);
    const rel = releases();
    const out: string[] = [];
    for (const sha of shas) {
      const l = await rel.full(sha);
      if ("code" in l) continue;
      if (l.release.text.files.find((f) => f.name === GATE_ZIP_FILE)?.sha256 === gateZipSha256) out.push(sha);
    }
    return out;
  }

  async function notifyBootstrapExpiry(address: string, expiresMs: number): Promise<void> {
    const key = "gate/bootstrap-expiry-notice.json";
    if ((await bucket.gate.get(key)) !== null) return;
    const topic = topicArn(PAGER_TOPIC);
    const subs = await collectPages((token) => subscriptions(topic, token), { maxPages: 10, maxItems: 1000 });
    const confirmed = subs.filter((sub) => sub.subscriptionArn.startsWith(`${topic}:`));
    const target = confirmed[0];
    if (confirmed.length !== 1 || target?.protocol !== "email" || target.endpoint !== address) {
      const skipped = "gate/bootstrap-expiry-notice-skipped.json";
      if ((await bucket.gate.putIfAbsent(skipped, Buffer.from("{}"))) === "put")
        reports.bootstrapExpiryNoticeSkipped?.();
      return;
    }
    // Claim before publishing. A lost acknowledgement must not cause the next sweep to send another mail.
    if ((await bucket.gate.putIfAbsent(key, Buffer.from("{}"))) !== "put") return;
    await sns.publish(
      topic,
      `Setup access has closed as planned. The install service stopped accepting unsigned bootstrap requests at ${new Date(expiresMs).toISOString()}, 72 hours after the gate stack was created. This install is unfinished. Run ${BOOTSTRAP_CLOSE_COMMAND} to review what remains and close the setup window if the prerequisites are ready. To start fresh, run warden uninstall.`,
      { subject: "Setup access has closed as planned" },
    );
  }

  /** The pre-founding sweep reports expiry. The approved setup session owns any stack changes. */
  async function bootstrapSweep(): Promise<GateResponse> {
    const readback = await runtimeReadbackIssues(null);
    const live = await gateStackRead();
    const state = bootstrapWindowState({
      marker: live?.params.GateBootstrap,
      stackCreatedAtMs: live?.created_ms,
      nowMs: now(),
    });
    if (state?.kind === "expired_marker_unclosed" && live?.params.PagerEmail) {
      await notifyBootstrapExpiry(live.params.PagerEmail, state.expiresMs).catch(() => {
        reports.bootstrapExpiryNoticeFailed?.();
      });
    }
    const issues =
      state === null
        ? [
            {
              code: "GATE_BOOTSTRAP_CLOSED" as const,
              detail: "The install service could not verify its bootstrap state.",
            },
            ...readback,
          ]
        : readback;
    return { ok: true, op: "sweep", reverts: [], issues: issues.slice(0, 64) };
  }

  // ---- A11 before genesis: the chart through the hands, inside the bootstrap window ---------------
  //
  // The installer holds no cluster write before A11. The gate's bootstrap transport is available only while GateBootstrap is
  // "yes". So the first chart goes the way every later one does, rendered by the gate with its own reads; the request
  // names the release and nothing else, so no value and no object comes from the installer.

  async function bootstrapRelease(
    release_sha256: string,
    index_chain: readonly string[],
    applying = false,
  ): Promise<Loaded | GateIssue> {
    const gateLive = await gateStackRead();
    const window = bootstrapWindow(gateLive, now());
    if (!window.open) return window.issue;
    if (gateLive === null)
      return { code: "GATE_BOOTSTRAP_CLOSED", detail: "the install service could not read its own stack" };
    if (applying && gateLive.status.endsWith("_IN_PROGRESS")) {
      return {
        code: "GATE_BOOTSTRAP_CLOSED",
        detail: "the install service stack is changing. Check A11 again once it settles",
      };
    }
    const loaded = await releases().full(release_sha256, index_chain);
    if ("code" in loaded) return loaded;
    const zip = loaded.release.text.files.find((f) => f.name === GATE_ZIP_FILE);
    if (zip === undefined || zip.sha256 !== gateLive.params.GateZipSha256) {
      return {
        code: "GATE_OP_UNAVAILABLE",
        detail: "before the first signature the install service deploys only the release whose gate zip it runs",
      };
    }
    return loaded;
  }

  async function chartOf(l: Loaded): Promise<ReturnType<typeof chartFilesOf> | null> {
    const tgz = l.release.text.chart.tgz_sha256;
    try {
      const o = await s3.getObject(config.releaseBucket, `sha256/${tgz}`, { maxBytes: MAX_CHART_BYTES });
      return chartFilesOf(new Uint8Array(o.body), tgz);
    } catch {
      return null;
    }
  }

  async function bootstrapRender(sha: string, l: Loaded): Promise<RenderOutcome> {
    const image = await installImageIssue(l);
    if (image !== null) return { ok: false, ...image };
    const chart = await chartOf(l);
    if (chart === null)
      return { ok: false, code: "GATE_RELEASE_UNSIGNED", detail: "the release's chart archive could not be read" };
    const env = await gateValueEnv(null, l, sha, "setup");
    if ("code" in env) return { ok: false, ...env };
    return renderRelease({
      chart,
      env,
      cluster_arn: config.clusterArn,
      release_sha256: sha,
      delivery: "setup",
      keeper_values: [],
    });
  }

  const kubeHead = { store: bucket.gate, invoke: handsInvoke };

  async function withBootstrapLease<T>(
    run: (until: number | null) => Promise<T>,
    releaseAfter?: (result: T) => Promise<boolean>,
  ): Promise<T | { ok: false; refusals: readonly GateIssue[] }> {
    let lease: Awaited<ReturnType<typeof takeBootstrapLease>>;
    try {
      lease = await takeBootstrapLease(bucket.gate, now);
    } catch {
      return {
        ok: false,
        refusals: [
          { code: "GATE_DEPLOY_WINDOW_BUSY", detail: "the install service could not reserve the bootstrap window" },
        ],
      };
    }
    if (lease.release === null) {
      return {
        ok: false,
        refusals: [
          {
            code: "GATE_DEPLOY_WINDOW_BUSY",
            detail: bootstrapApplyWait(lease.until),
          },
        ],
      };
    }
    let finished = releaseAfter === undefined;
    try {
      const result = await run(lease.until);
      // An accepted close can still be settling. Keep the lease if the closed value is not yet visible.
      if (releaseAfter !== undefined) finished = await releaseAfter(result);
      return result;
    } finally {
      if (finished) await lease.release().catch(() => undefined);
    }
  }

  async function bootstrapKubePlan(r: {
    release_sha256: string;
    index_chain: readonly string[];
  }): Promise<GateResponse> {
    const l = await bootstrapRelease(r.release_sha256, r.index_chain);
    if ("code" in l) return issueAnswer("kube.plan", l);
    // The hands reach the cluster by the record the bell writes after genesis; before it, this is its writer.
    reports.clusterRecord?.(
      await writeClusterRecord({
        eks: eksClient(opts),
        s3,
        bucket: config.releaseBucket,
        clusterArn: config.clusterArn,
      }),
    );
    const rendered = await bootstrapRender(r.release_sha256, l);
    if (!rendered.ok) return refused("kube.plan", rendered.code, rendered.detail);
    const p = await headKubePlan(kubeHead, rendered.render);
    if (!p.ok) return { ok: false, op: "kube.plan", refusals: p.refusals.slice(0, 64).map((x) => ({ ...x })) };
    const record = (value: unknown): Readonly<Record<string, unknown>> =>
      value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
    const strings = (value: unknown): Readonly<Record<string, string>> | null => {
      const fields = Object.entries(record(value));
      return fields.length > 0 && fields.every(([, item]) => typeof item === "string")
        ? (Object.fromEntries(fields) as Record<string, string>)
        : null;
    };
    return {
      ok: true,
      op: "kube.plan",
      kube_plan_sha256: p.kube_plan_sha256,
      release_sha256: p.plan.release_sha256,
      values_sha256: p.plan.values_sha256,
      cluster_arn: p.plan.cluster_arn,
      delivery: p.plan.delivery,
      objects: p.plan.objects.slice(0, 512).map((o) => {
        const row = { kind: o.kind, namespace: o.namespace, name: o.name, action: o.action };
        if (o.live_uid === undefined) return row;
        const desired = rendered.render.objects.find((object) => {
          const metadata = record(object.metadata);
          return object.kind === o.kind && metadata.name === o.name && (metadata.namespace ?? null) === o.namespace;
        });
        const metadata = record(desired?.metadata);
        const annotations = o.kind === "Namespace" ? strings(metadata.annotations) : null;
        const labels =
          o.kind === "ServiceAccount" && o.name === "default" && desired?.automountServiceAccountToken === false
            ? strings(metadata.labels)
            : null;
        return {
          ...row,
          live_uid: o.live_uid,
          changed_paths: o.changed_paths,
          ...(annotations === null
            ? {}
            : {
                annotations_sha256: createHash("sha256").update(canonicalJson(annotations)).digest("hex"),
              }),
          ...(labels === null
            ? {}
            : {
                fields_sha256: createHash("sha256")
                  .update(
                    canonicalJson({
                      automountServiceAccountToken: false,
                      labels,
                    }),
                  )
                  .digest("hex"),
              }),
        };
      }),
    };
  }

  function bootstrapApplyWait(until: number | null): string {
    return until === null
      ? "Wait 26 minutes for the previous apply to finish before running warden setup"
      : `Wait until ${new Date(until).toISOString()} for the previous apply to finish before running warden setup`;
  }

  async function bootstrapKubeApply(
    plan_sha256: string,
    phase: "union" | "narrow",
    stillPreGenesis: () => Promise<boolean>,
    resumeOnly?: true,
  ): Promise<GateResponse> {
    let executorMayBeRunning = false;
    const out = await withBootstrapLease(
      (until) =>
        applyBootstrapChart(
          plan_sha256,
          phase,
          stillPreGenesis,
          () => {
            executorMayBeRunning = true;
            return bootstrapApplyWait(until);
          },
          resumeOnly,
        ),
      async () => !executorMayBeRunning,
    );
    return "op" in out ? out : { ...out, op: "kube.apply", refusals: [...out.refusals] };
  }

  async function applyBootstrapChart(
    plan_sha256: string,
    phase: "union" | "narrow",
    stillPreGenesis: () => Promise<boolean>,
    holdLease: () => string,
    resumeOnly?: true,
  ): Promise<GateResponse> {
    // The plan names its release; the window and the release are judged again here, as for a stack's apply.
    let release_sha256: string | null = null;
    try {
      const bytes = SHA256_HEX.test(plan_sha256) ? await bucket.gate.get(kubePlanKey(plan_sha256)) : null;
      const v =
        bytes === null
          ? null
          : (JSON.parse(new TextDecoder().decode(bytes)) as { plan?: { release_sha256?: unknown } });
      release_sha256 = typeof v?.plan?.release_sha256 === "string" ? v.plan.release_sha256 : null;
    } catch {
      release_sha256 = null;
    }
    if (release_sha256 === null) return refused("kube.apply", "GATE_PLAN_STALE", "no kube plan by that hash");
    const sha = release_sha256;
    const l = await bootstrapRelease(sha, [], true);
    if ("code" in l) return issueAnswer("kube.apply", l);
    if (phase === "narrow") {
      const installOwned = usesInstallImage(l.release.text);
      const rollouts = installOwned ? (["console", "egress", "lane"] as const) : (["console", "egress"] as const);
      const stopping = (code: GateCode, detail: string): GateResponse => ({
        ok: false,
        op: "kube.apply",
        refusals: [{ code, detail }],
        progress: { acknowledged: 0 },
      });
      for (const what of rollouts) {
        const rollout = consoleRolloutOf(
          await handsInvoke(JSON.stringify({ op: "read", what, ...(installOwned ? { release_sha256: sha } : {}) }))
            .then((text) => JSON.parse(text) as unknown)
            .catch(() => null),
          what,
        );
        if (rollout.state === "stalled") {
          return stopping(
            "GATE_KUBE_ROLLOUT_STALLED",
            `the ${what} rollout stalled: ${rollout.detail}. The images policy still admits both releases. Read the cause: kubectl -n wardensec describe deployment wardensec-${what}, and kubectl -n wardensec get events --sort-by=.lastTimestamp`,
          );
        }
        if (rollout.state === "absent" && installOwned) {
          return stopping(
            "GATE_KUBE_DRIFT",
            `the live pods differ from the release: wardensec-${what}: the Deployment is not in the namespace. The images policy still admits both releases`,
          );
        }
        if (rollout.state === "pending") {
          return stopping(
            "GATE_KUBE_ROLLOUT_PENDING",
            `the ${what} rollout is not finished: ${rollout.detail}. The images policy still admits both releases`,
          );
        }
      }
    }
    const out = await headKubeApply(
      {
        replan: async () => {
          const again = await bootstrapRender(sha, l);
          if (!again.ok) return { ok: false, refusals: [{ code: again.code, detail: again.detail }], fenced: [] };
          return headKubePlan(kubeHead, again.render);
        },
        beforeInvoke: () => bootstrapIssue(stillPreGenesis),
        invoke: handsInvoke,
        unions: bucketUnionRecords(bucket.gate),
        controllers: keepControllers,
      },
      { plan_sha256, phase, ...(resumeOnly ? { resume_only: true } : {}) },
    );
    if (!out.ok) {
      if (out.applied === null) return refused("kube.apply", "GATE_DEPLOY_WINDOW_BUSY", holdLease());
      return {
        ok: false,
        op: "kube.apply",
        refusals: out.refusals.slice(0, 64),
        progress: out.progress,
      };
    }
    return {
      ok: true,
      op: "kube.apply",
      kube_plan_sha256: out.kube_plan_sha256,
      phase,
      applied: out.progress.acknowledged,
      progress: out.progress,
      controllers: out.controllers,
    };
  }

  async function withWriter(
    op: "reconcile" | "rollback" | "plan" | "apply" | "readback" | "sweep",
    run: () => Promise<GateResponse>,
  ): Promise<GateResponse> {
    let lease = await takeWriterLease(bucket.gate, now);
    if (op === "sweep" && lease.release === null) {
      // Retry only acquisition. A refusal from the sweep itself can follow a partial revert and must stand.
      const deadline = now() + SWEEP_WRITER_WAIT_MS;
      let budget = SWEEP_WRITER_WAIT_MS;
      while (lease.release === null) {
        const delay = 5_000 + (random(1)[0] ?? 0) * 10;
        if (delay > budget || now() + delay > deadline || timeLeftMs() <= delay + SWEEP_SPARE_MS) break;
        await clock.sleep(delay);
        budget -= delay;
        const held = await (await maintenance()).frozenWindow("sweepRetry");
        if (held === "frozen" || held === "ambiguous") return deployWindowBusy(op, held);
        if (now() > deadline || timeLeftMs() <= SWEEP_SPARE_MS) break;
        lease = await takeWriterLease(bucket.gate, now);
      }
    }
    const queued: GateResponse = {
      ok: true,
      op: "reconcile",
      seq: null,
      notices: [
        {
          code: "GATE_BELL_QUEUED",
          detail: "Waiting for the install service's current write before the next scheduled run.",
        },
      ],
    };
    let waited = false;
    if (op === "reconcile") {
      // The holder may have folded the ledger before this ring's record: one ring waits and runs after it.
      let behind: number | null = null;
      let budget = BELL_WRITER_WAIT_MS;
      while (lease.release === null) {
        if (lease.k !== behind && !(await waitForWriter(bucket.gate, lease.k, now))) return queued;
        behind = lease.k;
        const delay = 5_000 + (random(1)[0] ?? 0) * 10;
        if (delay > budget || timeLeftMs() < delay + RUN_BUDGET_MS) return queued;
        await clock.sleep(delay);
        budget -= delay;
        waited = true;
        lease = await takeWriterLease(bucket.gate, now);
      }
    }
    if (lease.release === null)
      return refused(op, "GATE_DEPLOY_WINDOW_BUSY", "Waiting for the install service's current write to finish.");
    try {
      if (waited) {
        // The holder may have installed a new gate or left the deployment journal held since this ring was admitted.
        if (await replaced()) return queued;
        const held = await (await maintenance()).frozenWindow("sweepRetry");
        if (held === "frozen" || held === "ambiguous") return deployWindowBusy(op, held);
      }
      return await run();
    } finally {
      await lease.release();
    }
  }

  return {
    reconcile: () => withWriter("reconcile", () => bell()),
    defendPlan,
    rollback: (sha, phase) => withWriter("rollback", () => rollback(sha, phase)),
    plan: (request) => withWriter("plan", () => plan(request)),
    apply: (hash) => withWriter("apply", () => apply(hash)),
    async deploy(request) {
      if (await subscriptionRefused(request.approval_sha256))
        return refused("deploy", "GATE_SNS_SUBSCRIPTION_DECLINED", SUBSCRIPTION_DECLINED_WORDS);
      const state = await foldLedger();
      const hold = installationHold(state);
      if (hold) return refused("deploy", hold.code, hold.detail);
      const intent = readDeploymentIntent(request.intent);
      if (
        intent === null ||
        (intent.target.kind === "member-instances"
          ? intent.region !== region
          : !applierStackScope(intent.target, intent.region, region)) ||
        intent.account !== account ||
        intent.install_id !== config.installId
      ) {
        return refused(
          "deploy",
          "GATE_REQUEST_INVALID",
          "The independent applier does not accept this deployment target.",
        );
      }
      const prior = await refusedRecord(bucket.gate, request.approval_sha256);
      if (prior?.refusal && prior.authority !== "applier" && prior.refusal !== "GATE_CHANGE_SET_FAILED")
        return refused("deploy", prior.refusal, `The install service recorded this refusal (${prior.refusal}).`);
      const outcomeAnswer = async (
        read: Awaited<ReturnType<typeof readDeploymentEvidence>>,
      ): Promise<GateResponse | null> => {
        const { status: outcome, evidence } = read;
        if (evidence !== null) {
          const approval = request.approval_sha256;
          const rows = await publishJournalRows(
            [
              {
                source: "direct-deploy",
                rows: [{ record_sha256: approval, outcome: "applied" }],
              },
            ],
            () => Promise.resolve(evidence),
          );
          if (rows[0]?.outcome !== "applied") return null;
          if ("closed" in read && read.closed)
            return {
              ok: true,
              op: "deploy",
              detail: "This change was applied by an earlier attempt. The approval is closed to further sends.",
            };
          return outcome === "already-current"
            ? { ok: true, op: "deploy", state: "already-current" }
            : { ok: true, op: "deploy" };
        }
        if ("negative" in read && read.negative) {
          const issue = mappedDeploymentRefusal(
            read.negative,
            intent.target.name,
            request.channel_openings !== undefined,
            read.refusalReason,
          );
          return refused("deploy", issue.code, issue.detail);
        }
        if ("legacy" in read && read.legacy) {
          const issue = legacyDeploymentRefusal;
          return refused("deploy", issue.code, issue.detail);
        }
        return null;
      };
      const pending = () =>
        refused(
          "deploy",
          "GATE_EXECUTE_PENDING",
          `Could not verify deployment of ${intent.target.name} now. Run the same deployment command again.`,
        );
      const checked = await readDeploymentEvidence(request.approval_sha256, intent);
      const previous = await outcomeAnswer(checked);
      if (previous !== null) return previous;
      if (!checked.submissionOpen || prior?.outcome === "refused") return pending();
      const held = await heldReturn(state);
      if (held?.approval === request.approval_sha256) return refused("deploy", held.issue.code, held.issue.detail);
      const input = reads.get(state);
      const adoption = input === undefined ? null : signedReleaseDeployment(state, input);
      if (intent.target.name === STACK_NAMES.edge) {
        if (!input) return pending();
        if (adoption?.approvalSha256 === request.approval_sha256) {
          const review = await loadDeploymentReview(bucket.release, adoption.releaseSha256, adoption.commitment).catch(
            () => null,
          );
          if (!review || edgeCutover(review.intents)) return pending();
        }
      }
      const signIn = await prepareSignedSignIn(state, intent, request).catch(signInUnread("deploy"));
      if (signIn !== null) return refused("deploy", signIn.code, signIn.detail);
      if (intent.target.name === STACK_NAMES.gate && adoption?.approvalSha256 === request.approval_sha256) {
        const handover = await heldAtHandover(request.approval_sha256);
        if (handover === "moved") return pending();
        if (handover !== null) return refused("deploy", handover.issue.code, handover.issue.detail);
      }
      const raw = await invokeApplier({ ...request });
      if (raw === throttleAnswer) return refused("deploy", throttleIssue.code, throttleIssue.detail);
      const observed = await readDeploymentEvidence(request.approval_sha256, intent);
      const verified = await outcomeAnswer(observed);
      if (verified !== null) return verified;
      if (raw === null) return pending();
      let result: { ok?: unknown; code?: unknown; detail?: unknown };
      try {
        result = JSON.parse(raw) as typeof result;
        if (result === null) return pending();
      } catch {
        return pending();
      }
      const code = typeof result.code === "string" && /^APPLIER_[A-Z_]{1,48}$/.test(result.code) ? result.code : null;
      if (code === "APPLIER_CFN_OUTCOME_UNKNOWN") {
        const operation =
          result.detail === "CreateChangeSet" ||
          result.detail === "ExecuteChangeSet" ||
          result.detail === "UpdateStackInstances"
            ? result.detail
            : "operation";
        return refused(
          "deploy",
          "GATE_OP_UNAVAILABLE",
          `CFN_OUTCOME_UNKNOWN: CloudFormation ${operation} acceptance is unknown. The saved request was retained.`,
        );
      }
      if (!observed.submissionOpen && observed.status === "pending") return pending();
      if (
        appliedReply(raw) ||
        result.code === "APPLIER_BUSY" ||
        result.code === "APPLIER_ATTEMPT_UNSETTLED" ||
        result.code === "APPLIER_EVIDENCE_UNREAD" ||
        result.code === "APPLIER_PAGER_ROUTE_UNREAD" ||
        result.code === "APPLIER_REPLAY"
      )
        return pending();
      const detail = applierDeploymentDetail(code, result.detail);
      return refused(
        "deploy",
        "GATE_OP_UNAVAILABLE",
        detail ?? code ?? "The independent applier's answer could not be read.",
      );
    },
    discard,
    sweep: () => withWriter("sweep", sweep),
    adoption,
    runtime,
    bootstrapPlan,
    bootstrapApply,
    bootstrapSweep,
    bootstrapKubePlan,
    bootstrapKubeApply,
    kubeAdmission,
    ring,
    sweepRing,
    frozenWindow,
    previewDefend,
    readback: (request) =>
      "check" in request
        ? checkReadback(request).catch(() =>
            refused("readback", "GATE_PARAM_NOT_READ", "The install service could not read the Defend prerequisites."),
          )
        : withWriter("readback", () => readback(request)),
  };
}

/** The template's parameter defaults, as CloudFormation would pass each (planParams' rule). */
function defaultsOf(template: Json): ReadonlyMap<string, string | null> {
  const out = new Map<string, string | null>();
  const p = (template as { Parameters?: Record<string, { Default?: unknown }> } | null)?.Parameters;
  if (p === null || typeof p !== "object") return out;
  for (const [name, spec] of Object.entries(p)) {
    const d = spec?.Default;
    out.set(name, typeof d === "string" ? d : typeof d === "number" || typeof d === "boolean" ? String(d) : null);
  }
  return out;
}

/** The codes a refused answer starts with, for the handler's one line. */
export function firstCode(answer: GateResponse): GateCode | SweepCloseCode | "ok" {
  if (answer.ok) return answer.op === "sweep" && answer.issues.length > 0 ? (answer.issues[0]?.code ?? "ok") : "ok";
  return answer.refusals[0]?.code ?? "GATE_FOLD_DEGRADED";
}
