import { createHash, randomBytes } from "node:crypto";
import {
  createReadStream,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { z } from "zod";
import { canon } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { SETUP_CODE } from "../authority/kernel/genesis.js";
import { a17Readback } from "../authority/kernel/genesiscarry.js";
import { readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import { entitlementsOf } from "../authority/kernel/licstate.js";
import { DEFEND_CONFIRM_COMMAND, DEFEND_UNDO_COMMAND } from "../cli/defend-confirm.js";
import type { AdministratorGroupsRead } from "../cli/footprint-view.js";
import { JOURNAL_HOST_VAR } from "../cli/mode.js";
import { writeStop } from "../cli/stop-format.js";
import { commandLines, terminalWidth, wrapLines } from "../cli/terminal.js";
import { ADMIN_TREE_WORDS, DOOR_WORDS, REFRESH_WORDS, UPGRADE_BUNDLE_RETRY } from "../cli/words.js";
import { draftAuthority, signLink } from "../console/authority/draft.js";
import { EKS_READER_WORDS } from "../console/words/status.js";
import { UNINSTALL_WORDS } from "../console/words/uninstall.js";
import { targetArns } from "../defend/who-can-change.js";
import type { AdoptionProof } from "../gate/adoption-proof.js";
import { FACT_PARAMETERS, GateResponse, RUNTIME_GATE_PARAMS } from "../gate/api.js";
import { verifyStocked } from "../gate/release-load.js";
import {
  type ApprovedNetwork,
  administratorNetworkFacts,
  networkCapacity,
  packApprovedNetwork,
} from "../install/approved-network.js";
import { inRegion, isIamEntityAbsent } from "../install/aws.js";
import { AWS_RETRY, AwsCallError, type AwsCaller, runtimeAwsCaller, type SdkLoader } from "../install/aws-call.js";
import { CAPABILITIES_FILE, capabilityManifestAt } from "../install/bundle.js";
import { CloudFormationOutcomeUnknown } from "../install/cfn-reconciliation.js";
import { controllerDenyOnly } from "../install/checks/r09-cluster.js";
import { type ReadOnlyAws, readOnlyAws } from "../install/checks/types.js";
import { OPERATOR_ROLE_DEFAULTS, type RowDeps, readExecutedStack, readStack } from "../install/context.js";
import {
  APPLIER_STACK,
  BOUNDARIES_STACK,
  INSTALL_ROWS,
  isPinnedS3Version,
  RELEASE_STACK,
  releaseObjectUrl,
  SIGN_IN_STACK,
  SILENCE_COUNTS_FROM,
  STACK_NAMES,
  stackUuidOf,
} from "../install/contract.js";
import {
  type DefendArchivePin,
  type DefendPlanRequest,
  fenceWriterEnvironmentIssue,
  omittedProtectionWords,
  readDefendPlanRequest,
} from "../install/defend-plan-request.js";
import { WindowDiagnostic, windowDeployRoleName } from "../install/deploy-window.js";
import {
  callerWindowPort,
  SetupWindowSessionEnded,
  WindowCleanupError,
  withSetupWindowSession,
} from "../install/deploy-window-caller.js";
import { type DeploymentIntent, deploymentTemplateLocation } from "../install/deployment-intent.js";
import { deploymentReviewKey, deploymentReviewPrefix, readDeploymentReview } from "../install/deployment-review.js";
import { startingStateSha256 } from "../install/deployment-state.js";
import { PUBLIC_RESOLVERS, publicDns } from "../install/dns.js";
import type { EcsReadiness } from "../install/ecs-ready.js";
import { footprintSizeOf } from "../install/footprint-size.js";
import { KubeClientError, type KubeObject, type KubeRef } from "../install/kube/client.js";
import type { ControllersRead } from "../install/kube/controllers.js";
import type { ClusterAccess, ClusterApiReader } from "../install/kube/prerequisites.js";
import { clusterOfArn, KubeTokenError } from "../install/kube/token.js";
import type { WorkloadsReader } from "../install/kube/workloads.js";
import { approvedMemberScope } from "../install/member-deployment-scope.js";
import { REGIONAL_AUDIT_CAUSES } from "../install/regional-audit.js";
import { WALK_STACK_PROOFS } from "../install/setup-walk-proof.js";
import type { SigningEvidence } from "../install/signing-evidence.js";
import { VENDOR_CONTACT } from "../install/vendor-contact.js";
import { closeCredentialDigest } from "../install/window-close-authority.js";
import { serialAdmissionVersion } from "../install/window-journal-caller.js";
import { bootLicense, checkSetupLicenseText, licenseAccountLine, readLicenseFile } from "../license/boot.js";
import { openSetupLicense, setupLicenseKey } from "../license/setup-carry.js";
import { consoleTargetPrefix, verifiedConsoleTargetPrefix } from "../model/console-target.js";
import { EKS_READER_PLAN_MAX_BYTES } from "../model/eks-reader-fields.js";
import { EksReaderProofs } from "../model/eks-reader-proof.js";
import { ExitCode, isStopCode, STOP_CLASSES } from "../model/exit.js";
import { consoleHostnameFor, HOSTNAME_PATTERN, signingHostnameFor } from "../model/hostnames.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { type JsonValue, Region, type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { SETUP_KEYS_LOST } from "../model/recovery-words.js";
import { ulid } from "../model/ulid.js";
import { refuseDebugVariables } from "../obs/env-guard.js";
import { chartArchiveName, chartFilesOf } from "../release/blob.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import { canonicalJson, canonTemplate, type Json, parseTemplateStrict } from "../release/canon.js";
import { latestBaseUpdateCommand, quoteCommandArgument, releaseCommand, shortCommand } from "../release/command.js";
import { installImageRepositoryUri, usesInstallImage } from "../release/image-source.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import type { VerifiedRelease } from "../release/verify.js";
import { snapshotPin } from "../runtime/ecs-snapshot.js";
import { installHosting } from "../verifier/inputs.js";
import {
  type A02Values,
  a02Blocker,
  a02DeployRoleSuffix,
  a02PendingClosure,
  a02Plan,
  applierHostingDiffers,
  assumeSetupInstaller,
  type BaseUpdateDeps,
  type BootstrapPort,
  type BootstrapSource,
  baseChangeLines,
  baseUpdateLines,
  bootstrapChangeSetReceipts,
  bootstrapProposalObserved,
  drawInstallId,
  type EcsA02Answers,
  ecsA02Ready,
  eksPassRoleEvidence,
  freshSignedBucketCheck,
  initialDeploymentPlan,
  initialStackParameters,
  issueBootstrapStackOps,
  listStackSummaries,
  nodeAccessClient,
  offerProtectedIndex,
  type Published,
  publishDeploymentRelease,
  readA02Values,
  readApplierConcurrency,
  readBootstrapBlocker,
  readBootstrapRow,
  readFoundationTargets,
  readInstallerTrust,
  recordedBootstrapCreates,
  recordedBootstrapProposal,
  runBaseUpdate,
  runEcsA02,
  serialSetupGrant,
  sharedDetails,
  standingShellLines,
  walkA02,
} from "./a02.js";
import {
  a03Gap,
  a03Indexes,
  a03Plan,
  type ReleaseDirPort,
  readStockRow,
  readStoredIndex,
  type StoredIndex,
  walkA03,
} from "./a03.js";
import {
  type A06cDeps,
  a06cChangeLines,
  a06cLines,
  a06cRecoveryPlan,
  type InitialGateDeployment,
  readStack as readBootstrapStack,
  readGateHubRow,
  runA06c,
} from "./a06c.js";
import {
  a11AppliedLines,
  a11PlanLines,
  a11RefusalLines,
  bootstrapHeldAfterGenesis,
  bootstrapStackFailure,
  CLOSED_LINES,
  type CloseDeps,
  type CloseRow,
  chartReleaseBefore,
  closeBootstrap,
  closeBootstrapLines,
  closeChangeLines,
  closeDueLines,
  runA11,
  setupBootstrapState,
} from "./a11.js";
import {
  a17DecisionLines,
  a17Walk,
  DEFEND_STACK_OWED,
  defendDecided,
  defendStackOwed,
  deployAssumerSnapshot,
  launcherRoots,
  ledgerUnread,
  NO_GENESIS,
  READBACK_OWED,
  readbackOwed,
  setupA17Reads,
  setupA17Writes,
  verifiedKeyset,
} from "./a17-walk.js";
import type { Act, ActId } from "./act.js";
import { PREFLIGHT_ROW } from "./act.js";
import { ACT, recordEntry } from "./act-record.js";
import { type ActTransport, a06cRecoveryOps, transportForAct } from "./acts/a18.js";
import { addressReader, keptZoneStop } from "./address.js";
import { recordAdoption } from "./adopted.js";
import {
  type AdoptionWait,
  adoptionNext,
  adoptionRefusal,
  adoptionWait,
  type ReleaseName,
  upgradeNext,
  upgradeRefusal,
} from "./adoption.js";
import {
  type AlertInputExtra,
  alertWindowReader,
  checkWalkCompletedAlerts,
  goAlertCheckpoint,
  observeEarlyRegionalPager,
  observeGoAfterActAlert,
  regionAwsOpts,
  runStandaloneActWithAlerts,
} from "./alert-readback.js";
import {
  type AlertRouteCache,
  alertRoutesReadback,
  type SetupAlertAnswers,
  upgradeAddressStop,
} from "./alert-routes.js";
import { alpha2Stop, installUnread } from "./alpha2.js";
import {
  ANSWER_QUESTIONS,
  type AnswerKey,
  Answers,
  type AnswersRead,
  AnswersV2,
  ASKED_KEYS,
  answerLines,
  answersDraft,
  answersPath,
  CONFIRMED_KEYS,
  DISCOVERED_KEYS,
  eksOnlyRefusal,
  eksTypedAnswersRefused,
  expertChoices,
  flagFor,
  HOSTING_ANSWERS_VERSION,
  joinSetAnswers,
  needsExpert,
  nodeGroupOf,
  normalizeAnswer,
  ownerEmailOf,
  readAnswers,
  setAnswer,
  WATCH_SCOPE_ANSWER,
  WATCH_SCOPE_CHOICES,
  WatchScope,
  writeAnswers,
  zoneLengthIssue,
} from "./answers.js";
import { checkApprovalFlags, WATCH_APPROVAL_CHANGE } from "./approve.js";
import { approvedEksNetwork } from "./approved-network.js";
import { makeApprovedReadGuard, recordedSources } from "./approved-reads.js";
import {
  deploymentArtifacts,
  type HeldDeployment,
  pruneDeploymentArtifacts,
  retainedDeploymentArtifacts,
} from "./artifact-retention.js";
import {
  auditOptOutOf,
  auditOptOutProblem,
  executeRegionalAudit,
  REGIONAL_AUDIT_TEMPLATE,
  type RegionalAuditIntent,
  regionalAuditIntent,
} from "./audit-regions.js";
import { isScopedInstaller, type SetupAws, setupAws } from "./aws.js";
import { awsFailureLines } from "./aws-failure-words.js";
import { closingScreenLines, finalCard, PAIRING_FALLBACK, renderCard } from "./card.js";
import type { BoundCatalogue } from "./catalogue.js";
import { bindReleaseTemplates, defaultCataloguePath, loadCatalogue } from "./catalogue.js";
import { changeRowEvidence } from "./change-row-evidence.js";
import type { ChangeRow } from "./changeset.js";
import { approvedChartConfigNames } from "./chart-config-names.js";
import { REMOVED_INSTALL, removedInstall } from "./cleanup-receipt.js";
import { closingLines } from "./closing.js";
import {
  isPlannedSigned,
  isSignedKeyFor,
  isTransientAwsFailure,
  type ReleaseSource,
  type ReleaseTrust,
  releaseZipKey,
  SIGNED_CODE_PARAMETERS,
  SIGNED_FILES,
  type SignedCode,
  signedCodeFor,
  signedPrefix,
  signReleaseZip,
  stockedReader,
} from "./code-signing.js";
import {
  answerRecoveryLines,
  controllerNewPlanLine,
  DEPLOYMENT_ANSWERS_NEXT,
  deploymentSetup,
  doContinuationLine,
  eksAccessHint,
  goHint,
  goLine,
  hostAnswerPath,
  missingAnswerLinesFor,
  releaseOf,
  setupHint,
  withSourceProfile,
} from "./command-lines.js";
import { refuseInCluster } from "./context.js";
import {
  approvedControllerDigest,
  type ControllerAccount,
  type ControllerIdentity,
  controllerAccount,
  controllerEvidence,
  controllerIdentityDigest,
  readControllerIdentity,
} from "./controller-identity.js";
import { reportCrash } from "./crash.js";

export { reportCrash } from "./crash.js";

import {
  APPROVED_SETUP_SESSION,
  credentialsFor,
  installerSession,
  MFA_STARTED_ENV,
  regionFrom,
  resolveSetupCredentials,
  type SetupSession,
  SOURCE_PROFILE_ENV,
} from "./credentials.js";
import { setupAlertsConfirm, setupDefendConfirm, setupDefendNetwork, setupDefendUndo } from "./defend.js";
import {
  bellOwed,
  CONFIRM_PROMPT,
  DEFEND_STACK,
  type DefendBellAct,
  type DefendBellFacts,
  defendBellFacts,
  defendBellPlan,
  deployAssumerLines,
  deployDefendStacks,
  MEMBER_DEFEND_STACK,
  readBellStack,
  runDefendBell,
} from "./defend-bell.js";
import { CONFIRM_ALERTS, defendOnDoneLines, defendReadback, stagedDefendScope, writeDefendStop } from "./defend-on.js";
import {
  DEFEND_ARCHIVES_NEXT,
  DEFEND_STACKS_CONFIRMED,
  DEFEND_UNCONFIRMED,
  defendEnrollmentNext,
  planRefusals,
  stagedApprovalLines,
  supportsEksDefend,
  withRemedy,
} from "./defend-staged.js";
import { deferredNoticeJournal } from "./deferred-words.js";
import { DEPLOYMENT_LICENCE_FILE, redeemDeployment } from "./deployment.js";
import {
  closedRegions,
  discoverRegionalDeployments,
  includeMemberIntents,
  inUpgradeOrder,
  readEcsEndpointGroupId,
  readPushStagedArn,
  readUpgradeStartingState,
  reviewMatchesBillingScope,
  reviewUpgradeDeployments,
  signedAccountRole,
  upgradeBillingScope,
} from "./deployment-review.js";
import { discoverDeploymentPath } from "./deployment-targets.js";
import {
  CallerIdentity,
  helpCommandOf,
  journalDirOf,
  type Parsed,
  PLACEMENT_COMMANDS,
  PLANNING_COMMANDS,
  parseArgs,
  printable,
  type RefreshGate,
  SETUP_USAGE,
  type SetupDeps,
  type UpgradeGate,
  uninstallOptions,
} from "./dispatch-surface.js";
import { dnsChangeJournal } from "./dns-change-journal.js";
import {
  type DnsHandoffState,
  extractProposedDnsAnswers,
  hasDnsAnswerChange,
  optionalVpcQuotaReader,
  runGoDelegation,
  verifyAnswersDnsBeforeWrite,
} from "./dns-handoff.js";
import { type DoorRoster, doorLines, readDoor, reissueDoor } from "./door.js";
import type { AdministratorDoor } from "./doors.js";
import { ecsReadiness } from "./ecs-readiness.js";
import { ECS_IMAGE_REQUIRED, ecsStockPlan, hasEcsImage } from "./ecs-stock.js";
import { EDGE_USAGE, type EdgeVerb, edgeCommand, edgeDoorAws } from "./edge-door.js";
import { edgeOverrideRefusal } from "./edge-overrides.js";
import { signedEdgeSwitch } from "./edge-switch.js";
import {
  accessReceipts,
  administratorRemovalLine,
  approvesTarget,
  bindBootstrapInstallId,
  bootstrapIdInput,
  checkBootstrapAccess,
  checkEksAccess,
  createEksAccess,
  defendAccessFile,
  defendManifest,
  eksAccessBlockLines,
  eksAccessCommand,
  eksAccessFile,
  eksAccessSha256,
  eksRemovalLines,
  keepEksAccess,
  keptInstallId,
  localEksAccessManifest,
  NamespaceCleanupStopped,
  plannedInstallId,
  previousAccessReview,
  removeEksAccess,
  retainAccessReview,
  reviewedAccess,
  savedEksAccess,
  seededConsoleGroups,
  seededController,
  seededDefend,
  seedIdentities,
  updateEksAccess,
} from "./eks-access.js";
import { embeddedConsoleHealthy, embeddedNodesRegistered } from "./eks-network-rollout.js";
import { captureNodeEntry, eksReaderGrant, nodeEntryPlan, removeNodeEntry } from "./eks-reader.js";
import { readEksReaderPlan, WATCH_INSIDE_EKS, WATCH_INSIDE_EKS_MANUAL } from "./eks-reader-plan.js";
import {
  applyReaderAccess,
  readerAccessCommand,
  readerAccessReview,
  readerRemovalCommand,
  recordedReaderProof,
  removeReaderAccess,
  reviewedReaderReceipts,
} from "./eks-reader-receipt.js";
import { embersAws } from "./embers/door.js";
import { embersActivationRefusal, embersEntry } from "./embers/index.js";
import {
  askGoApproval,
  canAskSetupAnswers,
  commitSetupWords,
  licenceEntryLines,
  readWhoamiAnswers,
  recordPlanningRelease,
  recordSavedLicensePath,
  resolveCarriedLicence,
  saveSetupWordsOrRefuse,
  setupWordsFileName,
  setupWordsSavedLines,
  withSetupWordsRefusal,
  wordsAtTerminal,
} from "./entry.js";
import {
  type ActOutcome,
  applyThroughGate,
  awaitGateStack,
  awaitGateStackGone,
  type ExecuteDeps,
  executeAct,
  failedCreateLines,
  failedInitialStackLines,
  gateActLines,
  type Prepared,
  type PrepareInput,
  preparePlan,
  stillRunningLines,
} from "./execute.js";
import { pairFirstSignature } from "./first-signature.js";
import { liveEcsEgressCidr, setupAfterUninstall, setupFootprint } from "./footprint.js";
import { eksFoundingSnapshot, issueFoundingDraft } from "./founding-draft.js";
import {
  acceptSignedDefend,
  type GateClient,
  type GateInvoke,
  type HeadKubePlanView,
  type Ledger,
  type LocalStackOps,
  planCard,
  readDefendPreview,
  readGateStatus,
  readImagesPolicy,
  readLedger,
  safeStackFailureReason,
} from "./gate-client.js";
import {
  approvedGateNodeRole,
  carriesRuntimeSource,
  gateReceiptVerifier,
  parameterHashes,
  RUNTIME_SOURCE_RECEIPT,
  requireRuntimeSource,
  runtimeSourceToCarry,
} from "./gate-receipts.js";
import { readGateZipPin, settledTransitionStack } from "./gate-transition.js";
import {
  drawSetupCode,
  GENESIS_COMMITMENT,
  GENESIS_PARAMETER,
  NO_COMMITMENT,
  readGenesisBytes,
  readGenesisSha256,
  readPositionZero,
  readRetainedPositionZero,
  setupCodeLines,
  showFoundingReceipt,
} from "./genesis.js";
import { watcherZoneInventory } from "./global-watcher-zones.js";
import {
  administratorPlanLines,
  approvalAdvice,
  approvalQuestion,
  buildWholePlan,
  CLOSE,
  type EarlyFindingRead,
  type EarlyMailState,
  ECS_CLOSE,
  earlySecurityCount,
  GO_RESUME_EXIT,
  type GoPort,
  goStart,
  installEstimateMinutes,
  outputOf,
  type PlanAct,
  performedDrift,
  r9OpenLine,
  runGo,
  setupTimes,
  showGoPlan,
  signerZipOf,
  stackDrift,
  typedFor,
  type WholePlan,
  wholePlanSha256,
} from "./go.js";
import {
  bindingRefusal,
  type GoBindings,
  readGoBindings,
  readRecordedBindings,
  verifyBindingParameters,
  verifyGoZones,
} from "./go-bindings.js";
import { A02_GATE_OUTPUTS, ecsA02Commits, LIVE_COMMITS, performedCommits } from "./go-commits.js";
import {
  APPROVAL_LIFETIME_MS,
  APPROVED_GO_INPUTS,
  approvalExpired,
  cleanGoLog,
  collectStepErrors,
  expiredPlanLine,
  GO_RUN_ENV,
  goExpiryDiagnostic,
  goFailureDiagnostics,
  goFailureIssue,
  goInputsFile,
  goLog,
  goProgress,
  goRecordedDeadlines,
  goRecordedWork,
  goRuntimeScreenDetail,
  goSessionIssue,
  goSessionReceipt,
  goSessionStage,
  goSessionStop,
  goSettling,
  goStepFailureExit,
  localGoApprovalStop,
  parseGoSessionReceipt,
  privateGoValues,
  readApprovedGoInputs,
  readGoFile,
  readGoJournal,
  recordedWorkLines,
  refuseGoApproval,
  rememberGoWindow,
  unresolvedWindow,
  validGoRunId,
  wholeApproval,
  windowSettlingLines,
  writeGoPlan,
} from "./go-output.js";
import { approvesSharedWindow } from "./go-plan.js";
import { readGoPlanFacts } from "./go-plan-reads.js";
import { setupCheckpointTimes } from "./go-summary.js";
import { SetupHeldSession } from "./held-session.js";
import {
  DEFAULT_HOSTING,
  ECS_STEP_WARNING,
  EcsAnswers,
  ecsAnswerReadback,
  ecsAnswersFirst,
  ecsNotHereLines,
  ecsNotOfferedLine,
  Hosting,
  HostingAnswers,
  heldHosting,
  hostingPath,
  parseEcsAnswersDraft,
  releaseOffersEks,
} from "./hosting.js";
import { catalogueFor, ecsWalkAnswers, type HostingKind, offeredOn } from "./hosting-view.js";
import {
  actPromptLines,
  actPromptQuestion,
  CHANGE_SET_AGAIN,
  CHANGE_SET_QUESTION,
  confirmFirstPasskey,
  handoffLines,
  handoffReason,
  localActNote,
  newProgress,
  noTerminalLines,
  performedWalkPrompt,
  readChangeSetConfirmation,
  readLocalChoice,
  readWalkChoice,
  type SetupPrompt,
  trackStackOperation,
  type WalkProgress,
  walkApproval,
} from "./interactive.js";
import {
  JOURNAL_NDJSON,
  type Journal,
  type JournalIo,
  type JournalLine,
  JournalRefusal,
  journalBrokenLines,
  journalOutcome,
  nodeJournalIo,
  openJournal,
} from "./journal.js";
import {
  bootstrapNamespaceAnnotations,
  DefaultAccountReview,
  type DefaultServiceAccountPlan,
  planDefaultServiceAccount,
  setupChartDifference,
  setupChartNewborns,
  setupChartObjects,
} from "./kube-apply.js";
import { readServedVersions } from "./kube-versions.js";
import { APPLIER_QUOTA_UNREAD, APPLIER_RESERVED_SLOTS, readApplierReservation } from "./lambda-quota.js";
import { launcherTrustLines } from "./launcher-trust.js";
import { readInstallLogSettings } from "./log-key-upgrade.js";
import {
  type MemberDeploymentInventory,
  memberArtifactKeys,
  readMemberDeploymentInventory,
  reviewMemberDeployments,
} from "./member-deployment.js";
import {
  administratorNetworkCreateRequest,
  administratorNetworkSurvivors,
  createAdministratorNetwork,
  EmbeddedGroups,
  eksNetworkAdministrator,
  NetworkStackServiceRole,
  networkPeerReferences,
  originalNetworkReview,
  readAdministratorNetwork,
  readNetworkScope,
  removeAdministratorNetwork,
  sameNetworkScope,
  verifiedNetworkReceipt,
} from "./network/administrator.js";
import { confirmAdministratorPaths, embeddedDnsAddresses } from "./network/reach.js";
import { type NodeForecastData, nodeForecastLines } from "./node-forecast.js";
import {
  ADMIN_MFA_PATH,
  iamUserPeopleRoleProblem,
  isIamUser,
  OPERATOR_ROLE_NAMES,
  readApprovedPeopleTrust,
  resolveOperatorRoles,
} from "./operator-roles.js";
import { operatorSetsNotice } from "./operator-sets-notice.js";
import { adminDoor } from "./org/admin-door.js";
import { orgAws, orgReadAws } from "./org/door.js";
import { handoffEntry } from "./org/handoff-entry.js";
import {
  ECS_WATCH_SCOPE,
  orgArgs,
  orgEntry,
  readHubPlacement,
  type SetupPlacement,
  scopeHostingRefusal,
  setupHubPlacement,
} from "./org/org-entry.js";
import { setupPairingMailbox } from "./pairing-aws.js";
import { approvalCommandLines, isPerformedAct, performedDoLine, performedPlanSha256 } from "./performed.js";
import { type GateReview, HELD_PLAN, type JournalParameter, journalParameters } from "./plan.js";
import {
  planSettingChanges,
  planSettings,
  planSettingsFile,
  readPlanSettings,
  templateNoEcho,
} from "./plan-settings.js";
import { sameAsRecorded, signInReadback } from "./pod-identity.js";
import {
  approvalPreflight,
  type DeniedSourceRead,
  defendConcurrencyNote,
  deniedSourceReadRows,
  ECS_NETWORK_CIDR,
  observeSourceReads,
  oneWayChanges,
  type PreflightFacts,
  type PreflightScreen,
  preflightBeforeInstallEffects,
  preflightBlockLines,
  preflightDnsOpts,
  preflightLines,
  preflightNetworkOwnership,
  preflightPodIdentityAgent,
  preflightResult,
  preflightScreen,
  readDefendSubnetProblem,
  readLambdaQuota,
  readParentZone,
  readPreflight,
} from "./preflight.js";
import { formatEntryRefusals, iamUserEntryRefusals, mfaDeviceProblemFromEnv } from "./preflight-entry.js";
import { PULL_LIMIT } from "./pull-preflight-words.js";
import { LEDGER_READ_REMEDY, ledgerUnreadWhy, writeReaderConfig } from "./reader.js";
import { recoverLines } from "./recover.js";
import { recoverInstallerWindow } from "./recover-window.js";
import { runRefresh } from "./refresh.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import {
  formatRegionalAuditLines,
  type RegionalAuditOutcome,
  readCompletedAuditRegions,
  reconcileApprovedRegionalAudit,
  recordCompletedAuditRegion,
  regionalError,
} from "./regional-audit-run.js";
import {
  adoptedImageIndex,
  isReleaseAct,
  launcherReleaseOf,
  publishInstructionLines,
  type ReleaseLocation,
  type ReleaseUnread,
  readControllers,
  readReleaseAt,
  readReleaseFileSha256,
  readReleaseRow,
  readReleaseVersions,
  recordRelease,
  type StockedRelease,
} from "./release.js";
import {
  hubArchiveStore,
  hubDeploymentArchives,
  protectedReleaseCodePort,
  type ReleaseCodePort,
  releaseCodePort,
  verifiedDeploymentArchive,
} from "./release-code.js";
import {
  discoverAnswers,
  discoverSetupDns,
  ebsDefaultKeyReader,
  enabledRegionsReader,
  type Resolution,
  readEdgeIds,
  resolveSources,
  setupClusters,
  unreadLine,
} from "./resolve.js";
import { lambdaCodeSha256, type SignedVerifierAt, type SignerToSign } from "./resolve-defend.js";
import { type RowsUnavailable, SETUP_BUNDLE_REMEDY, setupBundleDir, setupRowRunner } from "./rows.js";
import { readRuntimeInventory, runtimeAdditions } from "./runtime-inventory.js";
import {
  prepareRuntimeProof,
  proveRuntimeInputs,
  type RuntimeSource,
  runtimeInventoryRefusal,
  runtimeSource,
} from "./runtime-proof.js";
import { refuseRuntimeReview, reviewRuntimeInputs } from "./runtime-review.js";
import { instanceTagsReader, wardenGroupsReader } from "./s3-path.js";
import {
  classifyExpiry,
  coversApprovedSession,
  formatDuration,
  freshInstallerWindowSeconds,
  headroom,
  refreshCommand,
} from "./session.js";
import { APPROVED_ROUND_TRIP, actStepBudget, classifySource, earlyRenewalMs, planSession } from "./session-budget.js";
import { freshAwsSession, GO_RENEW_EXIT, OWN_SESSION_MFA_HINT, principalOf, setupCheckpoint } from "./session-renew.js";
import {
  type CodeWindow,
  drawnCommitment,
  drawPendingWords,
  heldToHub,
  hubClosingFacts,
  hubCommitment,
  journalLandedCode,
  setupCodeShutLines,
  setupCodeWindow,
} from "./setup-code.js";
import {
  approvedBaseline,
  baselineFile,
  baselineSha256,
  captureSharedBaseline,
  foundingBaseline,
  reviewBaseline,
  SharedSessionUnavailable,
  type SharedSettingsBaseline,
  type SharedTarget,
} from "./shared-baseline.js";
import { observeShared, SHARED_READS, sharedTargets } from "./shared-observations.js";
import {
  answersDelegationStop,
  ClusterAccessUnavailable,
  changedBaselineStop,
  sharedReadStop,
} from "./shared-read-stop.js";
import { retainedSigningEvidence, type SigningCustody } from "./signing-evidence.js";
import type { ParameterSource } from "./sources.js";
import { type Described, describeOneStack } from "./stack-reads.js";
import { actionNames, EKS_READER_ACTIONS } from "./step-actions.js";
import { isStockedFile, putAt, stockIndexOffer } from "./stock.js";
import {
  creationDifferences,
  resourceDifferences,
  templateParameterDefaults,
  templateResources,
} from "./template-intent.js";
import { frontDoorRemoval, installedRecords, type UninstallEntryDeps, uninstallEntry } from "./uninstall-entry.js";
import { previewThroughGate, type UpdateView } from "./update-declaration.js";
import {
  type MoveIo,
  moveRefusalLines,
  offerDeploymentIndex,
  type ProtectedUpgrade,
  runMove,
  type UpgradeStatus,
  upgradeStackDrift,
  upgradeWaitLines,
  verifySignedDeployment,
} from "./upgrade.js";
import { aliasStopLine, applierUnsettled, applierUpdateFirst, statusHold } from "./upgrade-holds.js";
import {
  confirmGateRollout,
  formatAliasObserveStop,
  formatGateWaitStop,
  formatObserveFailure,
  formatRollbackPending,
  makeLiveAliasVerifier,
  observeAliasProof,
  observeGateStatus,
  observeReadback,
  observeValue,
  type RepairTarget,
  repairableStack,
  waitForUpgradeStack,
} from "./upgrade-observe.js";
import {
  type AdoptedReleases,
  applierBehind,
  applierBehindNow,
  ecsApplierMigrationNeeded,
  readReviewPresent,
  reviewLine,
} from "./upgrade-protected-reads.js";
import { recoverBootstrapWindow } from "./window-closure.js";
import {
  clearStaleWindow,
  judgeWindow,
  RECOVER_WINDOW_ACTIONS,
  serialWindowForDiagnostic,
  WINDOW_STATUS_ACTIONS,
  windowCommandDoor,
} from "./window-status.js";

export { aliasStopLine, baseUpdateFirst } from "./upgrade-holds.js";

import { lastChangePutBack, readUnseenRollbacks } from "./put-back.js";
import { type ActResult, type Survey, surveyActs, type VerifyVerdict } from "./verify.js";
import {
  type ActLine,
  actWarnings,
  callerWarning,
  indented,
  installPrices,
  journalSkip,
  journalUnskip,
  missingTyped,
  parameterProvenance,
  parametersFor,
  planLines,
  readStackStates,
  type StackState,
  skippedActs,
  sourcesFor,
  stepsDone,
  trailSelfWatchNote,
  typedRefusal,
  unreadBlocking,
  unreadRefusal,
  type Walk,
  walkOf,
  walkStep,
} from "./walk.js";
import {
  approvedStackReads,
  checkWalkStack,
  commitWalkStack,
  stackOperation,
  type WalkStackProof,
} from "./walk-proof.js";
import { stuckRollbackLines } from "./watch.js";
import { ORG_UPGRADE_REFUSAL, resumeScopeRefusal, UPGRADE_SCOPE_UNREAD, upgradeScope } from "./watch-scope.js";

export type { RefreshGate, SetupDeps, UpgradeGate } from "./dispatch-surface.js";
export { printable, SETUP_COMMANDS, SETUP_USAGE } from "./dispatch-surface.js";

// Refuses inside a cluster before touching a credential; never stores the operator's session.

import { expiryWords, isSession, recordedExpiryWarning, sessionCard, whoamiSession } from "./session-card.js";
import { reportApprovedStop, reportOperationStop, type SetupStop } from "./stop-screen.js";
import { bootstrapCloseBudget, defendActivationWait, estimateRunDuration, setupWorkMs } from "./time-estimate.js";
import { planUpgradeHub, type UpgradeHub } from "./upgrade-hub.js";

const operationStopOutput = (deps: SetupDeps, parsed: Parsed, region: string, account: string) => {
  const dir = journalDirOf(parsed, deps.env);
  return {
    region,
    account,
    dir,
    hostDir: deps.env[JOURNAL_HOST_VAR] || dir,
    files: deps.files ?? nodeJournalIo(),
    write: deps.stderr,
    scrub: (text: string) => cleanGoLog(text, [], new Set()),
  };
};

function setupColumns(deps: SetupDeps): number {
  return terminalWidth(deps.stdoutIsTTY === true ? deps.stdoutColumns?.() : undefined);
}

interface Ground {
  session: SetupSession;
  arn: string;
  account: string;
  // Where Warden runs: eks, or ecs only after an explicit --hosting ecs. The catalogue is the walk for it.
  hosting: HostingKind;
  answers: Answers;
  orgId: string;
  orgIdentityId: string;
  catalogue: BoundCatalogue;
  journal: Journal;
  journalDir: string;
  aws: ReturnType<typeof setupAws>;
  sourceReads: () => readonly DeniedSourceRead[];
  observeReadOnly: (reader: ReadOnlyAws) => ReadOnlyAws;
  observeCaller: (reader: AwsCaller) => AwsCaller;
  sourceDenialReported?: boolean;
  /** Failed reads that no step waits for. Setup lists them, and they never stop a run. */
  extraReads?: readonly DeniedSourceRead[];
  approvedPreflight?: PreflightScreen;
  approvedAccess?: EksAccess | null;
  preparedAddress?: { bucket: string; key: string; version: string };
  approvedNetwork?: WholePlan["embedded_network"] | null;
  approvedBootstrapValues?: Extract<A02Values, { ok: true }>;
  capabilitiesSha256: string | null;
  // So R3 reads the same bytes this command hashed.
  capabilitiesFile: string;
  // The launcher-verified release, in the base stack's bucket.
  release: ReleaseLocation | ReleaseUnread;
  // The commitment typed on this command line, held against the hub's.
  typedCommitment?: string;
  defendLicensed?: boolean;
  typedParameters?: Readonly<Record<string, string>>;
}

function releaseAtOf(g: Ground): ReleaseLocation | null {
  return "unread" in g.release ? null : g.release;
}

/** The verified install identity of the approved scope, for an execute marker, independent of template parameters. */
export function scopedInstallId(g: Ground, deps: SetupDeps): string | undefined {
  return releaseAtOf(g)?.installId ?? keptInstallId(g.journalDir, deps.files) ?? deps.approvedReaderInstallId;
}

function stockedOf(g: Ground, deps: SetupDeps): { at: ReleaseLocation; release: StockedRelease } | { unread: string } {
  if ("unread" in g.release) return { unread: g.release.unread };
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) return { unread: "this run carries no verified release directory to hold the release bucket to" };
  return { at: g.release, release: dir.release.verified };
}

function releaseResolution(g: Ground): { bucket: string; release: string } | { unread: string } {
  return "unread" in g.release
    ? { unread: g.release.unread }
    : { bucket: g.release.bucket, release: g.release.release };
}

// R0, A01's verifier: the launcher-verified release, then its stock; journaled by release.txt hash.
function rowsRelease(g: Ground, deps: SetupDeps): { read: () => Promise<ActResult> } {
  return {
    read: async () => {
      const now = new Date(deps.now?.() ?? Date.now());
      const launcher = launcherReleaseOf(deps.releaseDir?.() ?? null);
      const r = await readReleaseRow({ aws: g.aws, at: g.release, launcher, now });
      recordRelease(g.journal, launcher, r, now);
      return r;
    },
  };
}

function noReleaseLines(g: Ground, act: Act): string[] {
  const why = "unread" in g.release ? g.release.unread.trim() : "";
  return [
    `${act.title} submits a template from your release bucket, and there is none to read yet${why === "" ? "." : `: ${why}.`}`,
    "Nothing was submitted.",
  ];
}

function templateUrlOf(g: Ground, templateSha256: string): string | null {
  const at = releaseAtOf(g);
  return at === null ? null : releaseObjectUrl({ bucket: at.bucket, region: g.session.region, sha256: templateSha256 });
}

/** The verified template's parameter defaults: what CloudFormation uses for a value the plan leaves out. */
function defaultsOf(deps: SetupDeps, template: { file: string; sha256: string }): Readonly<Record<string, string>> {
  const release = deps.releaseDir?.()?.release;
  const bytes = release?.read(template.file);
  // Unread bytes name no default, so any value the plan did not state is a difference.
  if (!bytes || sha256Hex(bytes) !== template.sha256) return {};
  return templateParameterDefaults(bytes);
}

function signedTemplateOf(deps: SetupDeps, template: { file: string; sha256: string }): (() => Uint8Array) | undefined {
  const release = deps.releaseDir?.()?.release;
  const listed = release?.verified.text.files.find((file) => file.name === template.file);
  if (release === undefined || listed === undefined || !isStockedFile(release.verified, listed.name)) return undefined;
  return () => {
    const bytes = release.read(listed.name);
    if (
      !bytes ||
      bytes.length !== listed.bytes ||
      sha256Hex(bytes) !== listed.sha256 ||
      listed.sha256 !== template.sha256
    )
      throw new Error("Unread signed template");
    return bytes;
  };
}

function templateScope(g: Ground, act: Act) {
  return { region: act.stack?.region ?? g.session.region, account: g.account, partition: partitionOf(g.arn) };
}

// Only the current session's bootstrap door can list. Never borrow the administrator's session for an installer.
function readBootstrapResources(g: Ground, deps: SetupDeps, region: string, stackId: string) {
  if (isScopedInstaller(g.arn)) return Promise.resolve(null);
  const port = deps.bootstrap?.({
    region,
    account: g.account,
    partition: partitionOf(g.arn),
    credentials: credentialsFor(g.session),
  });
  return port ? listStackSummaries(port.aws, stackId) : Promise.resolve(null);
}

function creationOf(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  template: { file: string; sha256: string },
  parameters: Readonly<Record<string, string>>,
): (() => ReturnType<typeof templateResources>) | undefined {
  const read = signedTemplateOf(deps, template);
  return read && (() => templateResources(read(), parameters, templateScope(g, act)));
}

const RUNTIME_PENDING = new Set<string>(RUNTIME_GATE_PARAMS);
const RUNTIME_PLACEHOLDERS = Object.fromEntries(RUNTIME_GATE_PARAMS.map((name) => [name, `<${name}>`]));
const additionRows = (resources: ReturnType<typeof templateResources>): ChangeRow[] =>
  resources.map(({ logicalId, type }) => ({ logicalId, resourceType: type, action: "Add", replacement: "" }));

type GroundResult = { ok: true; ground: Ground } | { ok: false; code: number };

function installationReads(g: Ground, deps: SetupDeps) {
  return g.observeReadOnly(
    readOnlyAws({
      region: g.session.region,
      credentials: credentialsFor(g.session),
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    }),
  );
}

async function actValues(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  extra: Readonly<Record<string, string>>,
  // May sign the verifier zip: `do` and the walk, never `show`.
  sign = false,
  approvedEcsZones?: readonly [string, string],
  approval?: NonNullable<Parsed["go"]>,
  resolverAws?: ReadOnlyAws,
): Promise<{
  parameters: Record<string, string>;
  provenance: string[];
  resolution: Resolution;
  missingTyped: readonly string[];
  unreadBlocking: ReturnType<typeof unreadBlocking>;
  /**
   * A10's signer values are planned from the zip digest, so the plan hash never waits for signing. After approval,
   * `settle` finds or makes the signing, holds it to the plan, and answers the real values. Null when nothing to sign.
   */
  settle: (() => Promise<Settled>) | null;
}> {
  let toSign: SignerToSign | null = null;
  const controller = extra.ControllerServiceAccount;
  const stackInputs = act.id === "A08" ? typedFor(g.catalogue, act.id, extra) : extra;
  const drawn = drawnCommitment(g.journal);
  const stocked = stockedOf(g, deps);
  const versions = "unread" in stocked ? null : await readReleaseVersions(g.aws, stocked.at, stocked.release);
  const zipSha256 = (zip: "wardensec-verifier.zip" | "wardensec-signer.zip") =>
    "unread" in stocked
      ? Promise.resolve({ unread: stocked.unread })
      : readReleaseFileSha256(g.aws, stocked.at, stocked.release, zip);
  const wanted = sourcesFor(g.catalogue, act);
  // The planned-signer placeholder is never recorded: replaying it would skip the resolver that schedules signing.
  const recorded =
    g.approvedPreflight !== undefined && approval?.stackPlan !== undefined
      ? recordedSources(approval.stackPlan, g.catalogue.parameters.get(act.id) ?? [], isPlannedSigned)
      : new Map<ParameterSource, string>();
  const approvedGuard = g.approvedPreflight === undefined ? undefined : makeApprovedReadGuard();
  const resolverDoor = resolverAws ?? installationReads(g, deps);
  const fresh = await resolveSources(
    {
      aws: approvedGuard ? observeSourceReads(g.aws, approvedGuard.hook).readOnly(resolverDoor) : resolverDoor,
      answers: g.answers,
      hosting: g.hosting,
      account: g.account,
      region: g.session.region,
      partition: partitionOf(g.arn),
      typed: stackInputs,
      ...(approvedEcsZones === undefined ? {} : { approvedEcsZones }),
      setupOrganizationId: g.orgId,
      ...(approvedGuard ? { approvedGuard } : {}),
      ...(drawn === undefined ? {} : { drawn }),
      release: releaseResolution(g),
      ...releaseCodeOf(g, deps, act, stackInputs, approval),
      positionZero: (bucket) => readPositionZero(g.aws, bucket, g.account),
      address: addressReader({
        ...addressScope(g, deps),
        ...(controller === undefined ? {} : { controllerServiceAccount: controller }),
      }),
      instanceTags: instanceTagsReader(g.aws),
      wardenGroups: wardenGroupsReader(g.aws),
      ebsDefaultKey: ebsDefaultKeyReader(g.aws),
      enabledRegions: enabledRegionsReader(g.aws),
      globalWatcherZones: () => watcherZoneInventory(g, stackInputs),
      servedVersions: () => readServedVersions(g.aws),
      defend: {
        verifierSha256: () => zipSha256("wardensec-verifier.zip"),
        genesisSha256: (bucket) => readGenesisSha256(g.aws, bucket, g.account),
        signedVerifier: (at) => signedZip(g, deps, at, sign, "wardensec-verifier.zip", "A17"),
        signerSha256: () => zipSha256("wardensec-signer.zip"),
        signerPlanned: (planned) => {
          toSign = planned;
        },
      },
    },
    new Set([...wanted].filter((name) => !recorded.has(name))),
  );
  const resolution: Resolution = {
    ...fresh,
    values: new Map([...fresh.values, ...recorded]),
    provenance: new Map([
      ...fresh.provenance,
      ...[...recorded.keys()].map((name): [ParameterSource, string] => [name, "recorded at approval"]),
    ]),
  };
  return {
    parameters: parametersFor({
      catalogue: g.catalogue,
      act,
      answers: g.answers,
      capabilitiesSha256: g.capabilitiesSha256,
      versions,
      resolution,
      extra: stackInputs,
    }),
    provenance: parameterProvenance(g.catalogue, act, { extra: stackInputs, resolution }),
    resolution,
    missingTyped: missingTyped(g.catalogue, act, stackInputs),
    unreadBlocking: unreadBlocking(g.catalogue, act, stackInputs, resolution),
    settle: toSign === null ? null : () => settleSigner(g, deps, toSign as SignerToSign),
  };
}

type Settled =
  | { ok: true; values: Readonly<Record<string, string>>; lines: readonly string[] }
  | { ok: false; lines: readonly string[]; retry?: true };

// After approval: the signed zip, found or made and held to the plan, as src/setup/code-signing.ts accepts it
// (release verified, source digest as listed, output under the planned prefix, hashed as stored).
async function settleSigner(g: Ground, deps: SetupDeps, toSign: SignerToSign): Promise<Settled> {
  const FILE = "wardensec-signer.zip";
  const refuse = (why: string, retry?: true): Settled => ({
    ok: false,
    lines: [`The signer archive could not be settled: ${why}. No change set was submitted.`],
    ...(retry === undefined ? {} : { retry }),
  });
  let found: Awaited<ReturnType<typeof signedZip>>;
  try {
    found = await signedZip(g, deps, toSign.at, true, FILE, "A10");
  } catch (error) {
    if (!(error instanceof AwsCallError)) throw error;
    return refuse(
      `${error.service}:${error.action} failed with ${error.code}`,
      isTransientAwsFailure(error) ? true : undefined,
    );
  }
  if ("unread" in found) return refuse(found.unread, found.retryable === true ? true : undefined);
  if (!isSignedKeyFor(found.key, FILE, toSign.at.releaseSha256) || !/^[0-9a-f]{64}$/.test(found.sha256))
    return refuse(
      `the signed signer zip is not under ${toSign.at.signedBucket}/${signedPrefix(FILE, toSign.at.releaseSha256)}, where the plan says it is`,
    );
  const codeSha256 = lambdaCodeSha256(found.sha256);
  if (found.key === toSign.at.carriedKey && toSign.carriedSha256 !== "" && toSign.carriedSha256 !== codeSha256)
    return refuse(
      `stack ${STACK_NAMES.edge} carries SignerCodeSha256 ${toSign.carriedSha256}, and the zip it carries hashes to ${codeSha256} now: one of them was changed outside Warden, so this step is refused until you find which`,
    );
  const how =
    found.earlier === true || found.key === toSign.at.carriedKey
      ? "reused the signing already made for that digest"
      : "signed it now";
  const names = SIGNED_CODE_PARAMETERS[FILE];
  if (found.protected !== undefined) {
    const { output } = found.protected.evidence;
    return {
      ok: true,
      values: { [names.key]: output.key, [names.sha256]: codeSha256, SignerCodeVersion: output.version },
      lines: [`A10 recorded the AWS Signer output for wardensec-signer in the protected store.`],
    };
  }
  return {
    ok: true,
    values: { [names.key]: found.key, [names.sha256]: codeSha256 },
    lines: [`A10: ${how}: ${names.key} ${toSign.at.signedBucket}/${found.key}, ${names.sha256} ${codeSha256}.`],
  };
}

async function signedZip(
  g: Ground,
  deps: SetupDeps,
  at: SignedVerifierAt,
  sign: boolean,
  zip: "wardensec-verifier.zip" | "wardensec-signer.zip" | "wardensec-fence-writer.zip",
  actId: "A17" | "A17b" | "A10",
): Promise<SignedCode | { unread: string; retryable?: boolean }> {
  if (
    sign &&
    deps.signingCustody !== undefined &&
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"]
  ) {
    const installId = releaseAtOf(g)?.installId;
    const custody =
      installId === undefined
        ? null
        : deps.signingCustody({
            account: g.account,
            region: g.session.region,
            installId,
          });
    if (custody === null)
      return { unread: `${actId} requires the approved administrator setup session to record signing evidence.` };
    return signZipNow(g, deps, at, zip, deps.walkApproved && actId === "A10" ? { ...custody, walk: "A10" } : custody);
  }
  const found = await signedCodeFor(
    { aws: g.aws, owner: g.account },
    { ...at, file: zip },
    await releaseSourceOf(g, deps, at, zip),
    sign ? () => signZipNow(g, deps, at, zip) : null,
  );
  return (
    found ?? {
      unread: `the ${zip === "wardensec-signer.zip" ? "signer" : zip === "wardensec-fence-writer.zip" ? "fence-writer" : "verifier"} zip is signed with this account's own signing profile when the step runs. Resume setup with \`${setupHint(deps)}\`. Showing the step summary signs nothing`,
    }
  );
}

async function releaseSourceOf(
  g: Ground,
  deps: SetupDeps,
  at: SignedVerifierAt,
  zip: "wardensec-verifier.zip" | "wardensec-signer.zip" | "wardensec-fence-writer.zip",
): Promise<ReleaseSource | { unread: string; retryable?: boolean }> {
  const stocked = stockedOf(g, deps);
  if ("unread" in stocked) return stocked;
  const file = await readReleaseFileSha256(g.aws, stocked.at, stocked.release, zip);
  if ("unread" in file) return file;
  if (file.sha256 !== at.releaseSha256) return { unread: `the digest bound for ${zip} is not this release's` };
  return { bucket: stocked.at.bucket, key: releaseZipKey(stocked.at.release, zip), version: file.versionId };
}

async function signZipNow(
  g: Ground,
  deps: SetupDeps,
  at: SignedVerifierAt,
  zip: "wardensec-verifier.zip" | "wardensec-signer.zip" | "wardensec-fence-writer.zip",
  custody?: SigningCustody,
  adopted?: ReleaseName,
): Promise<SignedCode | { unread: string; retryable?: boolean }> {
  const stocked = stockedOf(g, deps);
  if ("unread" in stocked) return stocked;
  const releaseAt = stocked.at;
  const file = await readReleaseFileSha256(g.aws, releaseAt, stocked.release, zip);
  if ("unread" in file) return file;
  if (file.sha256 !== at.releaseSha256) return { unread: `the digest bound for ${zip} is not this release's` };
  // After an upgrade the setup journal still names the original release. Staged Defend
  // checks the adopted release against the verified launcher before signing either archive.
  const releaseTextSha256 =
    adopted?.release_sha256 ??
    g.journal
      .lines()
      .map((l) => l.release_sha256)
      .filter((h) => h !== undefined)
      .at(-1);
  if (releaseTextSha256 === undefined)
    return { unread: "no verified release is recorded for this install yet, so nothing can be signed" };
  const trust = releaseTrustOfDeps(deps);
  deps.stdout(`Signing ${zip} with this account's own signing profile ${at.profileName}.\n`);
  const signed = await signReleaseZip(
    {
      aws: custody?.aws ?? g.aws,
      owner: g.account,
      trust,
      ...(custody === undefined ? {} : { custody }),
      sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    },
    {
      releaseTextSha256,
      file: zip,
      releaseBucket: releaseAt.bucket,
      release: releaseAt.release,
      sourceVersion: file.versionId,
      releaseSha256: file.sha256,
      profileName: at.profileName,
      signedBucket: at.signedBucket,
    },
  );
  if (!signed.ok) return { unread: signed.why, ...(signed.retryable ? { retryable: true } : {}) };
  return signed.protected === undefined ? signed.signed : { ...signed.signed, protected: signed.protected };
}

type A02Ready = {
  port: BootstrapPort;
  values: Extract<A02Values, { ok: true }>;
  passRole: Awaited<ReturnType<typeof eksPassRoleEvidence>>;
  /** The deploy-role generation the plan and the apply both take from the standing base. */
  generation: "V2" | "legacy";
};

async function networkForApproval(
  deps: SetupDeps,
  g: Ground,
  template: Uint8Array | null,
  values?: ReadonlyMap<ParameterSource, string>,
): Promise<ApprovedNetwork | null> {
  if (g.hosting !== "eks" || !template) return null;
  const capacities = networkCapacity(template);
  if (!capacities) return null;
  const selected =
    values &&
    ["clusterPrivateSubnetIds", "clusterEndpointSubnetIds", "vpcRouteTableIds"].every((key) =>
      values.has(key as ParameterSource),
    )
      ? values
      : (
          await resolveSources(
            {
              aws: installationReads(g, deps),
              answers: g.answers,
              account: g.account,
              region: g.session.region,
              partition: partitionOf(g.arn),
              typed: g.typedParameters,
            },
            new Set<ParameterSource>(["clusterPrivateSubnetIds", "clusterEndpointSubnetIds", "vpcRouteTableIds"]),
          )
        ).values;
  const ids = (key: ParameterSource) => (selected.get(key) ?? "").split(",").filter(Boolean);
  const verified = await approvedEksNetwork(
    g.aws,
    g.answers.cluster,
    g.session.region,
    [...ids("clusterPrivateSubnetIds"), ...ids("clusterEndpointSubnetIds")],
    ids("vpcRouteTableIds"),
    g.defendLicensed === true || !g.typedParameters?.EndpointSubnetIds,
  );
  const packed = packApprovedNetwork(verified, g.account, g.session.region, capacities);
  if (!packed.ok) throw new Error(packed.detail);
  return verified;
}

// A02's values, read with setup's door and the bootstrap tree's door. Nothing writes.
async function a02Ready(
  deps: SetupDeps,
  g: Ground,
  installerMfaWindow?: number,
  settling?: (until: number) => void,
): Promise<{ ok: true; ready: A02Ready } | { ok: false; lines: string[] }> {
  const port =
    deps.bootstrap?.({
      region: g.session.region,
      account: g.account,
      partition: partitionOf(g.arn),
      journalDir: g.journalDir,
      credentials: credentialsFor(g.session),
      ...(settling === undefined ? {} : { settling }),
    }) ?? null;
  if (port === null) {
    return {
      ok: false,
      lines: [
        "This build carries no verified release directory for the bootstrap tree, so A02 cannot run here. Nothing was written.",
      ],
    };
  }
  if (g.approvedPreflight && !g.approvedBootstrapValues) {
    return {
      ok: false,
      lines: [
        formatSetupRefusal(
          "GO_APPROVAL",
          "APPROVED",
          `The approved plan has no A02 inputs. Run ${setupHint(deps, "go")} to review the current account.`,
        ),
      ],
    };
  }
  const reads = { ...port, aws: g.observeCaller(port.aws) };
  const calculated =
    g.approvedBootstrapValues === undefined
      ? await prepareA02Values(deps, g, reads, installerMfaWindow)
      : { ok: true as const, values: g.approvedBootstrapValues };
  if (!calculated.ok) return calculated;
  const { values } = calculated;
  // A stack A02 cannot continue from stops `show`, `do` and the walk alike.
  const blocked = await a02Blocker(reads, deps.foundationWalk?.approvalSha);
  if (blocked !== null)
    return { ok: false, lines: [`A02 cannot run (${blocked.code}): ${blocked.detail}.`, ...blocked.next] };
  const suffix = await a02DeployRoleSuffix(reads);
  if (!suffix.ok) return suffix;
  const pass = await eksPassRoleEvidence(reads.aws, values.principalArn, g.account, g.session.auth, suffix.suffix);
  if (pass.state === "denied") return { ok: false, lines: [`A02 cannot run: ${pass.detail}`] };
  return {
    ok: true,
    ready: { port, values, passRole: pass, generation: suffix.suffix === "V2" ? "V2" : "legacy" },
  };
}

async function prepareA02Values(
  deps: SetupDeps,
  g: Ground,
  port: BootstrapPort,
  installerMfaWindow: number | undefined,
): Promise<{ ok: true; values: Extract<A02Values, { ok: true }> } | { ok: false; lines: string[] }> {
  let approvedNetwork: ApprovedNetwork | null;
  try {
    approvedNetwork = await networkForApproval(deps, g, port.release.read("wardensec-base-deploy.yaml"));
  } catch (e) {
    return { ok: false, lines: [e instanceof Error ? e.message : "The selected EKS network could not be verified."] };
  }
  const values = await readA02Values({
    ...(approvedNetwork ? { approvedNetwork } : {}),
    defendLicensed: g.defendLicensed,
    ...(g.typedParameters ? { typed: g.typedParameters } : {}),
    aws: g.aws,
    privateSubnets: async () =>
      (
        await resolveSources(
          {
            aws: installationReads(g, deps),
            answers: g.answers,
            account: g.account,
            region: g.session.region,
            partition: partitionOf(g.arn),
          },
          new Set(["clusterPrivateSubnetIds"] as const),
        )
      ).values.get("clusterPrivateSubnetIds") ?? null,
    answers: g.answers,
    region: g.session.region,
    callerArn: g.arn,
    orgId: g.orgId,
    ...(installerMfaWindow === undefined ? {} : { installerMfaWindow }),
  });
  if (!values.ok) return { ok: false, lines: [`A02 cannot start: ${values.unread}. Nothing was written.`] };
  if (port.release.verified.manifest.files[`${APPLIER_STACK}.zip`] !== undefined) {
    const reservation = await readApplierReservation(port.aws);
    if (reservation === null) return { ok: false, lines: [APPLIER_QUOTA_UNREAD] };
    values.applierReservation = reservation;
  }
  if (g.hosting === "eks" && releaseOffersEks(deps.releaseDir?.()?.release)) {
    const network = networkReceiptFor(deps, g);
    if (!network || values.gate.PrivateSubnetIds?.split(",").some((id) => !network.subnets.includes(id))) {
      return {
        ok: false,
        lines: [
          formatSetupRefusal(
            "EKS_NETWORK_UNVERIFIED",
            "CONTINGENT",
            `Run ${eksAccessHint(deps)} to verify the approved private subnets.`,
          ),
        ],
      };
    }
    values.gate.AdministratorAlbSecurityGroupId = network.groups.AlbSecurityGroupId;
    values.gate.AdministratorConsoleSecurityGroupId = network.groups.ConsoleSecurityGroupId;
    values.gate.AdministratorChecksSecurityGroupId = network.groups.ChecksSecurityGroupId;
    values.gate.AdministratorHandsSecurityGroupId = network.groups.HandsSecurityGroupId;
    values.gate.AdministratorNodeSecurityGroupId = network.groups.NodeSecurityGroupId;
  }
  if (
    g.hosting === "eks" &&
    deps.eksAccessReader === undefined &&
    port.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
  )
    return {
      ok: false,
      lines: [`The Kubernetes access reader is unavailable. Run ${setupHint(deps, "go")} from the installer again.`],
    };
  if (g.hosting === "eks" && deps.eksAccessReader) {
    const access = await eksAccessOf(deps, g);
    if (access) {
      const receipts = accessReceipts(g.journalDir, access.cluster.arn, access.sha256, deps.files);
      const ids = seedIdentities(access.manifest, receipts);
      if (ids !== null) values.gate.BootstrapObjectUIDs = ids;
    }
  }
  return { ok: true, values };
}

/** Publish the local installer's release only after bootstrap or a verified upgrade. */
function recordInstallerRelease(
  deps: SetupDeps,
  dir: string,
  release: string,
  source: "upgrade" | { installId: string },
): void {
  const upgraded = source === "upgrade";
  if (!upgraded) bindBootstrapInstallId(dir, source.installId, deps.files);
  const file = join(dir, "installer-release");
  if (deps.files !== undefined) {
    if (upgraded || !deps.files.exists(file)) deps.files.write(file, `${release}\n`);
    return;
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stage = mkdtempSync(join(dir, ".installer-release-"));
  const staged = join(stage, "release");
  try {
    writeFileSync(staged, `${release}\n`, { mode: 0o600 });
    if (upgraded) renameSync(staged, file);
    else linkSync(staged, file);
  } catch (error) {
    if (upgraded || (error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

/** The approved go's resume line, which A02's refusals name after the administrator's remedy. */
const a02Resume = (go?: Parsed["go"]): { resume?: string } => (go?.resume === undefined ? {} : { resume: go.resume });

const CallerIdentityOut = z.object({ Account: z.string(), Arn: z.string() });

/** The verified setup approval's grant for this session, built the same way for EKS and ECS (a02.ts serialSetupGrant). */
function a02SerialGrant(
  deps: SetupDeps,
  g: Ground,
  go?: Parsed["go"],
): import("./a02.js").SerialSetupGrant | undefined {
  const session = credentialsFor(g.session);
  const expires = g.session.expiresAt?.getTime();
  return serialSetupGrant({
    ...(deps.foundationWalk === undefined ? {} : { walk: deps.foundationWalk }),
    ...(session === undefined || session === null ? {} : { credentials: session }),
    ...(expires === undefined ? {} : { sessionExpires: expires }),
    ...(go?.bootstrapDeadline === undefined ? {} : { approvalExpires: go.bootstrapDeadline }),
    account: g.account,
    arn: g.arn,
    source: () =>
      deps.bootstrapSource?.({ region: g.session.region, account: g.account, partition: partitionOf(g.arn) }),
  });
}

// Each change set executed only on `ask`'s answer.
async function a02Run(
  deps: SetupDeps,
  g: Ground,
  ready: A02Ready,
  ask: (question: string) => Promise<string>,
  say: (lines: readonly string[]) => void,
  go?: Parsed["go"],
): ReturnType<typeof walkA02> {
  if (g.hosting === "eks" && deps.eksAccessReader) {
    const access = await eksAccessOf(deps, g);
    const receipts = access && accessReceipts(g.journalDir, access.cluster.arn, access.sha256, deps.files);
    const checked =
      access && receipts
        ? await checkBootstrapAccess(
            access.manifest,
            deps.eksAccessReader(access.cluster),
            receipts,
            ready.values.gate.BootstrapObjectUIDs,
            {
              arn: g.arn,
              approved: g.journal.lines().some(wholeApproval),
              installId: keptInstallId(g.journalDir, deps.files),
              networkInstall: networkReceiptFor(deps, g)?.installId,
            },
          )
        : null;
    if (checked?.state !== "applied") {
      const changed =
        checked?.state === "different" || checked?.state === "missing" ? ` for ${checked.objects.join(", ")}` : "";
      const detail = `The approved BootstrapObjectUIDs could not be verified${changed}. Run ${setupHint(deps, "go")} to review the cluster access objects again.`;
      say([detail]);
      return {
        state: "refused",
        steps: [],
        code: raiseSetupRefusal("BOOTSTRAP_PARAM_MISMATCH", "APPROVED"),
        detail,
      };
    }
  }
  say(["", "A02 reads:", ...ready.values.notes.map((n) => `  ${n}`)]);
  const grant = a02SerialGrant(deps, g, go);
  const serialApproval: import("./a02.js").SerialSetupApproval | undefined = grant && {
    ...grant.approval,
    async verify() {
      return grant.check(await g.aws.call("sts", "GetCallerIdentity", {}, CallerIdentityOut));
    },
  };
  const result = await walkA02({
    heldSession: deps.heldSession,
    dnsChanges: dnsChangeJournal(g.journalDir),
    port: ready.port,
    read: g.aws,
    ...(deps.onDnsHandoff === undefined ? {} : { onDnsHandoff: deps.onDnsHandoff }),
    values: ready.values,
    ...a02Resume(go),
    ...(deps.foundationWalk === undefined ? {} : { walk: deps.foundationWalk }),
    ...(serialApproval === undefined ? {} : { serialApproval }),
    checkPlacement: async () => {
      if (g.answers.watchScope === "this-account") return null;
      const checked = await setupHubPlacement(g.aws, g.account, g.answers.watchScope, g.orgId);
      return checked.ok ? null : checked.lines;
    },
    account: g.account,
    ...(g.session.auth === undefined ? {} : { sessionAuth: g.session.auth }),
    ask,
    ...(deps.recordChanges === undefined ? {} : { recordChanges: deps.recordChanges }),
    say,
    drawBytes: deps.drawBytes ?? ((n) => new Uint8Array(randomBytes(n))),
    ...bootstrapIdInput(g.journalDir, deps.files, deps.foundationWalk?.installId),
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
  });
  if (result.state === "done")
    recordInstallerRelease(deps, g.journalDir, ready.port.release.verified.text.release, result);
  return result;
}

async function a02Step(
  deps: SetupDeps,
  g: Ground,
  ready: A02Ready,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
): Promise<boolean> {
  // Read again only after A02 finished, so a refusal before any question is never re-run without end.
  const out = await a02Run(deps, g, ready, (q) => prompt.ask(q), say);
  return out.state === "done";
}

// Position 0 of the hub's authority bucket.
function ledgerNow(g: Ground): Promise<Ledger> {
  const installId = releaseAtOf(g)?.installId;
  return installId === undefined
    ? readLedger(g.aws, g.account, (bucket) => readPositionZero(g.aws, bucket, g.account))
    : readLedger(g.aws, g.account, (bucket) => readRetainedPositionZero(g.aws, bucket, g.account), installId);
}

async function bootstrapLedger(g: Ground, installId: string): Promise<Ledger> {
  const base = await describeOneStack(g.aws, STACK_NAMES.base, true).catch(() => null);
  if (
    !base?.StackId?.startsWith(`arn:aws:cloudformation:${g.session.region}:${g.account}:stack/${STACK_NAMES.base}/`) ||
    base.Parameters?.filter(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === installId,
    ).length !== 1
  )
    return { unread: "the administrator base did not confirm the install identity" };
  return readLedger(g.aws, g.account, (bucket) => readRetainedPositionZero(g.aws, bucket, g.account), installId);
}

/** Whether position 0 exists; null when the ledger was not read. */
async function genesisLanded(g: Ground): Promise<boolean | null> {
  const at = await ledgerNow(g);
  return typeof at === "object" ? null : at !== "pre_genesis";
}

/** After genesis a door applies with the administrator's session, so only on the fold's adopted release. */
async function doorReleaseRefusal(g: Ground, deps: SetupDeps, act: string): Promise<readonly string[] | null> {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) return [`${act}: this build carries no verified release directory. Nothing was written.`];
  const adopted = (await foldedAdopted(g, deps).catch(() => null))?.release_sha256 ?? null;
  const running = dir.release.verified;
  if (adopted !== null && adopted === running.release_sha256) return null;
  return [
    adopted === null
      ? `${act}: the environment's adopted release could not be read, so nothing is applied through the administrator's own session. Nothing was written.`
      : `${act}: this launcher runs release ${printable(running.text.release)}, which is not the release the environment adopted. The administrator's own session applies only the adopted release; another moves by release adoption. Nothing was written.`,
  ];
}

/** Null when unread or degraded. */
async function foldedAdopted(g: Ground, deps: SetupDeps, fold?: FoldRead): Promise<ReleaseName | null> {
  const folded = await (fold ?? foldOf(g, deps));
  const adopted = "state" in folded ? folded.state.trust.adopted : null;
  return adopted === null ? null : { version: adopted.version, release_sha256: adopted.release_sha256 };
}

type FoldRead = ReturnType<ReturnType<typeof setupA17Reads>["fold"]>;

function foldOf(g: Ground, deps: SetupDeps): FoldRead {
  const region = g.session.region;
  return setupA17Reads({
    aws: g.aws,
    readOnly: readOnlyAws(regionAwsOpts(region, credentialsFor(g.session), deps)),
    account: g.account,
    region,
    partition: partitionOf(g.arn),
  }).fold();
}

/** running vs adopted release when they differ; null when they agree; "unread" when unknown. */
async function adoptionNow(g: Ground, deps: SetupDeps, fold?: FoldRead): Promise<AdoptionWait | null | "unread"> {
  const verified = deps.releaseDir?.()?.release.verified ?? null;
  if (verified === null) return null;
  const adopted = await foldedAdopted(g, deps, fold).catch(() => null);
  if (adopted === null) return "unread";
  return adoptionWait(adopted, { version: verified.text.release, release_sha256: verified.release_sha256 });
}

const waitOf = (a: AdoptionWait | null | "unread"): AdoptionWait | null => (a === "unread" ? null : a);

function doorOf(g: Ground, deps: SetupDeps): AdministratorDoor | null {
  return (
    deps.administratorDoor?.({ region: g.session.region, account: g.account, partition: partitionOf(g.arn) }) ?? null
  );
}

// The ledger now, then the gate: its bootstrap window before genesis, its head after.
async function transportOf(g: Ground, deps: SetupDeps, act: { readonly id: string }): Promise<ActTransport> {
  return transportForAct(act, await ledgerNow(g), {
    aws: g.aws,
    gate: deps.gate?.({ region: g.session.region, account: g.account }) ?? null,
    door: doorOf(g, deps),
    protectedDeployment: deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined,
  });
}

async function readBootstrapGeneration(g: Ground, install: string): Promise<"V2" | undefined | null> {
  const scope = { install, account: g.account, partition: partitionOf(g.arn), region: g.session.region };
  const base = await readStack(g.aws, STACK_NAMES.base, scope.region, { conclusive: true }).catch(() => null);
  if (!base || base.parameters.InstallId !== install) return null;
  return serialAdmissionVersion(base, scope) ? "V2" : undefined;
}

async function bootstrapTemplate(
  g: Ground,
  source: BootstrapSource,
  stack: string,
  digest: string,
): Promise<{
  readonly installId: string;
  readonly url: string;
  readonly version: string;
  readonly deployRoleSuffix?: "V2";
} | null> {
  const installId = releaseAtOf(g)?.installId;
  if (installId === undefined) return null;
  const deployRoleSuffix = await readBootstrapGeneration(g, installId);
  if (deployRoleSuffix === null) return null;
  const location = {
    account: g.account,
    installId,
    storeRegion: g.session.region,
    stack,
    sha256: digest,
  };
  const { bucket, key } = deploymentTemplateLocation({ ...location, version: "" });
  const cached = g.preparedAddress;
  const version =
    cached && cached.bucket === bucket && cached.key === key
      ? cached.version
      : await readTemplateVersion(source, g.account, bucket, key, digest);
  if (!version) return null;
  return {
    installId,
    ...(deployRoleSuffix === undefined ? {} : { deployRoleSuffix }),
    version,
    url: deploymentTemplateLocation({ ...location, version }).url,
  };
}

async function readTemplateVersion(
  source: BootstrapSource,
  account: string,
  bucket: string,
  key: string,
  digest: string,
) {
  const object = await source.aws
    .call(
      "s3",
      "HeadObject",
      {
        Bucket: bucket,
        Key: key,
        ExpectedBucketOwner: account,
        ChecksumMode: "ENABLED",
      },
      z.object({ ChecksumSHA256: z.string(), VersionId: z.string() }),
    )
    .catch(() => null);
  if (
    !object ||
    !isPinnedS3Version(object.VersionId) ||
    object.ChecksumSHA256 !== Buffer.from(digest, "hex").toString("base64")
  )
    return null;
  return object.VersionId;
}

function approvedBootstrapOps(
  g: Ground,
  deps: SetupDeps,
  source: BootstrapSource,
  approval: Pick<NonNullable<Parsed["go"]>, "bootstrapDeadline" | "installerMfaWindow" | "runtimeApproval">,
  target: NonNullable<Awaited<ReturnType<typeof bootstrapTemplate>>>,
  pin: {
    stack: string;
    name: string;
    region: string;
    templateSha256: string;
    plannedStackId?: string | null;
    changeSetType?: "CREATE" | "UPDATE";
    walkProof?: WalkStackProof;
  },
) {
  if (approval.runtimeApproval !== undefined && pin.walkProof === undefined) return Promise.resolve(null);
  const receipts = deps.files === undefined ? bootstrapChangeSetReceipts(g.journalDir) : undefined;
  return issueBootstrapStackOps({
    source,
    scope: {
      ...pin,
      ...(approval.runtimeApproval === undefined ? {} : { approval: approval.runtimeApproval.sha }),
      ...(receipts === undefined
        ? {}
        : {
            proposalJournal: receipts,
            claimMutation: receipts.recordIntent,
            hasMutationReceipt: receipts.hasIntent,
            discardRejectedMutation: receipts.discardIntent,
            acknowledgeMutation: (receipt: Readonly<Record<string, unknown>>) =>
              receipts.recordIntent?.({ ...receipt, outcome: "acknowledged" }),
          }),
      account: g.account,
      homeRegion: g.session.region,
      installId: target.installId,
      ...(target.deployRoleSuffix === undefined ? {} : { deployRoleSuffix: target.deployRoleSuffix }),
      hosting: g.hosting,
      templateVersion: target.version,
      windowSeconds: approval.installerMfaWindow,
      session: {
        issuedAt: source.issuedAt,
        deadline: Math.min(
          approval.bootstrapDeadline,
          source.issuedAt + approval.installerMfaWindow * 1000,
          target.deployRoleSuffix === "V2" ? (source.expiresAt ?? 0) : Number.POSITIVE_INFINITY,
        ),
      },
    },
    readLedger: () => bootstrapLedger(g, target.installId),
    reads: source.deploymentReads?.(pin.region),
    now: () => deps.now?.() ?? Date.now(),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  }).catch((error: unknown) => {
    if (error instanceof SetupWindowSessionEnded || classifyExpiry(error) === "expired") throw error;
    return null;
  });
}

function regionalWalkSettings(account: string, home: string): Readonly<Record<string, string>> {
  return {
    HubAccountId: account,
    HubRegion: home,
    GlobalRegion: "us-east-1",
    HubClusterName: "",
    VpceIds: "",
    NatEgressCidrs: "",
    ReconEnabled: "no",
    RegionalAuditOnly: "yes",
    ManagedBy: "cloudformation",
    SpokeRoleName: "Wardensec-Spoke-ReadOnly",
    SbomExportAccount: "",
  };
}

async function approvedRegionalAudit(
  g: Ground,
  deps: SetupDeps,
  audit: RegionalAuditIntent,
  approval: Pick<
    NonNullable<Parsed["go"]>,
    "bootstrapDeadline" | "installerMfaWindow" | "runtimeApproval" | "bindings"
  >,
): Promise<readonly RegionalAuditOutcome[]> {
  const templateSha256 = audit.template_sha256;
  if (templateSha256 === null || audit.regions.length === 0) return [];
  const home = g.session.region;
  const source = deps.bootstrapSource?.({ region: home, account: g.account, partition: partitionOf(g.arn) });
  const installId = releaseAtOf(g)?.installId;
  const local = deps.releaseDir?.()?.release;
  const review = approval.runtimeApproval;
  const hub = await (async () => {
    if (!installId || !local || !review) return null;
    const scope = { region: home, account: g.account, partition: partitionOf(g.arn), installId };
    const live = await runtimeSource(g.aws, local, scope, STACK_NAMES.hub);
    requireRuntimeSource(g, review.sha, STACK_NAMES.hub, live, undefined, approval.bindings);
    return live;
  })().catch(() => null);
  const template = signedTemplateOf(deps, { file: REGIONAL_AUDIT_TEMPLATE, sha256: templateSha256 })?.();
  if (
    !source ||
    !hub ||
    !installId ||
    audit.committed === undefined ||
    !template ||
    sha256Hex(template) !== templateSha256 ||
    hub.outputs.StateBucketName !== `wardensec-state-${g.account}-${installId}` ||
    !hub.parameters.TrailLogGroupName
  )
    return audit.regions.map(({ region }) => ({ region, state: "failed", cause: "BOOTSTRAP_SCOPE_UNREAD" }));
  const sources = {
    InstallId: hub.parameters.InstallId ?? "",
    TrailLogGroupName: hub.parameters.TrailLogGroupName,
    StateBucketName: hub.outputs.StateBucketName,
  };
  const parameters = { ...regionalWalkSettings(g.account, home), ...sources };
  const defaults = templateParameterDefaults(template);
  const walkProof = checkWalkStack(
    "A06:regional",
    { ...defaults, ...parameters },
    { source: sources, committed: audit.committed },
    defaults,
  );
  const completed = readCompletedAuditRegions(g.journalDir, deps.files);
  const expectedCanon = deps
    .releaseDir?.()
    ?.release.verified.text.canon.find((row) => row.name === REGIONAL_AUDIT_TEMPLATE);
  const targetCache = new Map<string, Awaited<ReturnType<typeof bootstrapTemplate>>>();
  const resolveTarget = async (stack: string) => {
    const cached = targetCache.get(stack);
    if (cached !== undefined) return cached;
    const got = await bootstrapTemplate(g, source, stack, templateSha256);
    targetCache.set(stack, got);
    return got;
  };
  const deployRoleSuffix = await readBootstrapGeneration(g, installId);
  if (deployRoleSuffix === null)
    return audit.regions.map(({ region }) => ({ region, state: "failed", cause: REGIONAL_AUDIT_CAUSES.readFailed }));
  let covered = audit.regions.filter(({ region }) => completed.has(region)).length;
  return reconcileApprovedRegionalAudit({
    heldSession: deps.heldSession,
    aws: g.aws,
    account: g.account,
    installId,
    ...(deployRoleSuffix === undefined ? {} : { deployRoleSuffix }),
    intent: audit,
    parameters,
    expectedCanon,
    templateUrl: async (stack) => (await resolveTarget(stack))?.url ?? null,
    issueOps: async (region, stack, name) => {
      const target = await resolveTarget(stack);
      return target === null
        ? null
        : approvedBootstrapOps(g, deps, source, approval, target, { name, stack, region, templateSha256, walkProof });
    },
    sleep: deps.sleep ?? ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms))),
    now: () => deps.now?.() ?? Date.now(),
    deadline: approval.bootstrapDeadline,
    completed,
    onCompleted: (region) => {
      recordCompletedAuditRegion(g.journalDir, region, deps.files);
      deps.stdout(`Regional forwarding: ${++covered} of ${audit.regions.length} Regions covered (${region}).\n`);
    },
  });
}

async function initialGateDeployment(
  g: Ground,
  deps: SetupDeps,
  approval: NonNullable<Parsed["go"]>,
  release: ReleaseDirPort["release"],
): Promise<InitialGateDeployment | null> {
  const region = g.session.region;
  const source = deps.bootstrapSource?.({ region, account: g.account, partition: partitionOf(g.arn) });
  const stack = STACK_NAMES.gate;
  const templateSha256 = release.verified.manifest.files["wardensec-gate.yaml"]?.sha256;
  if (!source || !templateSha256) return null;
  const target = await bootstrapTemplate(g, source, stack, templateSha256);
  if (target === null) return null;
  return {
    url: target.url,
    region,
    heldSession: deps.heldSession,
    heldWorkMs: deps.heldWorkMs,
    issue: (name, plannedStackId, walkProof) =>
      approvedBootstrapOps(g, deps, source, approval, target, {
        stack,
        name,
        region,
        templateSha256,
        plannedStackId,
        changeSetType: "UPDATE",
        ...(walkProof === undefined ? {} : { walkProof }),
      }),
    async verifyInputs(act, before, set) {
      const verify = gateReceiptVerifier({
        aws: g.aws,
        hosting: g.hosting,
        journal: g.journal,
        release,
        scope: { account: g.account, region, partition: partitionOf(g.arn), installId: target.installId },
        approval: approval.runtimeApproval,
        ...(approval.bindings === undefined ? {} : { bindings: approval.bindings }),
      });
      const held = await verify(act, before, set);
      if ("refusal" in held) return held;
      const effective = { ...before, ...set };
      const source = { ...held.sources };
      if (target.deployRoleSuffix || Object.hasOwn(before, "DeployRoleSuffix"))
        source.DeployRoleSuffix = target.deployRoleSuffix ?? "";
      try {
        const proof =
          act === "a06c"
            ? checkWalkStack("A06c:gate", effective, { source })
            : checkWalkStack(act === "a11" ? "A11:close" : "A11e:close", effective, {
                source,
                committed: { GateBootstrap: "no" },
              });
        return { ...held, proof };
      } catch (error) {
        return {
          refusal: safeStackFailureReason(
            error instanceof Error ? error.message : "The update settings could not be verified.",
          ),
        };
      }
    },
  };
}

function recordRuntimeSource(
  deps: SetupDeps,
  g: Ground,
  act: string,
  approvalSha: string,
  stack: string,
  template: string,
  parameters: Readonly<Record<string, string>>,
  attribution: { stack_id: string } | { plan_sha256: string },
): void {
  g.journal.append(
    {
      act_id: act,
      event: "approved",
      status: RUNTIME_SOURCE_RECEIPT,
      parameters: parameterHashes(parameters),
      evidence: [
        { label: "whole approval", value: approvalSha },
        { label: "stack", value: stack },
        { label: "template", value: template },
      ],
      ...attribution,
    },
    new Date(deps.now?.() ?? Date.now()),
  );
}

async function readWalkReleaseBucket(
  g: Ground,
  deps: SetupDeps,
  approval: NonNullable<Parsed["go"]>,
  installId: string,
): Promise<string> {
  const release = deps.releaseDir?.()?.release;
  const review = approval.runtimeApproval;
  const bucket = `wardensec-release-${g.account}-${installId}`;
  if (!release || !review || !/^[a-z2-7]{8}$/.test(installId))
    throw new Error("the approved release store could not be verified");
  const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn), installId };
  const store = await runtimeSource(g.aws, release, scope, RELEASE_STACK);
  requireRuntimeSource(g, review.sha, RELEASE_STACK, store, undefined, approval.bindings);
  if (store.outputs.ReleaseBucketName !== bucket) throw new Error("the approved release bucket could not be verified");
  return bucket;
}

async function checkInitialWalkStack(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  ready: Prepared,
  installId: string,
  approval: NonNullable<Parsed["go"]>,
  effective: Readonly<Record<string, string>>,
  defaults: Readonly<Record<string, string>>,
  derived: Readonly<Record<string, string>>,
): Promise<WalkStackProof> {
  const step = approval.stackPlan;
  const review = approval.runtimeApproval;
  const operation = stackOperation(act.id);
  const local = deps.releaseDir?.()?.release;
  if (!step || !review || !operation || !local)
    throw new Error(
      `${act.id}: the approved settings could not be verified. Run ${goHint(deps, undefined, approval)} again.`,
    );
  const scope = { ...templateScope(g, act), installId };
  const read = async (name: string) => {
    const source = await runtimeSource(g.aws, local, scope, name);
    requireRuntimeSource(g, review.sha, name, source, undefined, approval.bindings);
    return source;
  };
  const sourceValues: Record<string, string> = {};
  if (operation === "A10b") {
    const edge = await read(STACK_NAMES.edge);
    if (edge.id !== ready.stackId) throw new Error("the approved console endpoint stack identity changed");
    Object.assign(sourceValues, edge.parameters);
  } else if (operation === "A07")
    sourceValues.EdgeZoneIds = (await watcherZoneInventory(g, approval.stackInputs)).value;
  else if (Object.values(WALK_STACK_PROOFS[operation]).includes("source")) {
    const sources = new Map<string, RuntimeSource>();
    const names: string[] = [STACK_NAMES.base, STACK_NAMES.gate, RELEASE_STACK];
    if (operation === "A06" || operation === "A10" || operation === "A11e")
      names.push(g.hosting === "ecs" ? STACK_NAMES.runtime : STACK_NAMES.cluster);
    if (operation === "A10" || operation === "A11e") names.push(STACK_NAMES.hub, STACK_NAMES.address);
    if (operation === "A11e") names.push(STACK_NAMES.edge);
    for (const name of names) sources.set(name, await read(name));
    const aws = approvedStackReads(installationReads(g, deps), sources);
    const approvedInputs = Object.fromEntries(
      Object.entries(approval.stackInputs ?? {}).filter(([name]) => Object.hasOwn(step.committed, name)),
    );
    const { ZoneA, ZoneB } = approval.bindings ?? {};
    const resolved = await actValues(
      g,
      deps,
      act,
      approvedInputs,
      false,
      ZoneA && ZoneB ? [ZoneA, ZoneB] : undefined,
      approval,
      aws,
    );
    Object.assign(sourceValues, resolved.parameters);
    const base = sources.get(STACK_NAMES.base);
    if (base) {
      sourceValues.InstallId = base.outputs.InstallId ?? base.parameters.InstallId ?? "";
      if (operation === "A05e" || operation === "A11e") sourceValues.Vpc = base.outputs.OwnVpcId ?? "";
    }
    const gate = sources.get(STACK_NAMES.gate);
    for (const name of [
      "AdministratorChecksSecurityGroupId",
      "AdministratorAlbSecurityGroupId",
      "AdministratorConsoleSecurityGroupId",
    ]) {
      if (gate?.parameters[name] !== undefined) sourceValues[name] = gate.parameters[name] as string;
    }
    if (operation === "A06" && g.hosting === "ecs") {
      sourceValues.EndpointIngressCidr = ECS_NETWORK_CIDR;
      sourceValues.RouteTableIds = "";
    }
    if (operation === "A10" || operation === "A11e") Object.assign(sourceValues, derived);
  }
  if (Object.hasOwn(WALK_STACK_PROOFS[operation], "DeployRoleSuffix")) {
    const generation = await readBootstrapGeneration(g, installId);
    if (generation === null) throw new Error("the approved deployment role generation could not be verified");
    if (generation || Object.hasOwn(effective, "DeployRoleSuffix")) sourceValues.DeployRoleSuffix = generation ?? "";
  }
  const release = local.verified;
  return checkWalkStack(
    operation,
    effective,
    {
      committed: step.committed,
      source: sourceValues,
      release: {
        ...defaults,
        ...(operation === "A05e"
          ? {}
          : {
              ImageDigest: release.text.image.index,
              Release: release.text.release,
              ReleaseSha256: release.release_sha256,
              ReleaseSeq: String(release.text.seq),
              ReleaseVersion: release.text.release.replace(/^v/, ""),
              KernelSha256: release.manifest.files["authority-kernel.js"]?.sha256 ?? "",
              ReviewedCapabilities: g.capabilitiesSha256 ?? "",
            }),
      },
      bytes: derived,
    },
    defaults,
    // A signed value the plan names by its placeholder is settled after approval and proven by its source.
    Object.fromEntries(Object.entries(step.committed).filter(([, value]) => !isPlannedSigned(value))),
  );
}

async function applyInitialStack(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  prepared: Prepared,
  target: NonNullable<Awaited<ReturnType<typeof bootstrapTemplate>>>,
  source: BootstrapSource,
  approval: NonNullable<Parsed["go"]>,
  approvedParameters: Readonly<Record<string, string>>,
  derived: Readonly<Record<string, string>>,
): Promise<number> {
  const stack = act.stack;
  if (stack === undefined) return ExitCode.CONFIG_INVALID;
  const template = g.catalogue.templates.get(act.id);
  if (!template) return ExitCode.CONFIG_INVALID;
  const defaults = defaultsOf(deps, template);
  const ready = await initialDeploymentPlan(
    {
      ...prepared,
      plan: {
        ...prepared.plan,
        ...(approval.runtimeApproval && approval.stackPlan?.id === act.id && approval.stackPlan.deploy_window
          ? { deploy_window: approval.stackPlan.deploy_window }
          : {}),
      },
    },
    initialStackParameters(approvedParameters, defaults, target.deployRoleSuffix),
    async () => (await readBootstrapStack(g.aws, stack.name))?.parameters ?? null,
  );
  if (ready === null) return ExitCode.CONFIG_INVALID;
  const plan = ready.plan;
  if (approval.bindings) {
    try {
      verifyBindingParameters(approval.bindings, stack.name, plan.parameters);
      if (act.id === ACT.ecsNetwork) await verifyGoZones(g.aws, approval.bindings);
    } catch (error) {
      deps.stderr(`${error instanceof Error ? error.message : runtimeInventoryRefusal(error)}\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  const now = () => deps.now?.() ?? Date.now();
  let walkProof: WalkStackProof | undefined;
  if (approval.runtimeApproval !== undefined) {
    const effective = { ...defaults, ...plan.parameters };
    try {
      walkProof = await checkInitialWalkStack(
        g,
        deps,
        act,
        ready,
        target.installId,
        approval,
        effective,
        defaults,
        derived,
      );
    } catch (error) {
      deps.stderr(
        `${safeStackFailureReason(error instanceof Error ? error.message : "The setup request could not be verified.")}\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    recordRuntimeSource(deps, g, act.id, approval.runtimeApproval.sha, stack.name, template.sha256, effective, {
      plan_sha256: ready.planSha256,
    });
  }
  if (!target.deployRoleSuffix && approval.runtimeApproval && source.recoverReservation) {
    const io = deps.files ?? nodeJournalIo();
    await source.recoverReservation(target.installId, g.arn, (lines) => {
      io.append(
        join(g.journalDir, "deploy-window-recovery.jsonl"),
        JSON.stringify({ account: g.account, install: target.installId, lines }) + "\n",
      );
      deps.stdout(lines.join("\n") + "\n");
    });
  }
  const ops = await approvedBootstrapOps(g, deps, source, approval, target, {
    region: stack.region,
    stack: stack.name,
    name: ready.changeSetName,
    templateSha256: plan.template_sha256,
    plannedStackId: prepared.stackId,
    changeSetType: ready.changeSetType,
    ...(walkProof === undefined ? {} : { walkProof }),
  });
  if (ops === null) {
    deps.stderr(
      `${act.id}: The approved bootstrap session could not be issued for this stack. Resume with ${goHint(deps, undefined, approval)}.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  const outcome = await executeThroughDoor(
    g,
    deps,
    ops,
    ready,
    "flags",
    Math.min(approval.bootstrapDeadline, source.issuedAt + approval.installerMfaWindow * 1000),
    approval.hasFollowingAct === true,
    goHint(deps, undefined, approval),
  ).catch((error: unknown) => {
    if (error instanceof AwsCallError && error.code === "BOOTSTRAP_STACK_CHANGED" && error.detail) {
      deps.stderr(`${error.detail}\n`);
      return null;
    }
    throw error;
  });
  if (outcome === null) return ExitCode.CONFIG_INVALID;
  // Some checklist rows wait for a later stack. The whole walk still reads
  // back this stack before it advances, and keeps the checklist row pending.
  const waiting =
    act.id !== ACT.frontDoor && outcome.state === "executed_unverified" && outcome.verdict.verdict === "pending";
  if (outcome.state !== "done" && outcome.state !== "already" && !waiting) {
    if (outcome.state === "rolled_back" && outcome.status.startsWith("UPDATE_ROLLBACK_")) {
      deps.stderr(`Then resume the approved plan: ${goHint(deps, undefined, approval)}\n`);
    } else if ((outcome.state === "failed" && outcome.awsLines === undefined) || outcome.state === "rolled_back") {
      const reason = outcome.state === "failed" ? outcome.reason : (outcome.cause?.reason ?? null);
      deps.stderr(`${failedInitialStackLines(stack.name, reason, goHint(deps, undefined, approval)).join("\n")}\n`);
    }
    return ExitCode.FAILED;
  }
  journalLandedCode(g.journal, act.id, plan.parameters, new Date(now()));
  return ExitCode.OK;
}

// A18's values from reads only; refused on anything missing or unread.
export async function doorPrepare(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  extra: Readonly<Record<string, string>>,
  sign: boolean,
): Promise<
  | { ok: true; prepared: Prepared; provenance: string[]; resolution: Resolution; templateSha256: string }
  | { ok: false; lines: readonly string[] }
> {
  const template = g.catalogue.templates.get(act.id);
  if (template === undefined)
    return { ok: false, lines: [`${act.id} names a stack and this release records no template for it.`] };
  const values = await actValues(g, deps, act, extra, sign);
  if (values.missingTyped.length > 0) return { ok: false, lines: typedRefusal(act, values.missingTyped) };
  if (values.unreadBlocking.length > 0) return { ok: false, lines: unreadRefusal(act, values.unreadBlocking) };
  const url = templateUrlOf(g, template.sha256);
  if (url === null) return { ok: false, lines: noReleaseLines(g, act) };
  const prepared = await preparePlan(doorExecDeps(g, deps), {
    act,
    ...(scopedInstallId(g, deps) === undefined ? {} : { installId: scopedInstallId(g, deps) }),
    parameters: values.parameters,
    templateUrl: url,
    watch: watchPlanOf(g),
    templateSha256: template.sha256,
  });
  if (!prepared.ok) return { ok: false, lines: prepared.lines };
  return {
    ok: true,
    prepared: prepared.prepared,
    provenance: values.provenance,
    resolution: values.resolution,
    templateSha256: template.sha256,
  };
}

// An accepted ExecuteChangeSet outlives this process; the crash report and Ctrl-C say so.
function progressHook({ progress }: Pick<SetupDeps, "progress">, aws: SetupAws) {
  return trackStackOperation(progress, async (id) => (await readBootstrapStack(aws, id))?.status || undefined);
}

function addressScope({ aws, account, arn, session, journalDir, journal }: Ground, deps: SetupDeps) {
  const installId = keptInstallId(journalDir, deps.files) ?? deps.approvedReaderInstallId;
  const dns = dnsChangeJournal(journalDir);
  return {
    aws,
    account,
    region: session.region,
    installId,
    scopedInstaller: isScopedInstaller(arn),
    recordDnsCut: dns.recordCut,
    readDnsCut: dns.readCut,
    putBack: (stackId: string) => lastChangePutBack(journal.lines(), stackId),
  };
}

function verificationRows(
  g: Ground,
  deps: SetupDeps,
  waitForAlias = false,
  preflight: () => Promise<PreflightScreen> = goReadbackPreflight(g, deps),
  folded?: () => FoldRead,
) {
  const now = () => new Date(deps.now?.() ?? Date.now());
  return setupRowRunner({
    aliasAws: g.aws,
    auditRegionOptOut: g.answers.auditRegionOptOut,
    putBack: (stackId) => lastChangePutBack(g.journal.lines(), stackId),
    waitForAlias,
    beforeDnsPoll: deps.heldSession && ((ms) => deps.heldSession?.park(ms) ?? Promise.resolve()),
    region: g.session.region,
    now,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    capabilitiesFile: g.capabilitiesFile,
    release: rowsRelease(g, deps),
    preflight: preflightOf(g, deps, preflight),
    ...clusterApisOf(g, deps),
    ...workloadsOf(g, deps),
    ...chartReleaseOf(g, deps, folded),
    ...ecsRowsOf(g, deps),
    ...imagesPolicyOf(g, deps),
    genesis: () => genesisLanded(g),
    ...controllersOf(g),
    bootstrap: () => readBootstrapRow(g.aws, now(), deps.releaseDir?.()?.release.verified),
    gateHub: () => readGateHubRow(g.aws, now()),
    stock: () => readStockRow(g.aws, stockAt(g, deps), now()),
  });
}

function doorExecDeps(g: Ground, deps: SetupDeps, verifying?: string): ExecuteDeps {
  const now = () => new Date(deps.now?.() ?? Date.now());
  const rows = verificationRows(g, deps, verifying === ACT.frontDoor);
  return {
    aws: g.aws,
    resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
    journal: g.journal,
    verify: rows.run,
    now,
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    out: (line: string) => deps.stdout(`${line}\n`),
    profile: g.session.profile,
    ...progressHook(deps, g.aws),
  };
}

export function executeThroughDoor(
  g: Ground,
  deps: SetupDeps,
  ops: LocalStackOps,
  prepared: Prepared,
  approvedBy: "typed" | "flags",
  sessionEndMs = g.session.expiresAt?.getTime() ?? 0,
  hasFollowingAct = false,
  resumeCommand?: string,
): Promise<ActOutcome> {
  const creation = prepared.plan.creation;
  const update = prepared.act.id === ACT.ecsDeploy ? prepared.update?.rows : undefined;
  const rowFields = ({ logicalId, resourceType, action, replacement }: ChangeRow) => ({
    logicalId,
    resourceType,
    action,
    replacement,
  });
  return executeAct(
    {
      ...doorExecDeps(g, deps, prepared.act.id),
      stackOps: ops,
      heldSession: deps.heldSession,
      heldWorkMs: deps.heldWorkMs,
      ...(scopedInstallId(g, deps) === undefined ? {} : { installId: scopedInstallId(g, deps) }),
      sessionEndMs,
      ...(deps.refusedChangeRows === undefined ? {} : { refusedChangeRows: deps.refusedChangeRows }),
      ...(creation === undefined && update === undefined
        ? {}
        : {
            changeListRefusal: (line) => deps.stderr(`${line}\n`),
            inventoryDifferences: (rows) =>
              update === undefined
                ? creationDifferences(creation ?? [], rows)
                : resourceDifferences(update.map(rowFields), rows.map(rowFields)),
          }),
    },
    prepared,
    {
      approvedBy,
      approvedPlanSha256: prepared.planSha256,
      hasFollowingAct,
      principal: g.arn,
      ...(resumeCommand === undefined ? {} : { resumeCommand: `\`${resumeCommand}\`` }),
    },
  );
}

// The launcher-verified release, else the journal's last.
function releaseShaOf(g: Ground, deps: SetupDeps): string | null {
  const dir = deps.releaseDir?.() ?? null;
  if (dir !== null) return dir.release.verified.release_sha256;
  return (
    g.journal
      .lines()
      .map((l) => l.release_sha256)
      .filter((h): h is string => h !== undefined && /^[0-9a-f]{64}$/.test(h))
      .at(-1) ?? null
  );
}

function releaseCodeOf(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  requested: Readonly<Record<string, string>>,
  approval?: NonNullable<Parsed["go"]>,
): { code?: ReleaseCodePort } {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) return {};
  const at = releaseAtOf(g);
  if (act.id === ACT.hub && dir.release.verified.manifest.files["wardensec-applier.zip"]) {
    const store = hubArchiveStore(dir.release.read("wardensec-hub.yaml"), dir.release.verified);
    if (store === null) {
      const unread = "The signed hub archive locations could not be verified.";
      return { code: { verified: { unread }, versions: () => Promise.resolve({ unread }) } };
    }
    if (store === "deployment") {
      const region = g.session.region;
      const source = deps.bootstrapSource?.({ region, account: g.account, partition: partitionOf(g.arn) });
      return {
        code: protectedReleaseCodePort({
          async source() {
            const review = approval?.runtimeApproval;
            if (!source || !review)
              return {
                unread: `The protected hub archives need the approved administrator session. Run ${goHint(deps, undefined, approval)}.`,
              };
            try {
              const base = g.journal
                .lines()
                .find(
                  (row) =>
                    row.act_id === ACT.bootstrap &&
                    row.status === RUNTIME_SOURCE_RECEIPT &&
                    row.evidence?.some((item) => item.label === "whole approval" && item.value === review.sha) &&
                    row.evidence.some((item) => item.label === "stack" && item.value === STACK_NAMES.base),
                );
              const installId = review.installId;
              if (!base?.stack_id || !installId) throw new Error("unread approved base");
              const scope = { account: g.account, region, partition: partitionOf(g.arn), installId };
              const held = await runtimeSource(g.aws, dir.release, scope, STACK_NAMES.base, region, base.stack_id);
              requireRuntimeSource(g, review.sha, STACK_NAMES.base, held, undefined, approval?.bindings);
              return { aws: source.aws, bucket: `wardensec-templates-${g.account}-${region}-${installId}` };
            } catch {
              return {
                unread: `The A02 base stack for the approved hub archive bucket could not be verified. Run ${goHint(deps, undefined, approval)} again.`,
              };
            }
          },
          account: g.account,
          verified: dir.release.verified,
          requested,
        }),
      };
    }
  }
  return {
    code: releaseCodePort({
      aws: g.aws,
      account: g.account,
      bucket: at === null ? { unread: (g.release as ReleaseUnread).unread } : at.bucket,
      verified: dir.release.verified,
    }),
  };
}

function stockAt(g: Ground, deps: SetupDeps): Parameters<typeof readStockRow>[1] {
  const at = releaseAtOf(g);
  if (at === null) return { unread: (g.release as ReleaseUnread).unread };
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) return { unread: "this build carries no verified release directory" };
  const verified = dir.release.verified;
  const common = { bucket: at.bucket, account: g.account, releaseSha256: verified.release_sha256 };
  if (!usesInstallImage(verified.text)) return common;
  if (at.installId === undefined) return { unread: "the base stack's InstallId" };
  return { ...common, image: { installId: at.installId, signed: verified.text.image } };
}

type StockReady = { dir: ReleaseDirPort; bucket: string; stored: StoredIndex; installId?: string | undefined };

// Release directory, A03's bucket, the gate's newest stored index. Nothing writes.
async function a03Ready(
  deps: SetupDeps,
  g: Ground,
): Promise<{ ok: true; ready: StockReady } | { ok: false; lines: string[] }> {
  const dir = deps.releaseDir?.() ?? null;
  const at = releaseAtOf(g);
  if (dir === null || at === null) {
    return {
      ok: false,
      lines: [
        dir === null
          ? "This build carries no verified release directory, so A03 has nothing to load. Nothing was put."
          : `A03 has no release bucket to load: ${(g.release as ReleaseUnread).unread}. Nothing was put.`,
      ],
    };
  }
  const stored = await readStoredIndex(g.aws, at.bucket, g.account);
  if (!stored.ok) return { ok: false, lines: [`A03 cannot start: ${stored.unread}. Nothing was put.`] };
  return { ok: true, ready: { dir, bucket: at.bucket, stored: stored.stored, installId: at.installId } };
}

async function confirmPlanId(prompt: Pick<SetupPrompt, "ask">, id: string): Promise<boolean> {
  return /^[0-9a-f]{8}$/.test(id) && (await prompt.ask(`${approvalQuestion(id)} `)).trim() === id;
}

// True when the puts ran, so the walk reads the estate again.
async function a03Step(
  g: Ground,
  ready: StockReady,
  sha: string,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
): Promise<boolean> {
  const out = await walkA03({
    aws: g.aws,
    dir: ready.dir,
    stored: ready.stored,
    installId: ready.installId,
    bucket: ready.bucket,
    account: g.account,
    ask: async () => ((await confirmPlanId(prompt, sha.slice(0, 8))) ? ACT.stock : ""),
    say,
  });
  return out !== null;
}

// A06c: the gate's bootstrap window, or after genesis the administrator's door for AuthorityBucket alone.
async function a06cReady(
  deps: SetupDeps,
  g: Ground,
  approval?: NonNullable<Parsed["go"]>,
): Promise<{ ok: true; run: Omit<A06cDeps, "confirm">; recovery: boolean } | { ok: false; lines: readonly string[] }> {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) {
    return {
      ok: false,
      lines: [
        "This build carries no verified release directory, so A06c has no templates to send. Nothing was written.",
      ],
    };
  }
  const ledger = await ledgerNow(g);
  const protectedDeployment = dir.release.verified.manifest.files["wardensec-applier.zip"] !== undefined;
  if (ledger === "pre_genesis" && protectedDeployment) {
    if (approval === undefined || deps.bootstrapSource === undefined)
      return {
        ok: false,
        lines: [`A06c requires the administrator's approved setup session. Run ${goHint(deps, undefined, approval)}.`],
      };
    const initial = await initialGateDeployment(g, deps, approval, dir.release);
    if (initial === null)
      return { ok: false, lines: ["A06c could not read its protected template with the approved setup session."] };
    return {
      ok: true,
      recovery: false,
      run: {
        aws: g.aws,
        gate: null,
        initial,
        releaseSha256: dir.release.verified.release_sha256,
        unknownChangeField: (name) => deps.stdout(`Unknown AWS change fields ${name}.\n`),
        ...(deps.refusedChangeRows === undefined ? {} : { refusedChangeRows: deps.refusedChangeRows }),
        ...progressHook(deps, g.aws),
        sleep: deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))),
      },
    };
  }
  const transport = await transportOf(g, deps, { id: ACT.gateLearnsHub });
  // After genesis the gate refuses its own AuthorityBucket; a degraded gate takes it through the administrator's door.
  const recoveryOps = a06cRecoveryOps(ledger, doorOf(g, deps), protectedDeployment);
  if (recoveryOps !== null) {
    const off = await doorReleaseRefusal(g, deps, ACT.gateLearnsHub);
    if (off !== null) return { ok: false, lines: off };
  }
  const gate = transport.kind === "gate" && transport.bootstrap === true ? transport.client : null;
  return {
    ok: true,
    recovery: gate === null && recoveryOps !== null,
    run: {
      aws: g.aws,
      gate,
      releaseSha256: dir.release.verified.release_sha256,
      ...progressHook(deps, g.aws),
      ...(recoveryOps === null
        ? {}
        : {
            recovery: {
              ops: recoveryOps,
              region: g.session.region,
              nonce: () => randomBytes(4).toString("hex"),
            },
          }),
      sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    },
  };
}

async function a06cStep(
  run: Omit<A06cDeps, "confirm">,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
): Promise<boolean> {
  const out = await runA06c({
    ...run,
    confirm: async (c) => {
      say(a06cChangeLines(c));
      return (await prompt.ask(`Type A06c to update ${c.stack}, anything else to stop: `)).trim() === "A06c";
    },
  });
  say(["", ...a06cLines(out)]);
  return true;
}

// The gate's bootstrap window and the release A11 deploys. Nothing writes.
async function a11Ready(
  deps: SetupDeps,
  g: Ground,
): Promise<{ ok: true; gate: GateClient | null; releaseSha256: string } | { ok: false; lines: string[] }> {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) {
    return {
      ok: false,
      lines: [
        "This build carries no verified release directory, so A11 has no release to deploy. Nothing was written.",
      ],
    };
  }
  const transport = await transportOf(g, deps, { id: ACT.deploy });
  const gate = transport.kind === "gate" && transport.bootstrap === true ? transport.client : null;
  // after the first signature the chart moves only through `warden upgrade`.
  if (gate === null && (await ledgerNow(g)) === "genesis") {
    const waits = waitOf(await adoptionNow(g, deps));
    return {
      ok: false,
      lines: [waits === null ? upgradeRefusal(releaseOf(deps) ?? "<release>") : adoptionRefusal(ACT.deploy, waits)],
    };
  }
  if ((await describeOneStack(g.aws, STACK_NAMES.gate, true).catch(() => undefined)) === null) {
    return {
      ok: false,
      lines: [
        formatSetupRefusal(
          "INSTALL_SERVICE_NOT_CREATED",
          "APPROVED",
          `The install service does not exist yet. A02 creates it: run ${releaseCommand("setup", "show", ["--step", "A02"], releaseOf(deps))}.`,
          { prefix: "A11 stopped" },
        ),
      ],
    };
  }
  if (
    g.hosting === "eks" &&
    releaseOffersEks(dir.release) &&
    (!(await proveEmbeddedHands(deps, g)) || !(await proveEmbeddedNodes(deps, g)))
  )
    return {
      ok: false,
      lines: ["A11 stopped before applying workloads because the private cluster path could not be verified."],
    };
  return {
    ok: true,
    gate,
    releaseSha256: dir.release.verified.release_sha256,
  };
}

function a11Outcome(
  out: Awaited<ReturnType<typeof runA11>>,
  cluster: string,
  say: (lines: readonly string[]) => void,
  release?: string,
): boolean {
  if (out.state === "applied") {
    say(a11AppliedLines(out));
    return true;
  }
  say([
    "",
    ...(out.state === "not_executed" ? ["Nothing was applied. A11 stopped."] : a11RefusalLines(out, cluster, release)),
  ]);
  return false;
}

async function a11Step(
  ready: { gate: GateClient | null; releaseSha256: string },
  cluster: string,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
  release?: string,
): Promise<boolean> {
  const out = await runA11({
    gate: ready.gate,
    releaseSha256: ready.releaseSha256,
    confirm: async (plan) => {
      say(a11PlanLines(plan));
      return (
        (
          await prompt.ask("Type A11 to apply this plan through the install service, anything else to stop: ")
        ).trim() === "A11"
      );
    },
  });
  return a11Outcome(out, cluster, say, release);
}

type CloseReady =
  | { ok: true; run: Omit<CloseDeps, "confirm"> }
  | { ok: false; state: "nothing" | "held" | "refused"; lines: readonly string[] };

// After genesis a gate stack still at GateBootstrap=yes is held. Nothing writes.
async function closeReady(deps: SetupDeps, g: Ground, approval?: NonNullable<Parsed["go"]>): Promise<CloseReady> {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) {
    return {
      ok: false,
      state: "refused",
      lines: ["This build carries no verified release directory. Nothing was written."],
    };
  }
  const transport = await transportOf(g, deps, { id: ACT.deploy });
  if (transport.kind !== "gate") {
    return {
      ok: false,
      state: "refused",
      lines: [`${deployActOf(g)}: ${"why" in transport ? transport.why : "no install service"}.`],
    };
  }
  if (transport.bootstrap !== true) {
    const held = await bootstrapHeldAfterGenesis(g.aws, deps.now?.());
    return held.length > 0
      ? { ok: false, state: "held", lines: held }
      : { ok: false, state: "nothing", lines: CLOSED_LINES };
  }
  // the close holds the live images policy to this release's image, so it names the install's own repository.
  const verified = dir.release.verified;
  const protectedSetup = verified.manifest.files["wardensec-applier.zip"] !== undefined;
  const initial =
    protectedSetup && approval !== undefined ? await initialGateDeployment(g, deps, approval, dir.release) : null;
  if (protectedSetup && initial === null) {
    return {
      ok: false,
      state: "held",
      lines: [
        `Run ${goHint(deps, undefined, approval)} to close bootstrap with an approved setup session and its protected template.`,
      ],
    };
  }
  const installId = releaseAtOf(g)?.installId;
  const local = g.hosting === "eks" && usesInstallImage(verified.text);
  if (local && installId === undefined) {
    return {
      ok: false,
      state: "refused",
      lines: [
        "A11: the install-owned image repository was not read, so the images policy cannot be held to it. Nothing was written.",
      ],
    };
  }
  return {
    ok: true,
    run: {
      aws: g.aws,
      gate: transport.client,
      now: deps.now ?? Date.now,
      ...(initial === null ? {} : { initial }),
      ...(initial === null
        ? {}
        : {
            unknownChangeField: (name: string) => deps.stdout(`Unknown AWS change fields ${name}.\n`),
            ...(deps.refusedChangeRows === undefined ? {} : { refusedChangeRows: deps.refusedChangeRows }),
          }),
      releaseSha256: verified.release_sha256,
      image: {
        index: verified.text.image.index,
        ...(local && installId !== undefined
          ? {
              imageRef: `${installImageRepositoryUri(g.account, g.session.region, installId)}@${verified.text.image.index}`,
            }
          : {}),
      },
      ...(g.hosting === "ecs"
        ? {
            ecs: {
              stack: () => readBootstrapStack(g.aws, STACK_NAMES.runtime),
              reads: ecsReadsOf(g, deps),
              region: g.session.region,
              now: () => new Date(deps.now?.() ?? Date.now()),
              release: verified.text,
            },
          }
        : {}),
      sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    },
  };
}

function closeChanges(rows: readonly CloseRow[], review: GateReview, changed: Record<string, string>): JsonValue {
  return {
    bootstrap_close: {
      stack: "wardensec-gate",
      changed,
      gate_hash: review.gateHash,
      fields: review.fields,
      rows: rows.map((r) => ({
        action: r.action,
        logical_id: r.logicalId,
        resource_type: r.resourceType,
        replacement: r.replacement,
      })),
    },
  };
}

// On ECS, A11e stands in for A11: once R11 reads it done, the window closes the same way.
const A11_DONE = (walk: Walk): boolean =>
  walk.lines.some((l) => (l.act.id === ACT.deploy || l.act.id === ACT.ecsDeploy) && l.state === "done");
function pendingChartPlan(g: Ground, approval: string | undefined, release: string): Sha256Hex | undefined {
  if (g.hosting !== "eks" || approval === undefined) return undefined;
  const attempt = g.journal
    .lines()
    .filter(
      (line) =>
        line.act_id === ACT.deploy &&
        line.plan_sha256 === approval &&
        line.release_sha256 === release &&
        line.kube_plan_sha256 !== undefined &&
        (line.status === "chart-started" || line.status === "chart-finished"),
    )
    .at(-1);
  return attempt?.status === "chart-started" ? attempt.kube_plan_sha256 : undefined;
}

const deployActOf = (g: Ground): string => (g.hosting === "ecs" ? ACT.ecsDeploy : ACT.deploy);

async function closeDue(deps: SetupDeps, g: Ground, walk: Walk) {
  if (!A11_DONE(walk)) return null;
  const transport = await transportOf(g, deps, { id: ACT.deploy });
  if (transport.kind !== "gate" || transport.bootstrap !== true) return null;
  const live = await readBootstrapStack(g.aws, STACK_NAMES.gate).catch(() => null);
  return live?.parameters.GateBootstrap === "yes" ? live : null;
}

async function closeBootstrapStep(
  deps: SetupDeps,
  g: Ground,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
): Promise<"held" | "ok"> {
  const ready = await closeReady(deps, g);
  if (!ready.ok) {
    if (ready.state === "held") say(ready.lines);
    return ready.state === "held" ? "held" : "ok";
  }
  let networkHeld = false;
  const out = await closeBootstrap({
    ...ready.run,
    confirm: async (rows, _review, changed) => {
      const id = deployActOf(g);
      say(closeChangeLines(rows, g.hosting, changed));
      const answer = (
        await prompt.ask(`Type ${id} to close the bootstrap window, anything else to leave it for now: `)
      ).trim();
      if (answer !== id) return false;
      networkHeld = !(await proveEmbeddedClose(deps, g));
      return !networkHeld;
    },
  });
  const lines = closeBootstrapLines(out, g.hosting);
  if (lines.length > 0) say(lines);
  // Declined is the operator's choice; expired or refused fails the walk.
  if (networkHeld) return "held";
  return out.state === "closed" || out.state === "already" || out.state === "not_executed" ? "ok" : "held";
}

/** The deps' trust, else the built-in root and the launcher's floor. */
export function releaseTrustOfDeps(deps: Pick<SetupDeps, "releaseTrust" | "launcherTrust">): ReleaseTrust | null {
  if (deps.releaseTrust !== undefined) return deps.releaseTrust;
  const builtIn = builtInRootBytes();
  if (builtIn === null || deps.launcherTrust?.kind === "refused") return null;
  return deps.launcherTrust?.kind === "verified"
    ? { builtInRoot: builtIn, verifiedRoot: deps.launcherTrust.root }
    : { builtInRoot: builtIn };
}

// After genesis: the gate's transport, the read session and the readback facts from the operator's own fold.
async function bellReady(
  deps: SetupDeps,
  g: Ground,
): Promise<
  { ok: true; gate: RefreshGate; readOnly: ReadOnlyAws; facts: DefendBellFacts } | { ok: false; why: string }
> {
  const ledger = await ledgerNow(g);
  if (ledger !== "genesis") {
    return {
      ok: false,
      why:
        ledger === "pre_genesis"
          ? "Defend is deployed after the first signature, by the install service"
          : `whether the ledger holds a first signature was not read (${ledger.unread}). ${LEDGER_READ_REMEDY}`,
    };
  }
  const gate = deps.refreshGate?.({ region: g.session.region, account: g.account }) ?? null;
  if (gate === null) {
    return {
      ok: false,
      why: "setup reaches the install service's reconcile trigger through its transport, and this build carries none",
    };
  }
  const readOnly = readOnlyAws({
    region: g.session.region,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  const reads = setupA17Reads({
    aws: g.aws,
    readOnly,
    account: g.account,
    region: g.session.region,
    partition: partitionOf(g.arn),
  });
  const folded = await reads.fold();
  if ("unread" in folded) return { ok: false, why: ledgerUnreadWhy(folded.unread) };
  const facts = await bellFactsOf(g, readOnly, folded.state);
  if ("why" in facts) return { ok: false, why: facts.why };
  return { ok: true, gate, readOnly, facts };
}

// The readback facts from a fold: genesis's hub facts, else the resident cluster the install service's own stack names,
// for a genesis that carries no hub facts.
function readOwnDefendStack(g: Ground, aws: ReadOnlyAws, name: string, region: string) {
  const install = releaseAtOf(g)?.installId;
  if (install === undefined) throw new Error("The base stack's install identity could not be read");
  return readBellStack(aws, name, region, { partition: partitionOf(g.arn), account: g.account, install });
}

async function bellFactsOf(
  g: Ground,
  readOnly: ReadOnlyAws,
  state: FoldState,
): Promise<DefendBellFacts | { why: string }> {
  if (!installHosting(g.hosting).hasCluster) {
    return defendBellFacts(
      state,
      {
        hub_account: g.account,
        home_region: g.session.region,
        own_cluster_arn: null,
      },
      g.hosting,
    );
  }
  const cluster = (await readStack(readOnly, STACK_NAMES.gate).catch(() => null))?.parameters.ClusterName ?? "";
  const installed =
    cluster === ""
      ? null
      : {
          hub_account: g.account,
          home_region: g.session.region,
          own_cluster_arn: `arn:${partitionOf(g.arn)}:eks:${g.session.region}:${g.account}:cluster/${cluster}`,
        };
  return defendBellFacts(state, installed);
}

/**
 * with Defend in effect, A17b and A17c are done only when their own stacks stand as their readback needs (R3 reads
 * only the stacks that exist). A read that fails keeps the act to do, with why.
 */
async function defendOwedNow(
  g: Ground,
  deps: SetupDeps,
  fold: FoldRead,
  skipped: ReadonlySet<ActId>,
): Promise<Map<ActId, string> | null> {
  const out = new Map<ActId, string>();
  const acts = ([ACT.defendHands, ACT.defendClusters] as const).filter(
    (id) => g.catalogue.acts.some((a) => a.id === id) && !skipped.has(id),
  );
  if (acts.length === 0) return out;
  try {
    const folded = await fold;
    // Defend not in effect: nothing of its stacks is read, and the walk is told so (null), never "nothing owed".
    if (!("state" in folded) || (folded.state.defend?.on ?? null) === null) return null;
    const readOnly = readOnlyAws({
      region: g.session.region,
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    });
    const facts = await bellFactsOf(g, readOnly, folded.state);
    if ("why" in facts) {
      for (const id of acts) out.set(id, facts.why);
      return out;
    }
    const stack = (name: string, region: string) => readOwnDefendStack(g, readOnly, name, region);
    for (const id of acts) {
      const why = await bellOwed(id, facts, stack);
      if (why !== null) out.set(id, why);
    }
  } catch (e) {
    const why = `Its stacks could not be read: ${printable(e instanceof Error ? e.message : String(e), 200)}.`;
    for (const id of acts) out.set(id, why);
  }
  return out;
}

// A17, A17b, A17c after genesis. `approve` decides on the facts before signing: null goes on, a number is the exit.
async function defendBellStep(
  deps: SetupDeps,
  g: Ground,
  id: DefendBellAct,
  say: (lines: readonly string[]) => void,
  approve?: (facts: DefendBellFacts) => number | null,
  signedByReadback = false,
): Promise<number> {
  const ready = await bellReady(deps, g);
  if (!ready.ok) {
    deps.stderr(`${id} is refused: ${ready.why}. Nothing was submitted.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const refuse = (why: string): number => {
    deps.stderr(`${id} is refused: ${why}. Nothing was submitted.\n`);
    return ExitCode.CONFIG_INVALID;
  };
  const { gate, readOnly, facts } = ready;
  const stopped = approve?.(facts) ?? null;
  if (stopped !== null) return stopped;
  if (id !== "A17c" && !signedByReadback) {
    const signed = await bellSign(deps, g, readOnly, id);
    if (signed !== null) return refuse(signed);
  }
  const result = await runDefendBell(id, facts, {
    ring: () => gate.port.reconcile(),
    progress: (line) => say([line]),
    stack: (name, region) => readOwnDefendStack(g, readOnly, name, region),
  });
  say(result.lines);
  if (id === "A17") {
    say(deployAssumerLines(await installedDeployAssumers(g, readOnly)));
  }
  if (id === "A17b" && result.ok) say(CONFIRM_PROMPT);
  return result.ok ? ExitCode.OK : ExitCode.FAILED;
}

async function installedDeployAssumers(g: Ground, readOnly: ReadOnlyAws) {
  const address = { partition: partitionOf(g.arn), account: g.account, region: g.session.region };
  try {
    const base = await readStack(readOnly, STACK_NAMES.base, address.region, { conclusive: true });
    if (!base) return { unread: "the deployment role's base stack could not be verified" };
    const serial = serialAdmissionVersion(base, { ...address, install: base.parameters.InstallId ?? "" });
    return deployAssumerSnapshot(g.aws, readOnly, { ...address, ...(serial ? { deployRoleSuffix: "V2" } : {}) });
  } catch {
    return { unread: "the deployment role's exact installation generation could not be verified" };
  }
}

// The signed object exists only after AWS Signer runs. Its inputs are readable before approval.
async function bellSigningRead(deps: SetupDeps, g: Ground, readOnly: ReadOnlyAws, id: "A17" | "A17b") {
  const file = id === "A17" ? "wardensec-verifier.zip" : "wardensec-fence-writer.zip";
  const [stackName, keyParam] =
    id === "A17" ? [DEFEND_STACK, "VerifierSignedKey"] : [MEMBER_DEFEND_STACK, "FenceWriterSignedKey"];
  const stocked = stockedOf(g, deps);
  if ("unread" in stocked) return stocked;
  const releaseAt = stocked.at;
  const [hub, live, digest] = await Promise.all([
    readStack(readOnly, STACK_NAMES.hub).catch(() => undefined),
    readExecutedStack(readOnly, stackName).catch(() => undefined),
    readReleaseFileSha256(g.aws, releaseAt, stocked.release, file),
  ]);
  if (hub === undefined || live === undefined)
    return { unread: `stack ${STACK_NAMES.hub} or ${stackName} could not be read` };
  const profile = (hub?.outputs.CodeSigningProfileName ?? "").trim();
  const bucket = (hub?.outputs.SignedCodeBucketName ?? "").trim();
  if (profile === "" || bucket !== `wardensec-signed-${g.account}-${releaseAt.installId}`) {
    return { unread: `stack ${STACK_NAMES.hub} does not name this install’s signing profile and bucket: check A06` };
  }
  if ("unread" in digest) return digest;
  const carried = (live?.parameters[keyParam] ?? "").trim();
  const sameRelease = live !== null && (live.parameters.Release ?? "") === releaseAt.release;
  return {
    file,
    at: {
      profileName: profile,
      signedBucket: bucket,
      releaseSha256: digest.sha256,
      carriedKey: sameRelease && isSignedKeyFor(carried, file, digest.sha256) ? carried : null,
    },
  } as const;
}

async function bellSign(deps: SetupDeps, g: Ground, readOnly: ReadOnlyAws, id: "A17" | "A17b"): Promise<string | null> {
  const ready = await bellSigningRead(deps, g, readOnly, id);
  if ("unread" in ready) return ready.unread;
  const signed = await signedZip(g, deps, ready.at, true, ready.file, id);
  return "unread" in signed ? signed.unread : null;
}

// Null when A17 may go on; else the exit.
async function a17Gate(
  deps: SetupDeps,
  g: Ground,
  act: Act,
  ask: ((q: string) => Promise<string>) | null,
  combined?: { review: NonNullable<Parameters<typeof a17Walk>[0]["review"]>; full: boolean },
): Promise<number | "absent" | null> {
  if (act.id !== "A17") return null;
  const say = (lines: readonly string[]): void => deps.stdout(`${lines.join("\n")}\n`);
  const readOnly = readOnlyAws({
    region: g.session.region,
    credentials: credentialsFor(g.session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  const prices = installPrices(g.catalogue);
  const gate = deps.refreshGate?.({ region: g.session.region, account: g.account })?.readback ?? null;
  const result = await a17Walk({
    reads: setupA17Reads({
      aws: g.aws,
      readOnly,
      account: g.account,
      region: g.session.region,
      partition: partitionOf(g.arn),
    }),
    write: setupA17Writes({
      gate,
      hubParams: async () => (await readStack(readOnly, STACK_NAMES.hub).catch(() => null))?.parameters ?? null,
    }),
    ask,
    deploymentProblem: async (genesis_hash) => {
      const stocked = stockedOf(g, deps);
      if ("unread" in stocked) return stocked.unread;
      const install_id = stocked.at.installId;
      if (install_id === undefined || gate?.check === undefined)
        return "The install service could not check Defend. Check the installed release, then run setup again.";
      const [gateProblem, ...checks] = await Promise.all([
        gate.check({ install_id, genesis_hash, release_sha256: stocked.release.release_sha256 }),
        ...(["A17", "A17b"] as const).map((id) => bellSigningRead(deps, g, readOnly, id)),
      ]);
      const problem = checks.find((check) => "unread" in check);
      return gateProblem === null ? (problem?.unread ?? null) : withRemedy(gateProblem);
    },
    prepareDeployment: async () => {
      for (const id of ["A17", "A17b"] as const) {
        const problem = await bellSign(deps, g, readOnly, id);
        if (problem !== null) return problem;
      }
      return null;
    },
    say:
      combined === undefined || combined.full
        ? say
        : (lines) => {
            if (lines[0] !== "") say(lines);
          },
    ...(combined === undefined ? {} : { review: combined.review }),
    monthlyUsd: prices.defend,
    installMonthlyUsd: prices.withDefend,
    priceBasis: { source: prices.source, incomplete: prices.incomplete },
    ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
  });
  if (result.decision.kind === "proceed") {
    if (combined === undefined || combined.full) say(a17DecisionLines(result.decision));
    return null;
  }
  if (combined !== undefined) {
    return writeDefendStop(
      deps.stderr,
      raiseSetupRefusal("DEFEND_READBACK", "APPROVED"),
      result.decision.why.replaceAll("Run A17 again", "Check the deployment access"),
      shortCommand("defend", "readback"),
    );
  }
  if (result.absent === true && ask !== null && result.decision.kind === "refuse") {
    say(["", `A17 has nothing to deploy: ${result.decision.why}`]);
    return "absent";
  }
  deps.stderr(`${a17DecisionLines(result.decision).join("\n")}\n`);
  return ExitCode.CONFIG_INVALID;
}

function defendHostingProblem(g: Ground): Promise<string | null> {
  return g.hosting === "ecs" ? Promise.resolve(null) : readDefendSubnetProblem(g.aws, g.answers.cluster);
}

const STAGED_DEFEND_FIRST =
  "First-time Defend takes two passkey approvals. The first prepares its network and leaves Defend off.";
const STAGED_DEFEND_NEXT = "The second approval shows the AWS-assigned values and activates the verified deployment.";
const STAGED_DEFEND_RESUME =
  "Run `warden defend on` to finish or `warden uninstall` to remove Warden and the prepared resources.";

const STAGED_DEFEND_START = `${STAGED_DEFEND_FIRST}\n${STAGED_DEFEND_NEXT}\nRun warden defend on to start.\n`;

function stagedDefendNextStep(deps: SetupDeps, g: Ground): string {
  return g.hosting === "eks" && !networkReceiptFor(deps, g)?.verifier
    ? "This setup covers Watch only. Defend supports both EKS and ECS/Fargate.\nOn EKS, approve the private network before activating Defend.\n"
    : STAGED_DEFEND_START;
}

function useStagedDefend(deps: SetupDeps, act: Act): boolean {
  return (
    (act.id === ACT.defend || act.id === ACT.defendHands || act.id === ACT.defendClusters) &&
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
  );
}

async function residentDefendAccess(deps: SetupDeps, g: Ground) {
  const id = releaseAtOf(g)?.installId;
  const release = deps.releaseDir?.()?.release;
  const review = reviewedAccess(g.journalDir, deps.files);
  if (!id || !release || !review || keptInstallId(g.journalDir, deps.files) !== id) return null;
  const cluster = await clusterOf(g);
  const arn = `arn:aws:eks:${g.session.region}:${g.account}:cluster/${g.answers.cluster}`;
  if (!cluster || cluster.arn !== arn) return null;
  const stack = await readStack(g.aws, STACK_NAMES.cluster, g.session.region, { conclusive: true });
  const group = stack?.parameters.NodeGroupName;
  if (
    !stack ||
    !group ||
    stack.parameters.InstallId !== id ||
    stack.parameters.ClusterName !== g.answers.cluster ||
    !/^(CREATE|UPDATE)_COMPLETE$/.test(stack.status)
  )
    return null;
  const manifest = defendManifest(release, id, cluster.version, g.account, group);
  return { id, manifest, cluster, review };
}

/** Only an installed Defend foundation can request the separate administrator review. */
async function addDefendAccess(deps: SetupDeps, g: Ground, sha: string | undefined): Promise<number | null> {
  const install = releaseAtOf(g)?.installId;
  if (!install) return null;
  const original = savedEksAccess(g.journalDir, deps.files);
  if (
    !original ||
    seededDefend(original) ||
    sha === eksAccessSha256(original) ||
    (sha && sha === networkReceiptFor(deps, g)?.network_sha256)
  )
    return null;
  const foundation = await readStack(g.aws, BOUNDARIES_STACK, g.session.region, { conclusive: true }).catch(
    () => undefined,
  );
  if (foundation === null) return null;
  if (
    !foundation ||
    !/^(CREATE|UPDATE)_COMPLETE$/.test(foundation.status) ||
    foundation.parameters.InstallId !== install ||
    foundation.parameters.Hosting !== "eks" ||
    !["watch", "defend"].includes(foundation.parameters.DefendProduct ?? "")
  ) {
    deps.stderr("The installed EKS foundation could not be verified. No cluster access was changed.\n");
    return ExitCode.CONFIG_INVALID;
  }
  if (foundation.parameters.DefendProduct !== "defend") return null;
  const access = await residentDefendAccess(deps, g).catch(() => null);
  if (!access) {
    deps.stderr("Check the original cluster access review and the installed release before adding Defend.\n");
    return ExitCode.CONFIG_INVALID;
  }
  const { id, manifest, cluster } = access;
  const hub = await readStack(g.aws, STACK_NAMES.hub, g.session.region, { conclusive: true }).catch(() => null);
  if (
    !hub ||
    !/^(CREATE|UPDATE)_COMPLETE$/.test(hub.status) ||
    hub.parameters.InstallId !== id ||
    !hub.parameters.ReleaseSha256 ||
    hub.parameters.ReleaseSha256 !== deps.releaseDir?.()?.release.verified.release_sha256 ||
    !access.review.receipts(cluster.arn).offered()
  ) {
    deps.stderr("The installed release or original cluster access review could not be verified.\n");
    return ExitCode.CONFIG_INVALID;
  }
  const digest = eksAccessSha256(manifest);
  const name = defendAccessFile(id);
  const receipts = accessReceipts(g.journalDir, cluster.arn, digest, deps.files);
  const command = eksAccessCommand(digest, releaseOf(deps));
  if (sha === undefined) {
    if (!keepEksAccess(g.journalDir, name, manifest, deps.files)) return ExitCode.CONFIG_INVALID;
    receipts.offer();
    deps.stdout(`Review ${name} to add Defend access to ${cluster.arn}. The cluster administrator runs:\n${command}\n`);
    return ExitCode.OK;
  }
  const admin = deps.eksAccessAdmin?.(cluster);
  const io = deps.files ?? nodeJournalIo();
  if (
    !admin ||
    sha !== digest ||
    !receipts.offered() ||
    !io.exists(join(g.journalDir, name)) ||
    io.read(join(g.journalDir, name)) !== manifest
  ) {
    deps.stderr("The Defend access review or approval differs. No access was granted.\n");
    return ExitCode.CONFIG_INVALID;
  }
  const problem = await createEksAccess(manifest, digest, receipts, admin);
  if (problem) {
    deps.stderr(problem + "\n");
    return ExitCode.CONFIG_INVALID;
  }
  deps.stdout("Defend cluster access verified. Run warden defend on.\n");
  return ExitCode.OK;
}

/** Read the verified serial lease when the plan cannot confirm deployment. This reader cannot open or close it. */
async function defendWindowLease(
  deps: SetupDeps,
  g: Ground,
  admin: NonNullable<ReturnType<typeof credentialsFor>>,
  install: string,
): Promise<number | null> {
  try {
    const aws = runtimeAwsCaller({
      ...regionAwsOpts(g.session.region, admin, deps),
      allow: WINDOW_STATUS_ACTIONS,
    });
    const base = await readStack(aws, STACK_NAMES.base, g.session.region, { conclusive: true });
    if (!base || base.parameters.InstallId !== install) return null;
    const { raw, journal } = await windowCommandDoor({
      aws,
      account: g.account,
      partition: partitionOf(g.arn),
      region: g.session.region,
      base,
    });
    const serial = await serialWindowForDiagnostic(raw, journal);
    const state = serial?.head.state;
    return state?.lease && !["admitted", "released", "frozen"].includes(state.phase) ? state.lease.until : null;
  } catch {
    return null;
  }
}

async function runStagedDefendOn(deps: SetupDeps, g: Ground, full: boolean): Promise<number> {
  const gate = deps.gateInvoke?.({
    region: g.session.region,
    account: g.account,
    credentials: credentialsFor(g.session),
  });
  const at = releaseAtOf(g);
  const verified = deps.releaseDir?.()?.release.verified;
  const refuse = (why: string, next?: string) =>
    writeDefendStop(deps.stderr, raiseSetupRefusal("DEFEND_READBACK", "APPROVED"), why, next);
  const checkInstall = "Verify the selected account and Region, then check Install › Version and Install › Health.";
  if (!gate || !at?.installId || !verified)
    return refuse("The installed release could not be verified for Defend.", checkInstall);
  const installer = isScopedInstaller(g.arn);
  const session = credentialsFor(g.session);
  const admin = installer ? deps.approvedSetupSession?.() : session;
  if (!admin || (installer && admin.accessKeyId === session?.accessKeyId))
    return refuse(
      "The approved administrator session is missing or invalid.",
      "Use the current Warden launcher with your administrator profile and run warden defend on again.",
    );
  const request = async (archives: DefendPlanRequest) =>
    GateResponse.safeParse(await gate({ op: "defend.plan", archives }).catch(() => null));
  const install = at.installId;
  const checkNetwork = async (approval?: Parameters<typeof setupDefendNetwork>[2]) => {
    if (g.hosting !== "eks") return true;
    const options = regionAwsOpts(g.session.region, admin, deps);
    const problem = await setupDefendNetwork(
      options,
      { account: g.account, install, cluster: g.answers.cluster },
      approval,
    );
    if (problem) {
      deps.stderr(problem + "\n");
      return false;
    }
    const access = await residentDefendAccess(deps, { ...g, aws: setupAws(options) }).catch(() => null);
    if (access && deps.eksAccessReader && seededDefend(access.review.manifest)) {
      const receipts = access.review.receipts(access.cluster.arn);
      if (
        receipts.offered() &&
        (await checkEksAccess(access.manifest, deps.eksAccessReader(access.cluster, admin), receipts)).state ===
          "applied"
      )
        return true;
    }
    deps.stderr(
      `The reviewed Defend admission policy and cluster grants could not be verified. Have the cluster administrator run ${eksAccessHint(deps)} before activation.\n`,
    );
    return false;
  };
  let response = await request({});
  if (
    response.success &&
    response.data.ok &&
    response.data.op === "defend.plan" &&
    (response.data.plan.state === "archives" || response.data.plan.state === "members")
  ) {
    if (!(await checkNetwork())) return ExitCode.CONFIG_INVALID;
    const custody = deps.signingCustody?.({
      account: g.account,
      region: g.session.region,
      installId: at.installId,
      session: admin,
    });
    if (!custody)
      return refuse(
        "Run this step in the account administrator’s verified release session to prepare the signed archives.",
      );
    const readOnly = readOnlyAws({
      region: g.session.region,
      credentials: session,
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    });
    const pins: { verifier?: DefendArchivePin; writer?: DefendArchivePin } = {};
    let writerEvidence: SigningEvidence | undefined;
    if (response.data.plan.state === "archives") {
      const adopted = await foldedAdopted(g, deps);
      if (!adopted || adopted.release_sha256 !== verified.release_sha256)
        return refuse("The signed installation record does not confirm this release for Defend.", checkInstall);
      for (const [id, name] of [
        ["A17", "verifier"],
        ["A17b", "writer"],
      ] as const) {
        const ready = await bellSigningRead(deps, g, readOnly, id);
        if ("unread" in ready) return refuse(ready.unread, DEFEND_ARCHIVES_NEXT);
        const signed = await signZipNow(g, deps, ready.at, ready.file, custody, adopted);
        if ("unread" in signed) return refuse(signed.unread, DEFEND_ARCHIVES_NEXT);
        const output = signed.protected?.evidence.output;
        if (!output) return refuse("AWS Signer did not produce a verified protected archive.", DEFEND_ARCHIVES_NEXT);
        pins[name] = { digest: output.sha256, version: output.version };
        if (name === "writer") writerEvidence = signed.protected?.evidence;
      }
      response = await request(pins);
    } else if (response.data.plan.state === "members") {
      const parsed = readDefendPlanRequest(JSON.parse(response.data.plan.fields).retained_archives);
      const input = verified.text.files.find((f) => f.name === "wardensec-fence-writer.zip");
      if (!parsed?.verifier || !parsed.writer || !input)
        return refuse("The retained archive pins could not be verified.", DEFEND_ARCHIVES_NEXT);
      Object.assign(pins, parsed);
      writerEvidence =
        (await retainedSigningEvidence(custody, input.sha256, parsed.writer).catch(() => null)) ?? undefined;
    }
    if (
      response.success &&
      response.data.ok &&
      response.data.op === "defend.plan" &&
      response.data.plan.state === "members"
    ) {
      const fields = z
        .object({
          accounts: z
            .array(z.string().regex(/^\d{12}$/))
            .min(1)
            .max(100),
          DefendEip: z.string(),
          DefendStsVpce: z.string(),
          DefendS3Vpce: z.string().regex(/^vpce-[0-9a-f]{8,17}$/),
          ProtectedPrincipals: z.string(),
          BlockSets: z.enum(["yes", "no"]),
        })
        .safeParse(JSON.parse(response.data.plan.fields));
      if (!writerEvidence) return refuse("The protected writer archive could not be verified.", DEFEND_ARCHIVES_NEXT);
      const enrollment = defendEnrollmentNext(verified.text.release, g.session.region);
      if (!fields.success) return refuse("The enrolled member deployment could not be read.", enrollment);
      const { accounts, ...allocations } = fields.data;
      const sizeIssue = fenceWriterEnvironmentIssue(allocations.ProtectedPrincipals, true);
      if (sizeIssue !== null) return refuse(sizeIssue);
      const inventory = await readMemberDeploymentInventory(custody).catch(() => null);
      if (!inventory) return refuse("Complete member enrollment before signing this Defend activation.", enrollment);
      const members = await reviewMemberDeployments(
        custody,
        inventory,
        verified,
        writerEvidence,
        new Set(accounts),
        allocations,
      ).catch(() => null);
      if (!members?.length) return refuse("The enrolled member deployment could not be verified.", enrollment);
      response = await request({ ...pins, members: canon(members) });
    }
  }
  if (!response.success || !response.data.ok || response.data.op !== "defend.plan") {
    const problem = response.success && !response.data.ok ? planRefusals(response.data.refusals) : null;
    return problem ? refuse(problem) : refuse("The Defend plan could not be read.", checkInstall);
  }
  const wanted = response.data.plan;
  if (wanted.state === "inconclusive") {
    const until = await defendWindowLease(deps, g, admin, install);
    deps.stderr(
      until === null
        ? `${DEFEND_UNCONFIRMED}\n`
        : [
            `The deploy window is still held. Its lease ${until <= (deps.now?.() ?? Date.now()) ? "ended" : "ends"} at ${new Date(until).toISOString()}.`,
            "Run `warden setup window-status` to check what is holding the window.",
            "If the window is still held after its lease ends and the deployment has finished, run `warden setup recover --window`, then `warden defend on`.",
          ].join("\n") + "\n",
    );
    return ExitCode.PARTIAL;
  }
  if (wanted.state === "complete") {
    if (!(await checkNetwork("complete"))) return ExitCode.CONFIG_INVALID;
    deps.stdout(DEFEND_STACKS_CONFIRMED);
    return ExitCode.OK;
  }
  if (wanted.state === "expired") {
    deps.stderr(
      `The Defend approval expired before Warden could verify activation. Watch can continue. Run \`warden defend on\` and sign the fresh plan if one is offered. If the approval still shows as expired, contact ${VENDOR_CONTACT.support} to review the deployment.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  if (wanted.state === "waiting") {
    const stage = wanted.stage === "prepare" ? "network preparation" : "activation";
    const reason =
      wanted.reason === "approval"
        ? "The approval is still waiting."
        : wanted.reason === "receipt"
          ? "Defend deployment is in progress. Wait for the install service to confirm the change."
          : wanted.reason === "in-progress"
            ? "CloudFormation reports that the stack update is in progress."
            : "CloudFormation has yet to confirm that the stack is settled.";
    deps.stdout(
      `Defend ${stage} is pending for ${wanted.target}. ${reason} ` +
        "Warden retries the deployment automatically. Run `warden defend on` again to check its progress.\n",
    );
    return ExitCode.PARTIAL;
  }
  if (wanted.state !== "draft") return refuse("The protected Defend archives are unavailable.", DEFEND_ARCHIVES_NEXT);
  if (wanted.unsent_expiry)
    deps.stdout(
      "The activation expired before anything was sent. Nothing changed. Sign the fresh plan for this installation.\n",
    );
  if (wanted.omitted_protections?.length)
    deps.stdout(`${printable(omittedProtectionWords(wanted.omitted_protections), 4096)}\n`);
  const decoded = JSON.parse(wanted.fields) as Record<string, import("../authority/kernel/strictjson.js").Json>;
  const stage = readDefendDeployment(decoded.defend_deployment);
  const scope = stagedDefendScope(decoded, installPrices(g.catalogue));
  const review = readDeploymentReview(Buffer.from(wanted.review), verified.release_sha256);
  if (
    !stage ||
    !scope ||
    !review ||
    stage.deployment_intents_sha256 !== review.commitment ||
    review.intents.find((i) => i.target.kind === "stack" && i.target.name === STACK_NAMES.defend)?.parameters
      .Hosting !== g.hosting ||
    review.intents.some((intent) => intent.account !== g.account || intent.install_id !== at.installId)
  )
    return refuse("The Defend plan does not match this install and release.", checkInstall);
  if (stage.stage === "activate" && !(await checkNetwork({ outputs: stage.outputs, intents: review.intents })))
    return ExitCode.CONFIG_INVALID;
  if (stage.stage === "prepare" && g.hosting === "eks")
    deps.stdout(
      "Preparation connects the private networks. Before activation, your administrator must allow inbound TCP 443 from the verifier group on the EKS cluster group. Run `warden defend on` again for the exact rule.\n",
    );
  const fold = await foldOf(g, deps);
  if (!("state" in fold) || !fold.state.install?.signing_rp_id)
    return refuse(
      "The approval ledger could not be read.",
      "Check Install › Health and Runs › Ledger before retrying.",
    );
  const host = fold.state.install.signing_rp_id;
  const now = new Date(deps.now?.() ?? Date.now());
  if (stage.retained_stack_id)
    deps.stdout(
      "This plan keeps the installed Defend stack. The first approval verifies its network and the second activates the reviewed changes.\n",
    );
  else deps.stdout(`${STAGED_DEFEND_FIRST}\n${STAGED_DEFEND_NEXT}\n`);
  const note =
    stage.stage === "prepare"
      ? stage.retained_stack_id
        ? "Verify the retained Defend network for this plan."
        : STAGED_DEFEND_FIRST
      : STAGED_DEFEND_NEXT;
  const links: string[] = [];
  for (const keeper of fold.state.roster.keepers) {
    const draft = draftAuthority(
      fold.state,
      {
        kind: "defend.enable",
        cls: "defend",
        fields: wanted.fields,
        note,
        actor: keeper.keeper_id,
      },
      now,
    );
    if (draft.ok) links.push(keeper.display, signLink(host, draft.draft, null));
  }
  if (links.length === 0)
    return refuse(
      "No current approver can sign this deployment.",
      "Check the confirmed approvers in Settings › People.",
    );
  const print = full ? printable : null;
  const lines = stagedApprovalLines({ stage, review, scope, links, print, resume: STAGED_DEFEND_RESUME });
  deps.stdout(`${defendActivationWait()}\n${lines.join("\n")}\n`);
  return ExitCode.OK;
}

/** Read back the first signature and deploy both parts through the install service, under the same AWS session. */
async function runDefendOn(deps: SetupDeps, g: Ground, full: boolean): Promise<number> {
  const release = deps.releaseDir?.()?.release;
  const staged = release?.verified.manifest.files["wardensec-applier.zip"] !== undefined;
  if (g.hosting === "eks" && (!staged || !supportsEksDefend(release))) {
    deps.stderr("This release cannot prepare the EKS verifier network. Upgrade Warden before enabling Defend.\n");
    return ExitCode.CONFIG_INVALID;
  }
  if (staged) return runStagedDefendOn(deps, g, full);
  const act = g.catalogue.acts.find((a) => a.id === ACT.defend);
  const prompt = deps.prompt?.();
  if (act === undefined || prompt === undefined) {
    prompt?.close();
    return ExitCode.CONFIG_INVALID;
  }
  const readOnly = readOnlyAws({
    region: g.session.region,
    credentials: credentialsFor(g.session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  const reads = setupA17Reads({
    aws: g.aws,
    readOnly,
    account: g.account,
    region: g.session.region,
    partition: partitionOf(g.arn),
  });
  const stop = (code: Parameters<typeof writeDefendStop>[1], why: string) =>
    writeDefendStop(
      deps.stderr,
      code,
      why,
      code === "DEFEND_CHANGED"
        ? "Review the current signed choice in Settings › Defend before running warden defend on again."
        : undefined,
    );
  const [hub, edge, gate] = await Promise.all([
    readStack(readOnly, STACK_NAMES.hub).catch(() => null),
    readStack(readOnly, STACK_NAMES.edge).catch(() => null),
    readStack(readOnly, STACK_NAMES.gate).catch(() => null),
  ]);
  const hostname = edge?.parameters.ConsoleHostname ?? "";
  if (!HOSTNAME_PATTERN.test(hostname) || hub?.parameters.Release !== g.catalogue.release) {
    prompt.close();
    return stop(
      raiseSetupRefusal("INSTALL_UNREAD", "APPROVED"),
      "Check the installed release and console address before turning on Defend.",
    );
  }
  let approvedGenesis = "";
  let approvedHash: Sha256Hex | undefined;
  const prices = installPrices(g.catalogue);
  const pagerOf = (params: Readonly<Record<string, string>>): string => {
    const direct = params.PagerEndpoint
      ? params.PagerProtocol === "email"
        ? params.PagerEndpoint
        : "your configured alert destination"
      : "";
    return (
      [...new Set([gate?.parameters.PagerEmail ?? "", direct, ...(params.AlertTopicSubscriptions ?? "").split(",")])]
        .filter((value) => value !== "")
        .map((value) => printable(value, 320))
        .join(", ") || "the first approver’s confirmation address when verified"
    );
  };
  // Read once, shown in the readback the yes is bound to, and printed after the deploy for Settings › Defend.
  const [deployUsers, defendStack, quota] = await Promise.all([
    installedDeployAssumers(g, readOnly),
    readExecutedStack(readOnly, DEFEND_STACK).catch(() => undefined),
    readLambdaQuota(g.aws),
  ]);
  const capacity =
    defendStack === null || defendStack?.parameters.ReserveConcurrency === "no" ? defendConcurrencyNote(quota) : null;
  const readback = (state: FoldState, details: readonly string[], params: Readonly<Record<string, string>>) => {
    const summary = defendReadback(state, prices, pagerOf(params), g.account, deployUsers, capacity);
    return full ? [...summary, "", ...details] : summary;
  };
  const review: NonNullable<Parameters<typeof a17Walk>[0]["review"]> = {
    lines: (state, details) => readback(state, details, hub.parameters),
    approve(genesisHash, textHash) {
      g.journal.append(
        {
          act_id: ACT.defend,
          event: "approved",
          plan_sha256: textHash,
          status: "defend-readback",
          evidence: [{ label: "first signature", value: genesisHash }],
        },
        new Date(deps.now?.() ?? Date.now()),
      );
      approvedGenesis = genesisHash;
      approvedHash = textHash;
      deps.stdout("Approval recorded. Waiting for CloudFormation to confirm the Defend stacks.\n");
    },
  };
  try {
    const code = await a17Gate(deps, g, act, (q) => prompt.ask(q), { review, full });
    if (code !== null) return typeof code === "number" ? code : ExitCode.CONFIG_INVALID;
    const ready = await bellReady(deps, g);
    if (!ready.ok) return stop(raiseSetupRefusal("DEFEND_NOT_READY", "APPROVED"), ready.why);
    const stillApproved = async (): Promise<boolean> => {
      const [current, currentHub] = await Promise.all([
        reads.fold(),
        readStack(readOnly, STACK_NAMES.hub).catch(() => null),
      ]);
      if (
        approvedHash === undefined ||
        "unread" in current ||
        currentHub?.parameters.Release !== g.catalogue.release ||
        current.state.install?.genesis_hash !== approvedGenesis ||
        !current.state.a17_readback ||
        current.state.defend.on?.source !== "genesis"
      )
        return false;
      const exact = a17Readback(current.state, verifiedKeyset(launcherRoots()));
      if (!exact.ok || !exact.keyset_match) return false;
      const lines = readback(current.state, exact.lines.slice(0, -1), currentHub.parameters);
      return sha256Hex(`${lines.join("\n")}\n`) === approvedHash;
    };
    if (!(await stillApproved()))
      return stop(
        raiseSetupRefusal("DEFEND_CHANGED", "APPROVED"),
        "The signed choice changed while you were reviewing it.",
      );
    const result = await deployDefendStacks(ready.facts, {
      async ring() {
        if (!(await stillApproved())) return null;
        return ready.gate.port.reconcile();
      },
      stack: (name, region) => readOwnDefendStack(g, readOnly, name, region),
      ...(deps.sleep === undefined ? {} : { clock: { now: deps.now ?? Date.now, sleep: deps.sleep } }),
    });
    if (!result.ok) return stop(raiseSetupRefusal("DEFEND_DEPLOY", "APPROVED"), result.why);
    const stacksReadAt = deps.now?.() ?? Date.now();
    if (!(await stillApproved()))
      return stop(
        raiseSetupRefusal("DEFEND_CHANGED", "APPROVED"),
        "The signed Defend choice changed while AWS was deploying.",
      );
    deps.stdout(`${defendOnDoneLines(hostname, deployUsers, stacksReadAt).join("\n")}\n`);
    return ExitCode.OK;
  } finally {
    prompt.close();
  }
}

// Estate facts that change what a card heading's act is.
function estateNotes(g: Ground, act: Act, resolution: Resolution): string[] {
  return trailSelfWatchNote(g.catalogue, act, resolution);
}

// From the caller's ARN, so a spelled ARN matches AWS's.
function partitionOf(arn: string): string {
  const part = arn.split(":")[1];
  return part === undefined || part === "" ? "aws" : part;
}

// Absent is said: an empty hash would read as a review that happened.
export function capabilitiesShaOfFile(file: string): string | null {
  try {
    return capabilityManifestAt(file, {
      name: file,
      missing: `${file} could not be read`,
      remedy: SETUP_BUNDLE_REMEDY.capabilities,
    }).sha256;
  } catch {
    return null;
  }
}

export function capabilitiesFileOf(parsed: { capabilities?: string }): string {
  return parsed.capabilities ?? join(setupBundleDir(), CAPABILITIES_FILE);
}

type CheckedAnswers = { answers: Answers; hosting: HostingKind; orgId: string; identityOrgId: string };

function ground(
  deps: SetupDeps,
  parsed: Parsed,
  session: SetupSession,
  arn: string,
  account: string,
  source: ReturnType<typeof observeSourceReads>,
  checked?: CheckedAnswers,
): GroundResult {
  const io = deps.files ?? nodeJournalIo();
  const dir = journalDirOf(parsed, deps.env);
  // hostingBoundary has already refused an unreadable or mixed hosting file.
  const held = heldHosting(dir, deps.files);
  const hosting = installHosting(checked?.hosting ?? held.hosting).hosting;
  const read =
    checked === undefined
      ? hosting === "ecs"
        ? ecsWalkAnswers(held.raw, releaseOf(deps, parsed))
        : readAnswers(dir, io)
      : { ok: true as const, answers: checked.answers };
  if (!read.ok) {
    if (read.reason === "absent") deps.stderr(`${missingAnswerLinesFor(deps, parsed).join("\n")}\n`);
    else deps.stderr(`${read.message}\n`);
    return { ok: false, code: ExitCode.USAGE };
  }
  const answers = read.answers;
  if (answers.region !== session.region) {
    deps.stderr(
      [
        `Your answers say this install is in ${answers.region} and this session is in ${session.region}.`,
        "Warden will not act in one region and describe another.",
        `Set AWS_REGION=${answers.region} and repeat the same command without a region override.`,
        `Your saved answers are in ${hostAnswerPath(dir, deps.env[JOURNAL_HOST_VAR])}.`,
        `Only if setup has not started and the saved region is wrong, change it to ${session.region} with`,
        `  ${releaseCommand("setup", "answers", ["--set", `region=${session.region}`], releaseOf(deps, parsed))}`,
        "",
      ].join("\n"),
    );
    return { ok: false, code: ExitCode.CONFIG_INVALID };
  }

  const loaded = loadCatalogue(parsed.acts ?? deps.env.WARDEN_ACTS_FILE ?? defaultCataloguePath(), {
    account,
    region: session.region,
    ...(parsed.expectActsSha === undefined ? {} : { expectSha256: parsed.expectActsSha }),
  });
  if (!loaded.ok) {
    deps.stderr(`${loaded.lines.join("\n")}\n`);
    return { ok: false, code: ExitCode.CONFIG_INVALID };
  }

  // The image carries the manifest beside its entry point.
  const capabilitiesFile = capabilitiesFileOf(parsed);
  const capabilitiesSha256 = capabilitiesShaOfFile(capabilitiesFile);
  const opened = openJournal(
    dir,
    {
      install_id: ulid(deps.now?.() ?? Date.now()),
      actor: printable(arn, 2048),
      account,
      sessionExpires: session.expiresAt?.toISOString() ?? null,
      release: loaded.catalogue.release,
      capabilitiesSha256,
      actsSha256: loaded.catalogue.sha256,
    },
    io,
  );
  if (!opened.ok) {
    deps.stderr(`${journalBrokenLines(dir, opened.reason, opened.fork).join("\n")}\n`);
    return { ok: false, code: ExitCode.CONFIG_INVALID };
  }
  const typed = GENESIS_COMMITMENT.exec(parsed.parameters[GENESIS_PARAMETER] ?? "")?.[0];
  return {
    ok: true,
    ground: {
      session,
      arn,
      account,
      hosting,
      answers,
      orgId: checked?.orgId ?? "",
      orgIdentityId: checked?.identityOrgId ?? "",
      catalogue: catalogueFor(
        bindReleaseTemplates(loaded.catalogue, deps.releaseDir?.()?.release),
        hosting,
        answers.whereDnsLives,
        hosting === "eks",
        session.region,
        footprintSizeOf(parsed.parameters.FootprintSize) ?? undefined,
        parsed.parameters.NodeCount,
      ),
      journal: opened.journal,
      journalDir: dir,
      aws: source.aws,
      sourceReads: source.reads,
      observeReadOnly: source.readOnly,
      observeCaller: source.caller,
      capabilitiesSha256,
      capabilitiesFile,
      release: { release: loaded.catalogue.release, unread: "the release bucket has not been read yet" },
      typedParameters: parsed.parameters,
      ...(typed === undefined ? {} : { typedCommitment: typed }),
    },
  };
}

async function walkNow(
  deps: SetupDeps,
  g: Ground,
  preflight: () => Promise<PreflightScreen> = goReadbackPreflight(g, deps),
  waitForAlias = false,
): Promise<{ walk: Walk; unavailable: RowsUnavailable | null; survey: Survey }> {
  // One lazy fold per walk: R11's image compare, the readback and the adoption.
  let fold: FoldRead | undefined;
  const folded = (): FoldRead => (fold ??= foldOf(g, deps));
  const rows = verificationRows(g, deps, waitForAlias, preflight, folded);
  const skipped = skippedActs(g.journal.lines());
  const drawn = g.typedCommitment ?? drawnCommitment(g.journal);
  const [read, stacks, unavailable, hub] = await Promise.all([
    surveyActs(g.catalogue.acts, rows.run, skipped),
    readStackStates(g.aws, g.catalogue.acts),
    rows.unavailable(),
    drawn === undefined ? undefined : hubCommitment(g.aws),
  ]);
  const survey = heldToHub(read, drawn, hub);
  const genesis = survey.states.get(ACT.genesis) === "verified";
  const owed = genesis ? await readbackOwedNow(g, deps, folded(), { defendStack: stacks.get(ACT.defend) }) : null;
  const defendOwed =
    genesis && owed === null ? ((await defendOwedNow(g, deps, folded(), skipped)) ?? undefined) : undefined;
  const adoption = genesis ? await adoptionNow(g, deps, folded()) : null;
  return {
    walk: walkOf({
      catalogue: g.catalogue,
      survey,
      stacks,
      skipped,
      readbackOwed: owed,
      ...(defendOwed === undefined ? {} : { defendOwed }),
      adoption,
      defendOn: genesis && (await defendOnNow(folded())),
    }),
    unavailable,
    survey,
  };
}

// An unread ledger prices Defend apart from Watch.
async function defendOnNow(fold: FoldRead): Promise<boolean> {
  try {
    const folded = await fold;
    return "state" in folded && defendDecided(folded.state);
  } catch {
    return false;
  }
}

// An unread fold keeps the Defend acts to do (fails closed), as does Defend in effect with no Defend stack.
async function readbackOwedNow(
  g: Ground,
  deps: SetupDeps,
  fold?: FoldRead,
  survey?: { readonly defendStack: StackState | undefined },
): Promise<string | null> {
  try {
    const folded = await (fold ?? foldOf(g, deps));
    if (!("state" in folded)) return ledgerUnread(printable(folded.unread, 300));
    if (readbackOwed(folded.state)) return READBACK_OWED;
    return survey !== undefined && defendStackOwed(folded.state, survey.defendStack) ? DEFEND_STACK_OWED : null;
  } catch (e) {
    return ledgerUnread(`The read failed: ${printable(e instanceof Error ? e.message : String(e), 200)}.`);
  }
}

function kubeOf(g: Ground, deps: SetupDeps): { kube?: ClusterApiReader } {
  if (g.hosting === "ecs") return {};
  const kube = deps.clusterApis?.({ region: g.session.region }) ?? null;
  return kube === null ? {} : { kube };
}
function clusterApisOf(g: Ground, deps: SetupDeps): { clusterApis?: ClusterApiReader } {
  const { kube } = kubeOf(g, deps);
  return kube === undefined ? {} : { clusterApis: kube };
}

function workloadsOf(g: Ground, deps: SetupDeps): { workloads?: WorkloadsReader } {
  if (g.hosting === "ecs") return {};
  const reader = deps.workloads?.({ region: g.session.region }) ?? null;
  return reader === null ? {} : { workloads: reader };
}

// On Fargate the cluster rows read ECS with the session's own credentials.
function ecsReadsOf(g: Ground, deps: SetupDeps): EcsReadiness {
  const credentials = credentialsFor(g.session);
  return ecsReadiness({
    region: g.session.region,
    aws: g.aws,
    ...(credentials === undefined ? {} : { credentials }),
    ...(deps.awsTransport === undefined ? {} : { transport: deps.awsTransport }),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
}

function ecsPullContext(g: Ground, deps: SetupDeps, act: Act) {
  if (act.id !== ACT.ecsDeploy) return null;
  const release = deps.releaseDir?.()?.release.verified.text;
  const installId = releaseAtOf(g)?.installId;
  return {
    reads: ecsReadsOf(g, deps),
    image:
      release === undefined || installId === undefined
        ? null
        : `${installImageRepositoryUri(g.account, g.session.region, installId)}@${release.image.index}`,
    stack: STACK_NAMES.runtime,
  };
}

function ecsRowsOf(g: Ground, deps: SetupDeps): Pick<RowDeps, "hosting" | "ecs"> {
  return g.hosting === "ecs" ? { hosting: "ecs", ecs: ecsReadsOf(g, deps) } : {};
}

function chartReleaseOf(g: Ground, deps: SetupDeps, fold?: () => FoldRead): Pick<RowDeps, "chartRelease"> {
  const adopted = async () => (await foldedAdopted(g, deps, fold?.()))?.release_sha256 ?? null;
  const installId = releaseAtOf(g)?.installId;
  const repository =
    installId === undefined ? undefined : installImageRepositoryUri(g.account, g.session.region, installId);
  const read = chartReleaseBefore(
    deps.releaseDir?.()?.release.verified ?? null,
    () => ledgerNow(g),
    g.aws,
    adopted,
    repository,
  );
  return read === null ? {} : { chartRelease: read };
}

// R11: the live images policy through the install service, so A11 is done only once its narrow is seen.
function imagesPolicyOf(g: Ground, deps: SetupDeps): Pick<RowDeps, "imagesPolicy"> {
  if (g.hosting === "ecs") return {};
  const gate = deps.gate?.({ region: g.session.region, account: g.account }) ?? null;
  const release = deps.releaseDir?.()?.release.verified.release_sha256;
  return gate === null || gate.executor !== "gate" ? {} : { imagesPolicy: () => readImagesPolicy(gate, release) };
}

// R11: the gate's cluster record, when the release bucket is known.
function controllersOf(g: Ground): { controllers?: () => Promise<ControllersRead> } {
  const at = releaseAtOf(g);
  return at === null ? {} : { controllers: () => readControllers(g.aws, at) };
}

function bootstrapCreationReceipts(dir: string, approval?: string) {
  return recordedBootstrapCreates(dir)?.map(({ stackId, changeSetId, approvalSha, declined }) => ({
    stackId,
    changeSetId,
    belongsToApproval: approval !== undefined && approvalSha === approval,
    state: declined ? ("declined" as const) : ("pending" as const),
  }));
}

function setupCreationReceipts(g: Ground, approval: string | undefined) {
  // Sequence numbers restart when the journal changes install id. The verified chain gives the order.
  const lines = [...g.journal.lines()].reverse();
  const approvalAt = lines.findIndex(wholeApproval);
  const approvalLine = lines[approvalAt];
  const bootstrap = bootstrapCreationReceipts(
    g.journalDir,
    approvalLine?.plan_sha256 === approval ? approval : undefined,
  );
  if (bootstrap === undefined) return null;
  const submitted = [
    ...lines.flatMap((line, at) => {
      if (line.event !== "submitted" || line.status !== "CREATE") return [];
      const next = lines.find(
        (later, laterAt) =>
          laterAt < at &&
          later.act_id === line.act_id &&
          later.change_set_id === line.change_set_id &&
          (later.status === "not_executed" ||
            later.event === "executed" ||
            later.event === "verified" ||
            later.event === "failed" ||
            later.event === "unknown"),
      );
      const heldAt = lines.findIndex(
        (step, stepAt) =>
          stepAt > at &&
          step.status === RUNTIME_SOURCE_RECEIPT &&
          step.act_id === line.act_id &&
          step.plan_sha256 !== undefined &&
          step.plan_sha256 === line.plan_sha256 &&
          step.evidence?.some(({ label, value }) => label === "stack" && line.stack_id?.split("/")[1] === value),
      );
      const held = lines[heldAt];
      return [
        {
          stackId: line.stack_id,
          changeSetId: line.change_set_id,
          belongsToApproval:
            approval !== undefined &&
            approvalLine?.plan_sha256 === approval &&
            heldAt < approvalAt &&
            held?.evidence?.some(({ label, value }) => label === "whole approval" && value === approval) === true,
          state:
            next?.status === "not_executed"
              ? ("declined" as const)
              : next
                ? ("settled" as const)
                : ("pending" as const),
        },
      ];
    }),
  ];
  return [
    ...submitted,
    ...bootstrap.filter(
      (receipt) =>
        receipt.state === "declined" ||
        !submitted.some(
          ({ stackId, changeSetId }) => stackId === receipt.stackId && changeSetId === receipt.changeSetId,
        ),
    ),
  ];
}

function requiredSetupReads(g: Ground): readonly DeniedSourceRead[] {
  const createsCluster = g.hosting === "eks" && g.catalogue.acts.some((act) => act.id === ACT.cluster);
  return g
    .sourceReads()
    .map((read) => (createsCluster && read.check === "eks:DescribeCluster" ? { ...read, required: true } : read))
    .map((read) => (g.extraReads?.includes(read) ? { ...read, required: false } : read));
}

// One read per reader: P0 and the A00 card share it.
function preflightScreenOf(
  g: Ground,
  deps: SetupDeps,
  typed?: Readonly<Record<string, string>>,
  carriedController?: PreflightScreen["controller"],
  options?: { readonly inventory?: boolean; readonly approval?: string },
): () => Promise<PreflightScreen & { facts: PreflightFacts }> {
  const installId = releaseAtOf(g)?.installId;
  const controllerPods = deps.controllerPods;
  const verified = deps.releaseDir?.()?.release.verified;
  const release = verified?.text;
  let read: Promise<PreflightScreen & { facts: PreflightFacts }> | undefined;
  return () => {
    read ??= readPreflight(g.aws, {
      region: g.session.region,
      cluster: g.answers.cluster,
      ...preflightDnsOpts(g.answers, typed, g.journalDir),
      peopleRoles: g.answers,
      ...(options?.inventory
        ? {
            additionalStacks: g.catalogue.acts.flatMap(({ stack }) =>
              stack && stack.region === g.session.region ? [stack.name] : [],
            ),
          }
        : {}),
      creationReceipts: () => setupCreationReceipts(g, options?.approval),
      async recoveringCreate(stack, stackId, changeSetId) {
        // Only the bootstrap administrator can read token-bearing proposal events.
        if (isScopedInstaller(g.arn)) return false;
        const approval = options?.approval;
        const prior = g.journal.lines().filter(wholeApproval).at(-1);
        const proposalName = changeSetId.split("/")[1];
        if (!approval || prior?.plan_sha256 !== approval || !proposalName) return false;
        const scope = { approval, stack, stackId, proposalName, account: g.account, region: g.session.region };
        const receipt = recordedBootstrapProposal(g.journalDir, scope);
        if (!receipt) return false;
        const port = deps.bootstrap?.({
          region: scope.region,
          account: scope.account,
          partition: partitionOf(g.arn),
          journalDir: g.journalDir,
          credentials: credentialsFor(g.session),
        });
        return port != null && (await bootstrapProposalObserved(port, stackId, changeSetId, receipt));
      },
      ...(options?.inventory &&
      options.approval === undefined &&
      installId === undefined &&
      deps.bootstrap !== undefined &&
      verified !== undefined
        ? {
            inspectBootstrap: async () => {
              const before = new Set(g.sourceReads());
              const r = await readBootstrapBlocker(g.aws, verified, g.session.region);
              if (g.sourceReads().some((read) => !before.has(read) && read.check === "cloudformation:GetTemplate"))
                return null;
              return r?.code === "BOOTSTRAP_STACK_EXISTS" || r?.code === "BOOTSTRAP_ROLE_NAME_COLLISION" ? r : null;
            },
          }
        : {}),
      ...(carriedController !== undefined
        ? { controller: carriedController }
        : controllerPods === undefined || typed === undefined
          ? {}
          : {
              controller: {
                running: (cluster) => controllerPods(cluster, g.session),
                ...(typed.ControllerServiceAccount === undefined ? {} : { selected: typed.ControllerServiceAccount }),
              },
            }),
      ...(g.hosting === "ecs" ? { hosting: "ecs" as const } : {}),
      ...(g.defendLicensed === true ? { defendLicensed: true as const } : {}),
      ...optionalVpcQuotaReader({
        scopedInstaller: isScopedInstaller(g.arn),
        offlineFakeSdk: deps.loader !== undefined && deps.awsTransport === undefined,
        region: g.session.region,
        credentials: credentialsFor(g.session),
        transport: deps.awsTransport,
      }),
      ...(g.answers.nodeRoleArn ? { nodeRoleArn: g.answers.nodeRoleArn } : {}),
      ...(typed?.NodeSubnetIds === undefined ? {} : { nodeSubnetIds: typed.NodeSubnetIds }),
      ...(installId ? { installId, installImage: release !== undefined && usesInstallImage(release) } : {}),
      ...kubeOf(g, deps),
      env: deps.env,
    }).then((read) => {
      // The screen's commands are pinned to the release this run carries.
      const facts = {
        ...read,
        deniedSourceReads: requiredSetupReads(g),
        sourceMfa: g.session.auth === "iam-access-key" && isIamUser(g.arn),
        networkReceiptRequired: g.hosting === "eks" && releaseOffersEks(deps.releaseDir?.()?.release),
        approvalSession: goSessionStage(deps.env[GO_RUN_ENV])?.planning === true,
        applierApproval: verified?.manifest.files["wardensec-applier.zip"] !== undefined,
        ...(release === undefined ? {} : { release: release.release }),
      };
      return {
        ...preflightScreen(
          facts.caller?.arn === g.arn && facts.caller.account === g.account && g.session.auth !== undefined
            ? { ...facts, caller: { ...facts.caller, auth: g.session.auth } }
            : facts,
        ),
        facts,
      };
    });
    return read;
  };
}

function goReadbackPreflight(g: Ground, deps: SetupDeps): () => Promise<PreflightScreen> {
  const recorded = g.approvedPreflight;
  return recorded === undefined ? preflightScreenOf(g, deps) : () => Promise.resolve(recorded);
}

// Once per command, through its own door.
function preflightOf(
  g: Ground,
  deps: SetupDeps,
  screen: () => Promise<PreflightScreen> = preflightScreenOf(g, deps),
): () => Promise<ActResult> {
  return async () => preflightResult(await screen(), new Date(deps.now?.() ?? Date.now()));
}

async function pullPrerequisiteBlocked(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  preflight: () => Promise<PreflightScreen>,
): Promise<boolean> {
  const borrowed =
    g.answers.nodeRoleArn && (act.id === ACT.bootstrap || act.id === ACT.cluster || act.id === ACT.deploy);
  if (!borrowed && act.id !== ACT.ecsNetwork && act.id !== ACT.ecsDeploy) return false;
  const { rows } = await preflight();
  const unread = rows.find((r) => r.id === "IMAGE_PULL_UNREAD");
  if (unread) deps.stdout(`${unread.sentence}\n`);
  const row = rows.find((r) =>
    act.id === ACT.ecsNetwork ? r.id === "ECS_EIP_EXHAUSTED" : r.id === "IMAGE_PULL_BLOCKED",
  );
  if (row === undefined) return false;
  deps.stderr(`${row.sentence}\n`);
  return true;
}

function actOf(g: Ground, id: string | undefined, deps: SetupDeps): Act | null {
  const wanted = (id ?? "").trim().toUpperCase();
  // Case-blind: A06b, A17b match as printed or upper-cased.
  const found = g.catalogue.acts.find((a) => a.id.toUpperCase() === wanted);
  if (found === undefined) {
    deps.stderr(
      `${wanted === "" ? "This command needs --step <id>." : `There is no step ${printable(wanted, 8)} in this release.`} The steps are ${g.catalogue.acts.map((a) => a.id).join(", ")}.\n`,
    );
    return null;
  }
  return found;
}

function sessionNote(g: Ground, env: Readonly<Record<string, string | undefined>>, now: number): string {
  const at = g.session.expiresAt;
  return at !== null && at.getTime() > now
    ? `expiring in ${formatDuration(at.getTime() - now)}`
    : `expires ${expiryWords(g, env, now)}`;
}

function clusterOf(g: Ground): Promise<(ClusterAccess & { version: string }) | null> {
  if (g.approvedAccess !== undefined) return Promise.resolve(g.approvedAccess?.cluster ?? null);
  return readAccessCluster(g.aws, g.answers.cluster);
}
async function readAccessCluster(aws: SetupAws, name: string): Promise<(ClusterAccess & { version: string }) | null> {
  try {
    const { cluster } = await aws.call(
      "eks",
      "DescribeCluster",
      { name },
      z.object({
        cluster: z.object({
          arn: z.string(),
          endpoint: z.string(),
          version: z.string(),
          status: z.literal("ACTIVE"),
          certificateAuthority: z.object({ data: z.string() }),
        }),
      }),
    );
    return {
      arn: cluster.arn,
      endpoint: cluster.endpoint,
      caBase64: cluster.certificateAuthority.data,
      version: cluster.version,
    };
  } catch {
    return null;
  }
}

function networkReceiptFor(deps: SetupDeps, g: Ground) {
  if (g.approvedNetwork !== undefined) return g.approvedNetwork;
  const release = deps.releaseDir?.()?.release.verified.release_sha256;
  const install = keptInstallId(g.journalDir, deps.files);
  if (!release || !install) return null;
  const path = join(g.journalDir, `eks-network-${install}.receipt.json`);
  const io = deps.files ?? nodeJournalIo();
  const cluster = `arn:${partitionOf(g.arn)}:eks:${g.session.region}:${g.account}:cluster/${g.answers.cluster}`;
  return io.exists(path) ? verifiedNetworkReceipt(io.read(path), cluster, install, release) : null;
}

async function freshAccessBucketAvailable(deps: SetupDeps, g: Ground, installId: string) {
  if (releaseAtOf(g)?.installId === installId) return true;
  const result = await freshSignedBucketCheck({
    region: g.session.region,
    account: g.account,
    installId,
    credentials: credentialsFor(g.session),
    loader: deps.loader,
  });
  if (!result) return true;
  deps.stderr(`${result.code}: ${result.detail}\n`);
  return false;
}

function networkVerified(deps: SetupDeps, dir: string): void {
  const lead = "Administrator network groups and private API rules verified.";
  const go = setupHint(deps, "go");
  // The cluster administrator's profile need not be the installer's profile.
  deps.stdout(
    savedEksAccess(dir, deps.files) === null
      ? `${lead}\nNext: ${go}\nThat run shows the plan and saves the cluster access manifest, then stops before approval so a cluster administrator can review and apply it. It changes nothing in AWS or the cluster.\n`
      : `${lead} Run ${go}.\n`,
  );
}

async function administratorNetworkStep(
  deps: SetupDeps,
  g: Ground,
  planSha: string | undefined,
): Promise<number | null> {
  const release = deps.releaseDir?.()?.release.verified.release_sha256;
  if (!release || /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/Wardensec-/.test(g.arn)) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_ADMIN",
        "APPROVED",
        "Use the administrator’s session for the approved private EKS cluster.",
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  const credentials = credentialsFor(g.session);
  const admin = eksNetworkAdministrator({
    region: g.session.region,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    ...(credentials === undefined ? {} : { credentials }),
  });
  try {
    const draw = () => drawInstallId(deps.drawBytes ?? ((n) => new Uint8Array(randomBytes(n))));
    const installId =
      planSha === undefined
        ? plannedInstallId(g.journalDir, draw, deps.files)
        : keptInstallId(g.journalDir, deps.files);
    if (installId === undefined) return null;
    const clusterArn = `arn:${partitionOf(g.arn)}:eks:${g.session.region}:${g.account}:cluster/${g.answers.cluster}`;
    const reviewed = await readNetworkScope(admin, {
      clusterArn,
      clusterName: g.answers.cluster,
      region: g.session.region,
      installId,
      release,
    });
    const file = `eks-network-${installId}.json`;
    const receipt = `eks-network-${reviewed.sha256}.stack`;
    const io = deps.files ?? nodeJournalIo();
    const manifestPath = join(g.journalDir, file);
    const receiptPath = join(g.journalDir, receipt);
    const pinned = io.exists(receiptPath) ? io.read(receiptPath) : null;
    const creationApproved = planSha === reviewed.sha256;
    const saved = io.exists(manifestPath) ? io.read(manifestPath) : null;
    const original =
      saved === null ? null : originalNetworkReview(saved, partitionOf(g.arn), g.account, g.session.region, installId);
    if (saved !== null && (!original || !sameNetworkScope(original.scope, reviewed.scope))) {
      deps.stderr(
        formatSetupRefusal(
          "EKS_NETWORK_SCOPE_CHANGED",
          "APPROVED",
          original === null
            ? "The saved network template cannot be reproduced by this release. Keep the original review and reconcile the template changes before continuing."
            : "The cluster identity or network differs from the saved administrator review. Check the original cluster.",
          { newline: true },
        ),
      );
      return ExitCode.CONFIG_INVALID;
    }
    const previous = original && original.sha256 !== reviewed.sha256 ? original : null;
    const reviewFile = previous ? `eks-network-${reviewed.sha256}.json` : file;
    const reviewPath = join(g.journalDir, reviewFile);
    const oldPin = previous && join(g.journalDir, `eks-network-${previous.sha256}.stack`);
    const originalId = oldPin && io.exists(oldPin) ? io.read(oldPin) : null;
    const verifiedPath = join(g.journalDir, `eks-network-${installId}.receipt.json`);
    const priorBytes = io.exists(verifiedPath) ? io.read(verifiedPath) : null;
    const oldReceipt =
      previous && priorBytes !== null
        ? verifiedNetworkReceipt(priorBytes, clusterArn, installId, previous.scope.release)
        : null;
    if (
      previous &&
      ((pinned !== null && pinned !== originalId) ||
        (priorBytes !== null &&
          !verifiedNetworkReceipt(priorBytes, clusterArn, installId, release) &&
          (!oldReceipt || oldReceipt.stack !== originalId)))
    )
      throw new Error("The saved network stack identity or receipt could not be verified.");
    if (pinned === null && !creationApproved) {
      if (planSha !== undefined) {
        deps.stderr(
          `That approval does not match this release. Review the network again with ${eksAccessHint(deps)}.\n`,
        );
        return ExitCode.CONFIG_INVALID;
      }
      if (!keepEksAccess(g.journalDir, reviewFile, reviewed.template, deps.files))
        throw new Error("The saved administrator review changed.");
      const shown = join(deps.env[JOURNAL_HOST_VAR] || g.journalDir, reviewFile);
      if (previous)
        deps.stdout(
          `The release changed. The earlier review is retained. Review the new network template for install ${installId}. Setup will verify any existing stack before continuing.\n`,
        );
      deps.stdout(
        `Review ${shown} to create or verify the embedded install’s security groups. Once the groups exist, setup shows any inbound rules to add for the private cluster API and DNS.\n${eksAccessCommand(reviewed.sha256, releaseOf(deps))}\n`,
      );
      return ExitCode.OK;
    }
    if (!io.exists(reviewPath) || io.read(reviewPath) !== reviewed.template) {
      deps.stderr(
        formatSetupRefusal(
          "EKS_NETWORK_REVIEW",
          "APPROVED",
          "Read and approve the administrator network template first.",
          { newline: true },
        ),
      );
      return ExitCode.CONFIG_INVALID;
    }
    // A live stack retains its original Metadata and creation token, including through removal.
    const live = await readAdministratorNetwork(admin, previous ?? reviewed, previous ? originalId : pinned);
    if (previous) {
      if (live.state === "absent") {
        if (originalId !== null || priorBytes !== null)
          throw new Error("The recorded administrator network stack is missing.");
        // A missing stack can still appear after a lost CreateStack response. Keep the old token and removal path.
        if (
          deps.files === undefined &&
          bootstrapChangeSetReceipts(g.journalDir).hasIntent?.(administratorNetworkCreateRequest(previous))
        )
          throw new Error(
            "The earlier network creation is unresolved. Check the original stack in CloudFormation before retrying.",
          );
        if (!keepEksAccess(g.journalDir, `eks-network-${previous.sha256}.json`, previous.template, deps.files))
          throw new Error("The earlier network review could not be retained.");
        writeGoPlan(g.journalDir, file, reviewed.template, deps.files);
      } else {
        if (oldReceipt && (live.state !== "created" || canonicalJson(oldReceipt.groups) !== canonicalJson(live.groups)))
          throw new Error("The administrator network groups changed.");
        if (!originalId) writeGoPlan(g.journalDir, `eks-network-${previous.sha256}.stack`, live.id, deps.files);
        if (
          oldReceipt &&
          priorBytes !== null &&
          !keepEksAccess(g.journalDir, `eks-network-${previous.sha256}.receipt.json`, priorBytes, deps.files)
        )
          throw new Error("The earlier network receipt could not be retained.");
      }
    }
    if (live.state === "absent") {
      if (pinned !== null) {
        deps.stderr(
          formatSetupRefusal(
            "EKS_NETWORK_REPLACED",
            "APPROVED",
            "The recorded administrator network stack is missing.",
            { newline: true },
          ),
        );
        return ExitCode.CONFIG_INVALID;
      }
      if (!creationApproved) return ExitCode.CONFIG_INVALID;
      if (!(await freshAccessBucketAvailable(deps, g, installId))) return ExitCode.CONFIG_INVALID;
      const journal = deps.files === undefined ? bootstrapChangeSetReceipts(g.journalDir) : undefined;
      const created = await createAdministratorNetwork(
        admin,
        reviewed,
        deps.sleep,
        (stackId) => writeGoPlan(g.journalDir, receipt, stackId, deps.files),
        journal?.recordIntent,
        journal?.discardIntent,
      ).catch((error: unknown) => {
        if (error instanceof CloudFormationOutcomeUnknown) {
          deps.stderr(
            formatSetupRefusal(
              "CFN_OUTCOME_UNKNOWN",
              "APPROVED",
              `${error.message} Resume with:\n${eksAccessCommand(reviewed.sha256, releaseOf(deps))}`,
              { newline: true },
            ),
          );
          return null;
        }
        throw error;
      });
      if (created === null) return ExitCode.CONFIG_INVALID;
    } else {
      writeGoPlan(g.journalDir, receipt, live.id, deps.files);
      if (live.state === "created") {
        const prior =
          priorBytes !== null && verifiedNetworkReceipt(priorBytes, clusterArn, installId, release) !== null
            ? (JSON.parse(priorBytes) as Record<string, Json>)
            : null;
        io.remove?.(verifiedPath);
        if (!credentials) throw new Error("No administrator credentials.");
        const cluster = await clusterOf(g);
        const dns = cluster && deps.embeddedDns ? await deps.embeddedDns(cluster) : null;
        if (!dns) throw new Error("CoreDNS and the VPC CNI could not be read.");
        const dnsAddresses = embeddedDnsAddresses(dns.pods, dns.daemonSets);
        const proof = await confirmAdministratorPaths(
          admin,
          credentials,
          {
            region: g.session.region,
            account: g.account,
            vpc: reviewed.scope.vpcId,
            cluster: g.answers.cluster,
            endpoint: reviewed.endpoint,
            apiGroup: reviewed.scope.apiGroup,
            install: installId,
            subnets: reviewed.subnets,
            dnsAddresses,
            expectDetached: releaseAtOf(g) === null,
          },
          live.groups,
        );
        if (proof.missing.length || proof.dnsMissing.length) {
          const labels = { node: "Cluster nodes", hands: "Install and removal functions", verifier: "Verifier" };
          const width = setupColumns(deps);
          const rules = [
            ...proof.missing.map(({ caller, source, destination }) => ({
              label: labels[caller],
              source,
              destination,
              protocol: "tcp",
              port: 443,
            })),
            ...proof.dnsMissing.map((rule) => ({ ...rule, label: "Cluster DNS" })),
          ];
          const instructions = [
            formatSetupRefusal(
              "EKS_NETWORK_RULE_MISSING",
              "APPROVED",
              `The security groups exist. In ${g.session.region}, add these inbound rules to the cluster security group for private API and DNS access:`,
            ),
            ...rules.map(
              ({ label, source, destination, protocol, port }) =>
                `  ${label}: ${protocol.toUpperCase()} ${port} inbound to ${destination} from ${source}`,
            ),
            "Then check again with:",
            `  ${eksAccessCommand(reviewed.sha256, releaseOf(deps))}`,
          ];
          deps.stderr(`${wrapLines(instructions, width).join("\n")}\n`);
          return ExitCode.CONFIG_INVALID;
        }
        const verified = JSON.parse(
          JSON.stringify({
            ...reviewed.scope,
            stack: live.id,
            rules_verified_at: new Date(deps.now?.() ?? Date.now()).toISOString(),
            network_sha256: reviewed.sha256,
            groups: live.groups,
            rules: proof.rules,
            endpoints: proof.endpoints,
            subnets: proof.subnets,
          }),
        ) as Record<string, Json>;
        // The approved plan hashes this receipt. A recheck that proves the same groups, rules, endpoints and subnets
        // keeps the earlier verification time, so following the printed recheck does not invalidate the approval.
        const unchanged = (r: Record<string, Json>) => canonicalJson({ ...r, rules_verified_at: null });
        if (prior !== null && typeof prior.rules_verified_at === "string" && unchanged(prior) === unchanged(verified)) {
          verified.rules_verified_at = prior.rules_verified_at;
        }
        writeGoPlan(g.journalDir, `eks-network-${installId}.receipt.json`, JSON.stringify(verified), deps.files);
        if (!creationApproved) return null;
        networkVerified(deps, g.journalDir);
        return ExitCode.OK;
      }
    }
    deps.stdout(
      `The administrator network stack is creating. Recheck with:\n${eksAccessCommand(reviewed.sha256, releaseOf(deps))}\n`,
    );
    return ExitCode.OK;
  } catch (error) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_UNREAD",
        "APPROVED",
        `${networkUnreadReason(error)} Run ${eksAccessHint(deps)} again.`,
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
}

// One printable line: the administrator sees why the check stopped, not only that it did.
function networkUnreadReason(error: unknown): string {
  const first = error instanceof z.ZodError ? error.issues[0] : undefined;
  const raw =
    first !== undefined
      ? `An AWS answer did not have the expected form at ${first.path.map(String).join(".") || "its top"}`
      : error instanceof Error && error.message.trim()
        ? error.message.trim()
        : "The administrator network could not be verified";
  const line = printable(raw.replace(/\s+/g, " "), 240);
  return /[.!?…]$/.test(line) ? line : `${line}.`;
}

async function administratorReaderAccess(deps: SetupDeps, g: Ground, parsed: Parsed): Promise<number> {
  const requested = parsed.parameters[WATCH_INSIDE_EKS];
  const install = keptInstallId(g.journalDir, deps.files);
  if (!requested || !install || /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/Wardensec-/.test(g.arn)) {
    deps.stderr("Read the selected cluster’s reader plan and run the access command in the administrator session.\n");
    return ExitCode.CONFIG_INVALID;
  }
  try {
    const target = clusterOfArn(requested);
    if (target.partition !== partitionOf(g.arn) || target.account !== g.account) throw new Error("cluster scope");
    const regional = setupAws({
      region: target.region,
      credentials: credentialsFor(g.session),
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    });
    const cluster = await readAccessCluster(regional, target.name);
    if (!cluster || cluster.arn !== requested) throw new Error("cluster identity");
    const review = readerAccessReview(eksReaderGrant(requested, g.account, install), cluster);
    const receipts = reviewedReaderReceipts(review, g.journalDir, deps.files);
    if (parsed.planSha !== review.planDigest) {
      deps.stderr(
        `The reader approval differs from this cluster’s plan.\n${parsed.command === "eks-access-remove" ? readerRemovalCommand(requested, review.planDigest, releaseOf(deps, parsed)) : readerAccessCommand(requested, review.planDigest, releaseOf(deps, parsed))}\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    if (parsed.command === "eks-access-remove") {
      const admin = deps.eksAccessRemoval?.(cluster);
      if (!admin) return ExitCode.CONFIG_INVALID;
      const removed = await removeReaderAccess(review, parsed.planSha, receipts, admin);
      deps.stdout(`Verified removal of ${removed.length} reader access objects.\n`);
      return ExitCode.OK;
    }
    const admin = deps.eksAccessAdmin?.(cluster);
    if (!admin) return ExitCode.CONFIG_INVALID;
    if (!(await freshAccessBucketAvailable(deps, g, install))) return ExitCode.CONFIG_INVALID;
    const problem = await applyReaderAccess(review, parsed.planSha, receipts, admin);
    if (problem !== null) {
      deps.stderr(
        `${problem.split(". ")[0]?.replace(/\.$/, "")}.\n${readerAccessCommand(requested, review.planDigest, releaseOf(deps, parsed))}\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    deps.stdout(
      `Reader access receipt recorded for ${requested}. Cleanup: ${readerRemovalCommand(requested, review.planDigest, releaseOf(deps, parsed))}\n`,
    );
    return ExitCode.OK;
  } catch {
    deps.stderr(
      "The selected cluster’s administrator reader access could not be verified. Read the reader plan and repeat its command.\n",
    );
    return ExitCode.CONFIG_INVALID;
  }
}

function savedAdministratorNetwork(
  deps: SetupDeps,
  journal: string,
  identity: { Account: string; Arn: string },
  session: SetupSession,
) {
  const install = keptInstallId(journal, deps.files);
  if (!install) return null;
  const io = deps.files ?? nodeJournalIo();
  const file = join(journal, `eks-network-${install}.json`);
  if (!io.exists(file)) return null;
  const reviewed = originalNetworkReview(
    io.read(file),
    partitionOf(identity.Arn),
    identity.Account,
    session.region,
    install,
  );
  if (!reviewed) return null;
  const record = join(journal, `eks-network-${reviewed.sha256}.stack`);
  if (!io.exists(record)) return null;
  const credentials = credentialsFor(session);
  return {
    reviewed,
    stack: io.read(record),
    admin: eksNetworkAdministrator({
      region: session.region,
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
      ...(credentials === undefined ? {} : { credentials }),
    }),
  };
}

/**
 * The live security groups of the administrator's network stack, for the search after an uninstall: named only when the
 * stack has the recorded id and the reviewed template, and each group carries its owner, install and stack tags.
 */
function administratorGroupsOf(
  deps: SetupDeps,
  journal: string,
  identity: { Account: string; Arn: string },
  session: SetupSession,
  release: string | undefined,
): AdministratorGroupsRead {
  return async () => {
    const network = savedAdministratorNetwork(deps, journal, identity, session);
    const credentials = credentialsFor(session);
    if (!network || !credentials) return null;
    const { admin, reviewed, stack } = network;
    const live = await readAdministratorNetwork(admin, reviewed, stack, true);
    if (live.state !== "created") return null;
    const { vpcId, installId } = reviewed.scope;
    const held = await administratorNetworkSurvivors(
      credentials,
      session.region,
      vpcId,
      identity.Account,
      installId,
      live.groups,
      deps.awsTransport,
    );
    const place = `arn:${partitionOf(identity.Arn)}:ec2:${session.region}:${identity.Account}`;
    return {
      install: installId,
      arns: held.groups.map((id) => `${place}:security-group/${id}`),
      command: administratorRemovalLine(reviewed.sha256, release),
    };
  };
}

function customerReferenceLines(
  references: readonly { ruleId: string; groupId: string; owner: string; source: string | null }[],
) {
  return references.map(
    ({ ruleId, groupId, owner, source }) =>
      `Customer rule ${ruleId} on ${groupId} in account ${owner} still references ${source}. Remove this rule before the administrator’s network cleanup.`,
  );
}

async function removeEmbeddedNetwork(
  deps: SetupDeps,
  journal: string,
  identity: { Account: string; Arn: string },
  session: SetupSession,
  digest: string | undefined,
): Promise<number | null> {
  const network = savedAdministratorNetwork(deps, journal, identity, session);
  if (!network || digest !== network.reviewed.sha256) return null;
  const credentials = credentialsFor(session);
  if (!credentials || /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/Wardensec-/.test(identity.Arn)) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_ADMIN",
        "APPROVED",
        "Use the administrator’s session to remove the recorded network.",
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  const again = administratorRemovalLine(digest, releaseOf(deps));
  const { admin, reviewed, stack } = network;
  const io = deps.files ?? nodeJournalIo();
  const groupRecord = `eks-network-${digest}.removed-groups.json`;
  const removalGroups = join(journal, groupRecord);
  const survivorsOf = (groups: EmbeddedGroups) =>
    administratorNetworkSurvivors(
      credentials,
      session.region,
      reviewed.scope.vpcId,
      identity.Account,
      reviewed.scope.installId,
      groups,
      deps.awsTransport,
    );
  const verifyAbsence = async (groups: EmbeddedGroups) => {
    const survived = await survivorsOf(groups);
    if (survived.groups.length) {
      deps.stderr(
        formatSetupRefusal(
          "EKS_NETWORK_GROUPS_REMAIN",
          "APPROVED",
          `These recorded groups are still present: ${survived.groups.join(", ")}.`,
          { newline: true },
        ),
      );
      return ExitCode.CONFIG_INVALID;
    }
    deps.stdout("The recorded administrator network stack and groups are absent.\n");
    return ExitCode.OK;
  };

  try {
    const installed = await Promise.all(
      [STACK_NAMES.edge, STACK_NAMES.cluster, STACK_NAMES.hub, STACK_NAMES.gate, STACK_NAMES.base].map((name) =>
        readStack(admin, name, undefined, { conclusive: true }),
      ),
    );
    if (installed.some((held) => held !== null)) {
      deps.stderr(
        formatSetupRefusal(
          "EKS_NETWORK_IN_USE",
          "APPROVED",
          "Finish removing the installation stacks before removing the network.",
          { newline: true },
        ),
      );
      return ExitCode.CONFIG_INVALID;
    }
    const live = await readAdministratorNetwork(admin, reviewed, stack, true);
    if (live.state === "absent") {
      if (!io.exists(removalGroups)) throw new Error("The prior group IDs are missing.");
      return await verifyAbsence(EmbeddedGroups.parse(JSON.parse(io.read(removalGroups))));
    }
    if (live.state === "pending") {
      deps.stdout(`The administrator network stack is still settling. Recheck with:\n${again}\n`);
      return ExitCode.CONFIG_INVALID;
    }
    const survivors = await survivorsOf(live.groups);
    const peers = await networkPeerReferences(admin, live.groups);
    if (survivors.references.length || survivors.attachments.length || peers.length) {
      deps.stderr(
        [
          ...customerReferenceLines(survivors.references),
          ...peers.map(
            ({ GroupId, ReferencingVpcId }) =>
              `Peer VPC ${ReferencingVpcId} still references group ${GroupId}. The peer administrator must identify and remove the rule.`,
          ),
          ...survivors.attachments.map((id) => `Interface ${id} still uses a recorded administrator security group.`),
          again,
          "",
        ].join("\n"),
      );
      return ExitCode.CONFIG_INVALID;
    }
    writeGoPlan(journal, groupRecord, JSON.stringify(live.groups), deps.files);
    await removeAdministratorNetwork(admin, reviewed, stack);
    const pause = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    for (let attempt = 0; attempt < 30; attempt++) {
      const current = await readStack(admin, reviewed.name, undefined, { conclusive: true });
      if (!current) return await verifyAbsence(live.groups);
      if (current.id !== stack || current.status === "DELETE_FAILED") break;
      await pause(1000);
    }
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_REMOVAL_PENDING",
        "APPROVED",
        `The administrator network stack is still present. Recheck with:\n${again}`,
        { newline: true },
      ),
    );
  } catch (error) {
    if (error instanceof NetworkStackServiceRole) {
      deps.stderr(error.message + "\n");
      return ExitCode.CONFIG_INVALID;
    }
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_REMOVAL_UNVERIFIED",
        "APPROVED",
        `The administrator network removal could not be verified. Recheck with:\n${again}`,
        { newline: true },
      ),
    );
  }
  return ExitCode.CONFIG_INVALID;
}

async function readNodeScheduling(deps: SetupDeps, g: Ground): Promise<NodeForecastData | null> {
  if (deps.nodeScheduling === undefined) return null;
  const cluster = await clusterOf(g);
  return cluster === null ? null : await deps.nodeScheduling(cluster).catch(() => null);
}

interface EksAccess {
  readonly targetPrefix: string;
  readonly path: string;
  readonly sha256: string;
  readonly manifest: string;
  readonly cluster: ClusterAccess & { version: string };
}

/** The verified cluster access manifest for this install, saved beside the journal; null when it cannot be made. */
async function eksAccessOf(deps: SetupDeps, g: Ground, controller?: ControllerAccount): Promise<EksAccess | null> {
  if (g.approvedAccess !== undefined) return g.approvedAccess;
  const release = deps.releaseDir?.()?.release;
  const cluster = g.hosting === "eks" && release !== undefined ? await clusterOf(g) : null;
  if (release === undefined || cluster === null) return null;
  try {
    const draw = () => drawInstallId(deps.drawBytes ?? ((n) => new Uint8Array(randomBytes(n))));
    const installId = releaseAtOf(g)?.installId ?? plannedInstallId(g.journalDir, draw, deps.files);
    const targetPrefix = consoleTargetPrefix(partitionOf(g.arn), g.session.region, g.account, installId);
    const saved = savedEksAccess(g.journalDir, deps.files);
    const network = releaseOffersEks(release) ? networkReceiptFor(deps, g) : null;
    if (releaseOffersEks(release) && !network) return null;
    // The initial approval is for Watch. Keep earlier reviewed identities stable on retries.
    const defend = saved !== null && seededDefend(saved);
    const manifest = localEksAccessManifest(
      release,
      installId,
      cluster.version,
      g.account,
      g.session.region,
      undefined,
      targetPrefix,
      controller ?? (saved === null ? undefined : seededController(saved, installId)),
      network ? [network.groups.NodeSecurityGroupId, network.groups.ConsoleSecurityGroupId] : undefined,
      defend ? nodeGroupOf(g.answers) : undefined,
    );
    if (manifest === null) return null;
    const name = eksAccessFile(installId);
    if (!keepEksAccess(g.journalDir, name, manifest, deps.files)) {
      const io = deps.files ?? nodeJournalIo();
      const original = originalNetworkReview(
        io.read(join(g.journalDir, `eks-network-${installId}.json`)),
        partitionOf(g.arn),
        g.account,
        g.session.region,
        installId,
      );
      if (
        !network ||
        !original ||
        original.scope.release === network.release ||
        !sameNetworkScope(original.scope, network) ||
        !saved ||
        releaseAtOf(g) !== null ||
        !retainAccessReview(g.journalDir, installId, cluster.arn, saved, manifest, original.scope.release, deps.files)
      ) {
        deps.stderr(
          "The saved access offer does not match this cluster and network review. Check the original administrator files before continuing.\n",
        );
        return null;
      }
      deps.stdout("The earlier cluster access offer is retained. Review the new manifest before applying it.\n");
    }
    const path = join(deps.env[JOURNAL_HOST_VAR] || g.journalDir, name);
    return { path, targetPrefix, sha256: eksAccessSha256(manifest), manifest, cluster };
  } catch {
    return null;
  }
}

async function reviewedUpgradeAccess(
  deps: SetupDeps,
  parsed: Parsed,
  identity: z.infer<typeof CallerIdentity>,
  session: SetupSession,
): Promise<boolean> {
  const installer = isScopedInstaller(identity.Arn);
  const apply = parsed.command === "eks-access";
  if (apply && installer) {
    deps.stderr("Run the reviewed cluster access update as the cluster administrator, outside Wardensec-Installer.\n");
    return false;
  }
  try {
    return await checkUpgradeAccess(
      deps,
      parsed,
      identity.Account,
      session.region,
      apply,
      installer ? session : undefined,
    );
  } catch (error) {
    if (!(error instanceof KubeClientError || error instanceof KubeTokenError)) throw error;
    const reason = error instanceof KubeClientError ? error.code : "EKS token unavailable";
    deps.stderr(
      `Could not verify cluster access (${reason}). Check the cluster administrator's session and permissions, then retry.\n`,
    );
    return false;
  }
}

async function checkUpgradeAccess(
  deps: SetupDeps,
  parsed: Parsed,
  account: string,
  region: string,
  apply: boolean,
  installer: SetupSession | undefined,
): Promise<boolean> {
  const opts = { region, ...(deps.loader ? { loader: deps.loader } : {}) };
  const reads = readOnlyAws(opts),
    aws = setupAws(opts);
  const release = deps.releaseDir?.()?.release;
  const stack = await readStack(reads, STACK_NAMES.gate, region, { conclusive: true });
  if (!stack) {
    deps.stderr("The installation service stack could not be verified.\n");
    return false;
  }
  if (stack.parameters.Hosting === "ecs") return !apply;
  const fail = (message: string) => {
    deps.stderr(`${message}\n`);
    return false;
  };
  const id = stack.parameters.InstallId,
    clusterName = stack.parameters.ClusterName;
  if (!id || !clusterName || !release || !deps.eksAccessReader)
    return fail("Cannot verify the embedded release and cluster.");
  const approved = installer ? deps.approvedSetupSession?.() : undefined;
  if (installer && (!approved || approved.accessKeyId === credentialsFor(installer)?.accessKeyId))
    return fail(
      "The approved administrator session is missing or invalid. Run the upgrade again with the current launcher and your administrator profile.",
    );
  const at = await readReleaseAt(aws, release.verified.text.release, region, account);
  const cluster = await readAccessCluster(aws, clusterName);
  const edge = await readEdgeIds(reads);
  const status = await deps.upgradeGate?.({ account, region })?.port.status();
  if (
    "unread" in at ||
    at.installId !== id ||
    !cluster ||
    !edge.ok ||
    edge.ids.region !== region ||
    edge.ids.account !== account ||
    !status?.adopted ||
    status.install_id !== id
  )
    return fail("Cannot verify the installed release and its console target group.");
  const dir = journalDirOf(parsed, deps.env),
    files = deps.files ?? nodeJournalIo();
  const review = reviewedAccess(dir, files);
  const original = review?.manifest;
  if (!review || !original || keptInstallId(dir, files) !== id)
    return fail("The original cluster administrator creation receipts are required.");
  if (apply && parsed.to !== release.verified.text.release)
    return fail("The loaded release differs from the reviewed upgrade.");
  const target = release.verified.release_sha256;
  const recordName = `eks-access-${id}-${target}.previous`;
  let from = status.adopted.release_sha256;
  if (from === target && files.exists(join(dir, recordName))) from = files.read(join(dir, recordName));
  const index = from === target ? null : await adoptedImageIndex(aws, at, from);
  if (from !== target && index === null) return fail("Cannot verify the outgoing signed release image.");
  const previous = index
    ? { sha256: from, image: `${installImageRepositoryUri(account, region, id)}@${index}` }
    : undefined;
  const prefix = verifiedConsoleTargetPrefix(edge.ids.tg_console_arn, region, account, id);
  if (
    !prefix ||
    !prefix.startsWith(`arn:${cluster.arn.split(":")[1]}:`) ||
    !approvesTarget(original, prefix, edge.ids.tg_console_arn)
  )
    return fail("The console target group differs from the install's approved name.");
  const get = approved ? deps.eksAccessReader(cluster, approved) : deps.eksAccessReader(cluster);
  const namespace = await get({
    apiVersion: "v1",
    kind: "Namespace",
    name: "wardensec",
    namespace: null,
  });
  const held = z
    .object({ metadata: z.object({ annotations: z.record(z.string(), z.string()).optional() }) })
    .safeParse(namespace);
  if (
    !held.success ||
    (held.data.metadata.annotations?.["wardensec.ai/console-target-arn"] &&
      held.data.metadata.annotations["wardensec.ai/console-target-arn"] !== edge.ids.tg_console_arn)
  )
    return fail("The allocated console target group differs from the namespace record. Nothing was updated.");
  let defendNodeGroup: string | undefined;
  if (seededDefend(original)) {
    const resident = await readStack(reads, STACK_NAMES.cluster, region, { conclusive: true });
    if (
      !resident ||
      resident.parameters.InstallId !== id ||
      resident.parameters.ClusterName !== clusterName ||
      !resident.parameters.NodeGroupName
    )
      return fail("The resident cluster and node group could not be verified.");
    defendNodeGroup = resident.parameters.NodeGroupName;
  }
  const manifest = localEksAccessManifest(
    release,
    id,
    cluster.version,
    account,
    region,
    previous,
    prefix,
    seededController(original, id),
    seededConsoleGroups(original),
    defendNodeGroup,
  );
  if (!manifest) return fail("The release has no verified cluster access manifest.");
  const sha = eksAccessSha256(manifest),
    name = `eks-access-${id}-${sha}.yaml`;
  const originals = review.receipts(cluster.arn);
  if (seedIdentities(review.original, originals) !== stack.parameters.BootstrapObjectUIDs)
    return fail("The recorded creation UIDs differ from the installed gate stack.");
  const offered = accessReceipts(dir, cluster.arn, sha, files);
  const admin = apply && status.adopted.release_sha256 !== target ? deps.eksAccessAdmin?.(cluster) : undefined;
  if (
    apply &&
    (!admin?.replaceAccessObject ||
      !offered.offered() ||
      parsed.planSha !== sha ||
      !files.exists(join(dir, name)) ||
      files.read(join(dir, name)) !== manifest)
  )
    return fail("The update differs from the manifest and digest shown before upgrade approval.");
  const check = await updateEksAccess(manifest, sha, original, originals, admin ?? { get }, offered.version);
  if (check === "equal") return true;
  if (check === "updated") {
    if ((await updateEksAccess(manifest, sha, original, originals, { get }, offered.version)) !== "equal")
      return fail("The cluster changed during administrator update.");
    deps.stdout("Cluster access update verified. Run the upgrade again.\n");
    return true;
  }
  if (status.adopted.release_sha256 === target)
    return fail(
      "The already-adopted release differs from its recorded admission state. A new release approval is required.",
    );
  if (!keepEksAccess(dir, name, manifest, files))
    return fail("Saved upgrade manifest differs from the verified release.");
  writeGoPlan(dir, recordName, from, files);
  offered.offer();
  return fail(
    `Before approval, the cluster administrator reviews ${name} and runs ${releaseCommand("setup", "eks-access", ["--plan-sha", sha], release.verified.text.release)}. The outgoing generation stays listed until the next update and is deselected after cutover.`,
  );
}

function keeperDeploymentGuide(deps: SetupDeps, act: Act): string | null {
  const verified = deps.releaseDir?.()?.release.verified;
  if (verified?.manifest?.files["wardensec-applier.zip"] === undefined) return null;
  return `After founding, sign a deployment plan for ${act.stack?.name ?? act.id}. Run \`${releaseCommand("upgrade", undefined, [], verified.text.release)}\` to prepare the review. The applier applies the signed plan.`;
}

async function showAct(deps: SetupDeps, g: Ground, parsed: Parsed): Promise<number> {
  const act = actOf(g, parsed.act, deps);
  if (act === null) return ExitCode.USAGE;
  if (useStagedDefend(deps, act)) {
    deps.stdout(stagedDefendNextStep(deps, g));
    return ExitCode.OK;
  }
  const now = deps.now?.() ?? Date.now();
  const display = (text: string): void => deps.stdout(wrapLines([text], setupColumns(deps)).join("\n"));
  if (act.id === ACT.hub && (await describeOneStack(g.aws, STACK_NAMES.base, true).catch(() => undefined)) === null) {
    const roles = await resolveOperatorRoles(g.aws, g.answers, g.arn);
    if (roles.ok && iamUserPeopleRoleProblem(g.arn, roles) === null) {
      const origin = roles.roles === "create" ? "A02 creates it" : "A02 keeps your existing role";
      display(
        `A06 builds Warden’s hub. A02 must finish before A06 can be approved.\n  AnalystRoleName  ${OPERATOR_ROLE_NAMES[0]} (${origin})\n`,
      );
      return ExitCode.OK;
    }
  }
  const preflight = preflightScreenOf(g, deps, parsed.parameters);
  if (await pullPrerequisiteBlocked(g, deps, act, preflight)) return ExitCode.CONFIG_INVALID;
  const { walk } = await walkNow(deps, g, preflight);
  const line = walk.lines.find((l) => l.act.id === act.id) as ActLine;
  const head = headroom(g.session.expiresAt, act.disclosure.typicalMs, now, isSession(g.arn, deps.env));
  const warnings = actWarnings(line, head.verdict === "tight" || head.verdict === "expired" ? head.sentence : null);

  const due = act.id === ACT.ecsDeploy && (await closeDue(deps, g, walk));
  if (due && deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"]) {
    const prior = g.journal.lines().filter(wholeApproval).at(-1);
    if (prior?.plan_sha256 && !approvalExpired(Date.parse(prior.ts), now)) {
      display(
        `The gate still reads GateBootstrap=yes. Close only the approved bootstrap access and verify GateBootstrap=no.\n${performedDoLine(act.id, prior.plan_sha256, releaseOf(deps, parsed))}\nIf the approved session has ended, run ${goLine(prior.plan_sha256, parsed)}.\n`,
      );
      return ExitCode.OK;
    }
  }
  if (isPerformedAct(act) || due)
    return showPerformed(deps, g, parsed, { act, done: line.state === "done" }, warnings, now);
  if (act.stack === undefined) {
    // A hand-off or local act submits nothing, and the card says so.
    display(
      `${renderCard({
        act,
        total: g.catalogue.acts.length,
        priceRegion: g.session.region,
        actor: printable(g.arn),
        sessionNote: sessionNote(g, deps.env, now),
        sessionWarning: recordedExpiryWarning(g.session, now),
        columns: setupColumns(deps),
        release: g.catalogue.release,
        capabilitiesSha256: g.capabilitiesSha256,
        actsSha256: g.catalogue.sha256,
        warnings,
        ...(act.verifiedBy === PREFLIGHT_ROW ? { yoursIrreversible: oneWayChanges(await preflight()) } : {}),
        long: parsed.long,
        ...(g.hosting === "ecs" ? { hosting: "ecs" as const } : {}),
      })}\n`,
    );
    display(
      [
        `${act.id} is ${act.kind === "handoff" ? "somebody else's step" : "yours to do at your own keyboard"}. Warden submits nothing for it.`,
        `Its state here is whatever ${act.verifiedBy} reads of your ${isReleaseAct(act) ? "release bucket" : "estate"}, now and on every later run.`,
        ...(act.verifiedBy === PREFLIGHT_ROW ? preflightLines(await preflight()) : indented(line.why, "  ")),
        ...(isReleaseAct(act)
          ? publishInstructionLines(g.release, launcherReleaseOf(deps.releaseDir?.() ?? null)?.releaseSha256 ?? null)
          : []),
        ...(isReleaseAct(act) ? ["", ...launcherTrustLines(deps.launcherTrust ?? { kind: "none" })] : []),
        "",
      ].join("\n"),
    );
    g.journal.append({ act_id: act.id, event: "shown", status: act.kind }, new Date(now));
    return ExitCode.OK;
  }

  const template = g.catalogue.templates.get(act.id);
  if (template === undefined) {
    deps.stderr(`${act.id} names a stack and this release records no template for it.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  // After genesis the card is the gate's plan, never a local one.
  const showTransport = await transportOf(g, deps, act);
  if (
    act.id === ACT.ecsDeploy &&
    showTransport.kind === "gate" &&
    showTransport.bootstrap === true &&
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
  ) {
    deps.stderr(
      `${act.id} requires the administrator's approved setup session before founding. Run ${goHint(deps, parsed)}.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  if (showTransport.kind === "gate" && showTransport.bootstrap !== true) {
    const sha = releaseShaOf(g, deps);
    if (sha === null) {
      deps.stderr(
        `${act.id}: no verified release is named for this install, so the install service has nothing to plan.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    const guide = keeperDeploymentGuide(deps, act);
    const planned = await showTransport.client.send({
      op: "plan",
      ...(guide === null ? {} : { preview: true }),
      release_sha256: sha,
      index_chain: [],
      stack: act.stack.name,
      keeper_params: {},
    });
    if (!planned.ok) {
      const waits = planned.code === "GATE_OP_UNAVAILABLE" ? waitOf(await adoptionNow(g, deps)) : null;
      deps.stderr(
        waits !== null
          ? `${adoptionRefusal(act.id, waits)} The install service said: ${printable(planned.detail, 300)}.\n`
          : `${act.id}: the install service refused to plan: ${planned.code}. ${printable(planned.detail, 600)}.\n`,
      );
      const owed =
        act.id === ACT.defend && planned.code === "GATE_NEEDS_DEFEND" ? await readbackOwedNow(g, deps) : null;
      if (owed !== null)
        deps.stderr(
          `${owed} Run \`${setupHint(deps, undefined, parsed)}\` at a terminal; it asks the readback at A17.\n`,
        );
      return ExitCode.FAILED;
    }
    if (planned.op !== "plan") return ExitCode.FAILED;
    const approval = gateApprovalSha(g, deps, act, planned.plan.plan_sha256);
    const capacity =
      act.id === ACT.defend && planned.plan.params.some((p) => p.name === "ReserveConcurrency" && p.shown === "no")
        ? defendConcurrencyNote(await readLambdaQuota(g.aws))
        : null;
    display(
      [
        ...planCard(planned.plan),
        ...(capacity === null ? [] : [capacity]),
        "",
        ...(guide === null
          ? [
              "The install service planned this and applied nothing. It checks the plan again before applying:",
              `  approve it:  ${performedDoLine(act.id, approval, releaseOf(deps, parsed))}`,
            ]
          : ["The install service read this preview.", guide]),
        ...(Object.keys(parsed.parameters).length > 0
          ? [
              "The install service plans from the install's own state, so the --parameter values given here are not used.",
            ]
          : []),
        "",
      ].join("\n"),
    );
    if (guide === null)
      g.journal.append(
        { act_id: act.id, event: "shown", plan_sha256: planned.plan.plan_sha256 as Sha256Hex, status: "gate-card" },
        new Date(now),
      );
    return ExitCode.OK;
  }
  const shown = await actValues(g, deps, act, parsed.parameters);
  if (shown.missingTyped.length > 0) {
    deps.stderr(`${typedRefusal(act, shown.missingTyped).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  // A card `do` would refuse shows the refusal, not a hash.
  if (shown.unreadBlocking.length > 0) {
    deps.stderr(`${unreadRefusal(act, shown.unreadBlocking).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const { parameters, provenance } = shown;
  const caller = callerWarning(g.catalogue, act, g.arn, shown.resolution);
  const showUrl = templateUrlOf(g, template.sha256);
  if (showUrl === null) {
    deps.stderr(`${noReleaseLines(g, act).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const showCreation = creationOf(g, deps, act, template, parameters);
  const showPreview = previewOf(g, deps, showTransport, parameters);
  const prepared = await preparePlan(
    {
      aws: g.aws,
      resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
      journal: g.journal,
      verify: () => Promise.reject(new Error("show never verifies")),
      now: () => new Date(deps.now?.() ?? Date.now()),
      sleep: deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
      out: display,
      profile: g.session.profile,
    },
    {
      act,
      parameters,
      templateUrl: showUrl,
      watch: watchPlanOf(g),
      templateSha256: template.sha256,
      ...(showCreation === undefined ? {} : { creation: showCreation }),
      ...(showTransport.kind === "gate"
        ? {
            failedCreate:
              deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] === undefined
                ? ("gate" as const)
                : ("stopped-install" as const),
          }
        : {}),
      ...(showPreview === undefined ? {} : { preview: showPreview }),
    },
  );
  if (!prepared.ok) {
    deps.stderr(`${prepared.lines.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const failedShown = prepared.prepared.failedCreate;
  if (failedShown !== undefined) display(`${failedCreateLines(failedShown).join("\n")}\n\n`);

  if (provenance.length > 0) display(`${provenance.join("\n")}\n`);
  if (caller.length > 0) display(`${caller.join("\n")}\n\n`);
  display(
    `${renderCard({
      act: prepared.prepared.act,
      ...(prepared.prepared.update === undefined ? {} : { update: prepared.prepared.update }),
      total: g.catalogue.acts.length,
      priceRegion: g.session.region,
      actor: printable(g.arn),
      sessionNote: sessionNote(g, deps.env, now),
      sessionWarning: recordedExpiryWarning(g.session, now),
      columns: setupColumns(deps),
      release: g.catalogue.release,
      capabilitiesSha256: g.capabilitiesSha256,
      actsSha256: g.catalogue.sha256,
      planSha256: prepared.prepared.planSha256,
      parameters: journalParameters(prepared.prepared.plan.parameters, prepared.prepared.noEcho),
      templateUrl: prepared.prepared.templateUrl,
      templateSha256: template.sha256,
      warnings,
      estateNotes: [
        ...estateNotes(g, act, shown.resolution),
        ...(act.id === ACT.cluster
          ? nodeForecastLines(prepared.prepared.plan.parameters, await readNodeScheduling(deps, g))
          : []),
        // A18 after genesis: the administrator's door, as the card says.
        ...(showTransport.kind === "door" ? [showTransport.ops.residual] : []),
      ],
      ...(prepared.prepared.plan.creation === undefined ? {} : { creation: prepared.prepared.plan.creation }),
      long: parsed.long,
      ...(g.hosting === "ecs" ? { hosting: "ecs" as const } : {}),
    })}\n`,
  );
  display(
    [
      "Nothing has been created by reading this. The change set is made when you approve the step, not before.",
      ...approvalCommandLines(
        act.id,
        prepared.prepared.planSha256,
        parsed.parameters,
        prepared.prepared.noEcho,
        releaseOf(deps, parsed),
      ),
      "",
    ].join("\n"),
  );
  g.journal.append(
    { act_id: act.id, event: "shown", plan_sha256: prepared.prepared.planSha256, status: "card" },
    new Date(now),
  );
  return ExitCode.OK;
}

// sha null: nothing to approve.
type PerformedPlan =
  | {
      ok: true;
      sha: Sha256Hex | null;
      lines: readonly string[];
      gatePlanned: boolean;
      review?: GateReview;
      warning?: string;
    }
  | { ok: false; lines: readonly string[]; code: number };

/** Bound to release, account and region. */
function watchPlanOf(g: Ground) {
  return { watch_scope: g.answers.watchScope, organization_id: g.orgId };
}

function performedSha(g: Ground, deps: SetupDeps, act: Act, changes: JsonValue): Sha256Hex {
  return performedPlanSha256({
    act: act.id,
    release_sha256: releaseShaOf(g, deps) ?? "",
    account: g.account,
    region: g.session.region,
    changes,
    ...watchPlanOf(g),
  });
}

function gateApprovalSha(g: Ground, deps: SetupDeps, act: Act, gateSha: string): Sha256Hex {
  return performedSha(g, deps, act, { gate_plan_sha256: gateSha });
}

function rowJson(r: ChangeRow): JsonValue {
  return { action: r.action, logical_id: r.logicalId, resource_type: r.resourceType, replacement: r.replacement };
}

/** A06c's gate change: the values and AWS's change list. */
function a06cGateChange(c: {
  stack: string;
  set: Readonly<Record<string, string>>;
  rows: readonly ChangeRow[];
  review?: GateReview;
}): JsonValue {
  return {
    stack: c.stack,
    set: { ...c.set },
    rows: c.rows.map(rowJson),
    ...(c.review && { gate_hash: c.review.gateHash, fields: c.review.fields }),
  };
}

/** The gate's chart plan: every field it answered, each object as planned. */
function kubePlanJson(plan: HeadKubePlanView): JsonValue {
  return { ...plan, objects: plan.objects.map((o) => ({ ...o })) };
}

/** A17b/A17c: the facts rung on and the stacks the readback holds the act to. */
function bellChanges(id: "A17b" | "A17c", facts: DefendBellFacts): { changes: JsonValue; lines: readonly string[] } {
  const plan = defendBellPlan(id, facts);
  return {
    changes: {
      facts: {
        hub_account: facts.hub_account,
        home_region: facts.home_region,
        own_cluster_arn: facts.own_cluster_arn,
        clusters: [...facts.clusters],
      },
      stacks: plan.changes.map((c) => ({ stack: c.stack, region: c.region, holds: c.holds })),
    },
    lines: plan.lines,
  };
}

/** What a performed act changes, read now and hashed for `show`; A06c and A11 plans apply nothing. */
async function performedPlan(
  deps: SetupDeps,
  g: Ground,
  act: Act,
  done: boolean,
  long = false,
): Promise<PerformedPlan> {
  const refused = (lines: readonly string[], code: number = ExitCode.CONFIG_INVALID): PerformedPlan => ({
    ok: false,
    lines,
    code,
  });
  switch (act.id) {
    case ACT.bootstrap: {
      const ready = await a02Ready(deps, g);
      if (!ready.ok) return refused(ready.lines);
      const plan = a02Plan(ready.ready.port.release.verified, ready.ready.values, {
        release: ready.ready.port.release,
        generation: ready.ready.generation,
        account: g.account,
        region: g.session.region,
        partition: partitionOf(g.arn),
        long,
      });
      if (!plan.ok) return refused([`A02 cannot start: ${plan.unread}. Nothing was written.`]);
      return {
        ok: true,
        sha: performedSha(g, deps, act, plan.changes),
        lines: [
          "A02 reads:",
          ...ready.ready.values.notes.map((n) => `  ${n}`),
          ...(ready.ready.passRole.warning ? [] : [ready.ready.passRole.detail]),
          "",
          ...plan.lines,
        ],
        ...(ready.ready.passRole.warning ? { warning: ready.ready.passRole.detail } : {}),
        gatePlanned: false,
      };
    }
    case ACT.stock: {
      const ready = await a03Ready(deps, g);
      if (!ready.ok) return refused(ready.lines);
      const plan = a03Plan(ready.ready.dir, ready.ready.bucket, ready.ready.stored, ready.ready.installId);
      if (!plan.ok) return refused([`A03 cannot start: ${plan.unread}. Nothing was put.`]);
      return { ok: true, sha: performedSha(g, deps, act, plan.changes), lines: plan.lines, gatePlanned: false };
    }
    case ACT.gateLearnsHub: {
      const ready = await a06cReady(deps, g);
      if (!ready.ok) return refused(ready.lines);
      if (ready.recovery) {
        const p = await a06cRecoveryPlan(g.aws);
        if (!p.ok) return refused([`A06c stopped: ${p.detail}. Nothing was written.`]);
        return {
          ok: true,
          sha: performedSha(g, deps, act, a06cRecoveryChanges(p)),
          lines: p.already
            ? [`${p.stack} already names the hub's ledger bucket ${p.to}; A06c changes nothing.`]
            : [
                `${p.stack} takes AuthorityBucket = ${p.to} (it names ${p.held === "" ? "none" : p.held}), through the account`,
                "administrator's own session after the first signature. AWS's change list is printed before it executes, and A06c stops if",
                "AWS would remove or replace anything, or change anything for a reason other than AuthorityBucket.",
              ],
          gatePlanned: false,
        };
      }
      let review: GateReview | undefined;
      const seen: JsonValue[] = [];
      const lines: string[] = [];
      const out = await runA06c({
        ...ready.run,
        confirm: (c) => {
          lines.push(...a06cChangeLines(c));
          seen.push(a06cGateChange(c));
          review = c.review;
          return Promise.resolve(false);
        },
      });
      if (out.state === "refused") return refused(a06cLines(out));
      return {
        ok: true,
        sha: performedSha(g, deps, act, { transport: "gate", stacks: seen }),
        lines: seen.length === 0 ? ["A06c finds both bootstrap stacks already holding the hub's values."] : lines,
        gatePlanned: seen.length > 0,
        ...(review && { review }),
      };
    }
    case ACT.ecsDeploy:
      return closePlan(deps, g, act);
    case ACT.deploy: {
      if (done) return closePlan(deps, g, act);
      const ready = await a11Ready(deps, g);
      if (!ready.ok) return refused(ready.lines);
      const planned: JsonValue[] = [];
      const lines: string[] = [];
      const out = await runA11({
        gate: ready.gate,
        releaseSha256: ready.releaseSha256,
        confirm: (plan) => {
          lines.push(...a11PlanLines(plan));
          planned.push(kubePlanJson(plan));
          return Promise.resolve(false);
        },
      });
      const kube = planned[0];
      if (out.state === "refused" || kube === undefined) {
        return refused(
          out.state === "refused" ? a11RefusalLines(out, g.answers.cluster, releaseOf(deps)) : ["Nothing was applied."],
        );
      }
      return { ok: true, sha: performedSha(g, deps, act, { kube_plan: kube }), lines, gatePlanned: true };
    }
    case ACT.defendHands:
    case ACT.defendClusters: {
      const ready = await bellReady(deps, g);
      if (!ready.ok) return refused([`${act.id} is refused: ${ready.why}. Nothing was submitted.`]);
      const bell = bellChanges(act.id, ready.facts);
      return { ok: true, sha: performedSha(g, deps, act, bell.changes), lines: bell.lines, gatePlanned: false };
    }
    default:
      return refused([`${act.id} is not a step setup performs.`], ExitCode.USAGE);
  }
}

// Planned in the window; applies nothing.
async function closePlan(deps: SetupDeps, g: Ground, act: Act): Promise<PerformedPlan> {
  const ready = await closeReady(deps, g);
  if (!ready.ok) {
    return ready.state === "nothing"
      ? { ok: true, sha: null, lines: ready.lines, gatePlanned: false }
      : { ok: false, lines: ready.lines, code: ready.state === "held" ? ExitCode.FAILED : ExitCode.CONFIG_INVALID };
  }
  let card: PerformedPlan | undefined;
  const out = await closeBootstrap({
    ...ready.run,
    confirm: (rows, review, changed) => {
      card = {
        ok: true,
        sha: performedSha(g, deps, act, closeChanges(rows, review, changed)),
        lines: closeChangeLines(rows, g.hosting, changed),
        review,
        gatePlanned: true,
      };
      return Promise.resolve(false);
    },
  });
  if (out.state === "already") return { ok: true, sha: null, lines: CLOSED_LINES, gatePlanned: false };
  return card ?? { ok: false, lines: closeBootstrapLines(out, g.hosting), code: ExitCode.FAILED };
}

/** A06c's recovery: the gate's AuthorityBucket from what it names to the hub's. */
function a06cRecoveryChanges(p: { stack: string; held: string; to: string; already: boolean }): JsonValue {
  return {
    transport: "recovery",
    stacks: p.already ? [] : [{ stack: p.stack, set: { AuthorityBucket: p.to }, from: p.held }],
  };
}

// `setup show --step` for a performed act: the card, its AWS changes, and the hash `setup do` binds.
async function showPerformed(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  { act, done }: { act: Act; done: boolean },
  warnings: readonly string[],
  now: number,
): Promise<number> {
  const planned = await performedPlan(deps, g, act, done, parsed.long);
  if (!planned.ok && act.id === ACT.deploy) {
    deps.stderr(`${planned.lines.join("\n")}\n`);
    return planned.code;
  }
  deps.stdout(
    `${renderCard({
      act,
      total: g.catalogue.acts.length,
      priceRegion: g.session.region,
      actor: printable(g.arn),
      sessionNote: sessionNote(g, deps.env, now),
      sessionWarning: recordedExpiryWarning(g.session, now),
      columns: setupColumns(deps),
      release: g.catalogue.release,
      capabilitiesSha256: g.capabilitiesSha256,
      actsSha256: g.catalogue.sha256,
      ...(planned.ok && planned.sha !== null
        ? {
            planSha256: planned.sha,
            approvalCommand: `${performedDoLine(act.id, planned.sha, releaseOf(deps, parsed))}`,
          }
        : {}),
      ...(planned.ok
        ? { performedChanges: planned.lines }
        : { cannotRun: planned.lines.join(" "), performedChanges: [] }),
      ...(planned.ok && planned.sha === null ? { nothingToApprove: true as const } : {}),
      warnings: [...warnings, ...(planned.ok && planned.warning !== undefined ? [`! ${planned.warning}`] : [])],
      estateNotes: planned.ok
        ? [
            planned.gatePlanned
              ? "The install service planned this in its bootstrap window and applied nothing; approving it plans again, and another plan is another hash."
              : "Nothing has been changed by reading this.",
          ]
        : [],
      long: parsed.long,
      ...(g.hosting === "ecs" ? { hosting: "ecs" as const } : {}),
    })}\n`,
  );
  if (!planned.ok) {
    deps.stderr(`${wrapLines(planned.lines, setupColumns(deps)).join("\n")}\n`);
    return planned.code;
  }
  if (planned.sha === null) {
    g.journal.append({ act_id: act.id, event: "shown", status: "card" }, new Date(now));
    return ExitCode.OK;
  }
  g.journal.append(
    {
      act_id: act.id,
      event: "shown",
      plan_sha256: planned.sha,
      status: "card",
      ...(planned.review && {
        parameters: Object.fromEntries(
          Object.entries(planned.review.fields).map(([name, sha256]) => [name, { noEcho: true as const, sha256 }]),
        ),
        release: { gate_plan_sha256: planned.review.gateHash },
      }),
    },
    new Date(now),
  );
  return ExitCode.OK;
}

function reviewedGate(g: Ground, parsed: Parsed, act: Act) {
  return parsed.go === undefined && parsed.planSha !== undefined
    ? g.journal
        .lines()
        .filter(
          (line) =>
            line.event === "shown" &&
            line.act_id === act.id &&
            line.plan_sha256 === parsed.planSha &&
            line.gate_plan_sha256 !== undefined,
        )
        .at(-1)
    : undefined;
}

function compareGateFields(deps: SetupDeps, approved: ReturnType<typeof reviewedGate>, review: GateReview): boolean {
  if (!approved) return true;
  const fields = approved.parameters ?? {};
  const differences = [...new Set([...Object.keys(fields), ...Object.keys(review.fields)])].filter((name) => {
    const previous = fields[name];
    return typeof previous !== "object" || previous.sha256 !== review.fields[name];
  });
  if (differences.length)
    deps.stderr(
      `The plan changed since that hash was taken: ${differences.map((n) => printable(n)).join(", ")}. Read the step again. Nothing was applied.\n`,
    );
  return differences.length === 0;
}

// Null when the flags approve the hash of what is about to run, else the exit.
function flagsApprove(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  act: Act,
  sha: Sha256Hex,
  changes?: JsonValue,
  step: string = act.id,
): number | null {
  if (parsed.go !== undefined) {
    if (!parsed.go.check(step, { changes: changes ?? null })) return ExitCode.CONFIG_INVALID;
    g.journal.append(
      { act_id: act.id, event: "approved", plan_sha256: sha, status: "go" },
      new Date(deps.now?.() ?? Date.now()),
    );
    return null;
  }
  const approval = checkApprovalFlags(act, sha, parsed);
  if (!approval.approved) {
    deps.stderr(`${approval.lines.join("\n")}\n`);
    return approval.exitCode ?? ExitCode.USAGE;
  }
  g.journal.append(
    { act_id: act.id, event: "approved", plan_sha256: sha, status: "flags" },
    new Date(deps.now?.() ?? Date.now()),
  );
  return null;
}

// `setup do --step` for a performed act: the walk's step, confirmed by the approved hash; nothing written before
// that hash matches what is about to run.
async function doPerformed(deps: SetupDeps, g: Ground, parsed: Parsed, act: Act): Promise<number> {
  const say = (lines: readonly string[]): void => deps.stdout(`${lines.join("\n")}\n`);
  const fail = (lines: readonly string[], code: number = ExitCode.CONFIG_INVALID): number => {
    deps.stderr(`${lines.join("\n")}\n`);
    return code;
  };
  // Answered with the act id: the hash already approved exactly this.
  const byHash = (): Promise<string> => Promise.resolve(act.id);
  if (g.hosting === "ecs" && (act.id === ACT.bootstrap || act.id === ACT.stock)) {
    const ready =
      act.id === ACT.bootstrap
        ? await ecsA02Walk(deps, g, byHash, say, parsed.go?.installerMfaWindow, parsed.go)
        : await ecsA03Walk(deps, g, byHash, say);
    if (!ready.ok) return fail([ready.why]);
    const stopped = flagsApprove(deps, g, parsed, act, ready.sha, ready.changes);
    if (stopped !== null) return stopped;
    let stock: import("./stock.js").WalkStockProof | undefined;
    if (act.id === ACT.stock && parsed.go?.runtimeApproval) {
      const objectPlan = z.object({ objects: z.array(z.object({ key: z.string() })) }).parse(ready.changes);
      try {
        stock = {
          bucket: await readWalkReleaseBucket(g, deps, parsed.go, releaseAtOf(g)?.installId ?? ""),
          keys: new Set(objectPlan.objects.map(({ key }) => key)),
        };
      } catch (error) {
        return fail([safeStackFailureReason(error instanceof Error ? error.message : "A03 release store unread.")]);
      }
    }
    return (await ready.step(stock)) ? ExitCode.OK : ExitCode.FAILED;
  }
  switch (act.id) {
    case ACT.bootstrap: {
      // Under go the setup session's progress line shows the settle; a port printer would preempt it.
      const ready = await a02Ready(
        deps,
        g,
        parsed.go?.installerMfaWindow,
        parsed.go === undefined ? (until) => say(windowSettlingLines(until)) : undefined,
      );
      if (!ready.ok) return fail(ready.lines);
      const plan = a02Plan(ready.ready.port.release.verified, ready.ready.values, {
        release: ready.ready.port.release,
        generation: ready.ready.generation,
        account: g.account,
        region: g.session.region,
        partition: partitionOf(g.arn),
      });
      if (!plan.ok) return fail([`A02 cannot start: ${plan.unread}. Nothing was written.`]);
      const sha = performedSha(g, deps, act, plan.changes);
      const stopped = flagsApprove(deps, g, parsed, act, sha, plan.changes);
      if (stopped !== null) return stopped;
      const out = await a02Run(deps, g, ready.ready, byHash, say, parsed.go);
      if (out.state !== "done") return ExitCode.FAILED;
      if (parsed.go === undefined) {
        if (/^arn:aws[a-z-]*:iam::[0-9]{12}:user\//.test(g.arn)) {
          say(["With an IAM-user key profile, have a fresh MFA code ready."]);
        }
        say([`${setupHint(deps, "go", parsed)}`]);
      }
      return ExitCode.OK;
    }
    case ACT.stock: {
      const ready = await a03Ready(deps, g);
      if (!ready.ok) return fail(ready.lines);
      const plan = a03Plan(ready.ready.dir, ready.ready.bucket, ready.ready.stored, ready.ready.installId);
      if (!plan.ok) return fail([`A03 cannot start: ${plan.unread}. Nothing was put.`]);
      const sha = performedSha(g, deps, act, plan.changes);
      const stopped = flagsApprove(deps, g, parsed, act, sha, plan.changes);
      if (stopped !== null) return stopped;
      let walk: import("./stock.js").WalkStockProof | undefined;
      if (parsed.go?.runtimeApproval) {
        try {
          walk = {
            bucket: await readWalkReleaseBucket(g, deps, parsed.go, ready.ready.installId ?? ""),
            keys: new Set(plan.changes.objects.map(({ key }) => key)),
          };
        } catch (error) {
          return fail([safeStackFailureReason(error instanceof Error ? error.message : "A03 release store unread.")]);
        }
      }
      const out = await walkA03({
        aws: g.aws,
        dir: ready.ready.dir,
        stored: ready.ready.stored,
        installId: ready.ready.installId,
        bucket: ready.ready.bucket,
        account: g.account,
        ask: byHash,
        say,
        ...(walk === undefined ? {} : { walk }),
      });
      return out === null ? ExitCode.FAILED : out.ok ? ExitCode.OK : out.exit;
    }
    case ACT.gateLearnsHub: {
      const ready = await a06cReady(deps, g, parsed.go);
      if (!ready.ok) return fail(ready.lines);
      let stopped: number | null = null;
      let asked = false;
      const card = reviewedGate(g, parsed, act);
      let confirm: A06cDeps["confirm"];
      let approvedRecovery: A06cDeps["approvedRecovery"];
      if (ready.recovery) {
        // The recovery is the administrator's door's own write, so the hash binds what it sets, read now.
        const p = await a06cRecoveryPlan(g.aws);
        if (!p.ok) return fail([`A06c stopped: ${p.detail}. Nothing was written.`]);
        const sha = performedSha(g, deps, act, a06cRecoveryChanges(p));
        stopped = flagsApprove(deps, g, parsed, act, sha);
        if (stopped !== null) return stopped;
        asked = true;
        approvedRecovery = { held: p.held, to: p.to };
        confirm = (c) => {
          say(a06cChangeLines(c));
          deps.recordChanges?.(
            c.stack,
            c.rows.map((row) => row.logicalId),
          );
          return Promise.resolve(true);
        };
      } else {
        // Through the gate the hash covers AWS's change list, taken before apply.
        confirm = (c) => {
          say(a06cChangeLines(c));
          asked = true;
          if (c.review && !compareGateFields(deps, card, c.review)) {
            stopped = ExitCode.CONFIG_INVALID;
            return Promise.resolve(false);
          }
          const changes: JsonValue = {
            transport: "gate",
            stacks: [a06cGateChange(c)],
          };
          const sha = performedSha(g, deps, act, changes);
          stopped = flagsApprove(deps, g, parsed, act, sha, changes);
          if (stopped !== null) return Promise.resolve(false);
          deps.recordChanges?.(
            c.stack,
            c.rows.map((row) => row.logicalId),
          );
          return Promise.resolve(true);
        };
      }
      const out = await runA06c({
        ...ready.run,
        confirm,
        ...(approvedRecovery && { approvedRecovery }),
        wholeInstall: parsed.go !== undefined,
        ...(card?.gate_plan_sha256 && { approvedGateHash: card.gate_plan_sha256 }),
      });
      if (stopped !== null) return stopped;
      // Nothing to change; the approval is still held to that plan.
      if (!asked && out.state === "done") {
        const none = flagsApprove(deps, g, parsed, act, performedSha(g, deps, act, { transport: "gate", stacks: [] }));
        if (none !== null) return none;
      }
      const lines = a06cLines(
        out,
        withSourceProfile(
          releaseCommand("setup", "show", ["--step", "A06c"], releaseOf(deps, parsed)),
          parsed.sourceProfile,
        ),
      );
      if (out.state === "refused" && ready.run.initial !== undefined) deps.stderr(`${lines.join("\n")}\n`);
      else say(["", ...lines]);
      return out.state === "done" ? ExitCode.OK : ExitCode.FAILED;
    }
    case ACT.deploy: {
      const approval = parsed.go?.runtimeApproval?.sha;
      const release = deps.releaseDir?.()?.release.verified.release_sha256;
      const resumePlan = release ? pendingChartPlan(g, approval, release) : undefined;
      if (!resumePlan && A11_DONE((await walkNow(deps, g)).walk)) return doClose(deps, g, parsed, act, say);
      const ready = await a11Ready(deps, g);
      if (!ready.ok) return fail(ready.lines);
      let stopped: number | null = null;
      const chartJournal = (kubePlan: string, status: "chart-started" | "chart-finished") => {
        if (approval === undefined) return;
        g.journal.append(
          {
            act_id: act.id,
            event: status === "chart-started" ? "approved" : "executed",
            plan_sha256: approval,
            release: { release_sha256: ready.releaseSha256, kube_plan_sha256: kubePlan },
            status,
          },
          new Date(deps.now?.() ?? Date.now()),
        );
      };
      const out = await runA11({
        gate: ready.gate,
        releaseSha256: ready.releaseSha256,
        ...(resumePlan === undefined ? {} : { resumePlan }),
        confirm: (plan) => {
          say(a11PlanLines(plan));
          const changes: JsonValue = { kube_plan: kubePlanJson(plan) };
          const sha = performedSha(g, deps, act, changes);
          stopped = flagsApprove(deps, g, parsed, act, sha, changes);
          if (stopped !== null) return Promise.resolve(false);
          if (plan.objects.some((row) => row.action === "create")) chartJournal(plan.plan_sha256, "chart-started");
          return Promise.resolve(true);
        },
      });
      if (stopped !== null) return stopped;
      if (out.state === "applied") chartJournal(out.plan_sha256, "chart-finished");
      return a11Outcome(out, g.answers.cluster, say, releaseOf(deps, parsed)) ? ExitCode.OK : ExitCode.FAILED;
    }
    case ACT.defendHands:
    case ACT.defendClusters: {
      const id = act.id;
      return defendBellStep(deps, g, id, say, (facts) =>
        flagsApprove(deps, g, parsed, act, performedSha(g, deps, act, bellChanges(id, facts).changes)),
      );
    }
    default:
      return fail([`${act.id} is not a step setup performs.`], ExitCode.USAGE);
  }
}

async function doClose(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  act: Act,
  say: (lines: readonly string[]) => void,
): Promise<number> {
  const ready = await closeReady(deps, g, parsed.go);
  if (!ready.ok) {
    if (ready.state === "nothing") say(ready.lines);
    else deps.stderr(`${ready.lines.join("\n")}\n`);
    return { nothing: ExitCode.OK, held: ExitCode.FAILED, refused: ExitCode.CONFIG_INVALID }[ready.state];
  }
  const card = reviewedGate(g, parsed, act);
  let stopped: number | null = null;
  const out = await closeBootstrap({
    ...ready.run,
    ...(card?.gate_plan_sha256 && { approvedGateHash: card.gate_plan_sha256 }),
    confirm: (rows, review, changed) => {
      say(closeChangeLines(rows, g.hosting, changed));
      if (!compareGateFields(deps, card, review)) {
        stopped = ExitCode.CONFIG_INVALID;
        return Promise.resolve(false);
      }
      const changes = closeChanges(rows, review, changed);
      const sha = performedSha(g, deps, act, changes);
      stopped = flagsApprove(deps, g, parsed, act, sha, changes, g.hosting === "ecs" ? ECS_CLOSE : CLOSE);
      if (stopped !== null) return Promise.resolve(false);
      deps.recordChanges?.(
        STACK_NAMES.gate,
        rows.map((row) => row.logicalId),
      );
      return proveEmbeddedClose(deps, g);
    },
  });
  if (stopped !== null) return stopped;
  say(out.state === "already" && g.hosting === "eks" ? CLOSED_LINES : closeBootstrapLines(out, g.hosting));
  return out.state === "closed" || out.state === "already" ? ExitCode.OK : ExitCode.FAILED;
}

const EMBEDDING_HOLD = "Embedding in your cluster is not offered in this release; Warden runs in its own network.";

function hasStockedChart(release: ReleaseDirPort["release"]["verified"]): boolean {
  const { chart, files } = release.text;
  return files.some(
    (file) =>
      file.name === chartArchiveName(chart.version) &&
      file.sha256 === chart.tgz_sha256 &&
      isStockedFile(release, file.name),
  );
}

async function proveEmbeddedHands(deps: SetupDeps, g: Ground): Promise<boolean> {
  const network = networkReceiptFor(deps, g);
  const rule = network?.rules.find(({ caller }) => caller === "hands");
  if (!network || !rule) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_UNVERIFIED",
        "CONTINGENT",
        `Run ${eksAccessHint(deps)} to verify the private cluster API paths.`,
        { newline: true },
      ),
    );
    return false;
  }
  const gate = deps.gate?.({ region: g.session.region, account: g.account }) ?? null;
  const result = gate?.executor === "gate" ? await readImagesPolicy(gate, network.release).catch(() => null) : null;
  if (result?.read) return true;
  if (result && (result.code === "GATE_DEPLOY_WINDOW_BUSY" || unresolvedWindow(result.why))) {
    const next = unresolvedWindow(result.why) ? "\n" + shortCommand("setup", "recover", ["--window"]) : "";
    deps.stderr(formatSetupRefusal("GATE_DEPLOY_WINDOW_BUSY", "APPROVED", result.why + next, { newline: true }));
    return false;
  }
  const why = result && !result.read ? ` The install service said: ${result.why}.` : "";
  deps.stderr(
    formatSetupRefusal(
      "EKS_HANDS_API_UNREACHABLE",
      "APPROVED",
      `The install function on ${rule.source} could not reach the private EKS API on TCP 443 at security group ${rule.destination}.${why}\n${eksAccessCommand(network.network_sha256, releaseOf(deps))}`,
      { newline: true },
    ),
  );
  return false;
}

async function proveEmbeddedNodes(deps: SetupDeps, g: Ground): Promise<boolean> {
  const network = networkReceiptFor(deps, g);
  const rule = network?.rules.find(({ caller }) => caller === "node");
  if (!network || !rule) return false;
  const cluster = await clusterOf(g);
  const renew = deps.nodeLeaseRenewal;
  const checkedAt = deps.now?.() ?? Date.now();
  const pause = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const ready =
    cluster &&
    renew &&
    (await embeddedNodesRegistered(g.aws, network, g.answers.cluster, nodeGroupOf(g.answers), async (nodes) => {
      for (let attempt = 0; attempt < 7; attempt++) {
        const leases = await Promise.all(nodes.map((node) => renew(cluster, node)));
        if (leases.every((time) => time !== null && time >= checkedAt && time <= (deps.now?.() ?? Date.now()) + 5000))
          return true;
        if (attempt < 6) await pause(5000);
      }
      return false;
    }).catch(() => false));
  if (!ready) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NODE_API_UNREACHABLE",
        "APPROVED",
        `Nodes on ${rule.source} did not register with the approved interfaces on TCP 443 at security group ${rule.destination}.\n${eksAccessCommand(network.network_sha256, releaseOf(deps))}`,
        { newline: true },
      ),
    );
  }
  return ready === true;
}

async function proveEmbeddedConsole(deps: SetupDeps, g: Ground): Promise<boolean> {
  const network = networkReceiptFor(deps, g);
  if (!network) return false;
  try {
    const cluster = await clusterOf(g);
    const pods = cluster && deps.installPods ? await deps.installPods(cluster) : [];
    const edge = await readEdgeIds(
      readOnlyAws({
        region: g.session.region,
        credentials: credentialsFor(g.session),
        ...(deps.loader === undefined ? {} : { loader: deps.loader }),
      }),
    );
    const ready =
      edge.ok && (await embeddedConsoleHealthy(g.aws, network, edge.ids.tg_console_arn, edge.ids.alb_arn, pods));
    if (ready) return true;
  } catch {
    // A denied or incomplete read cannot qualify the target.
  }
  deps.stderr(
    formatSetupRefusal(
      "EKS_CONSOLE_TARGET_UNREACHABLE",
      "APPROVED",
      `The load balancer on ${network.groups.AlbSecurityGroupId} has no verified healthy console targets on ${network.groups.ConsoleSecurityGroupId} through TCP 8080.\n${eksAccessCommand(network.network_sha256, releaseOf(deps))}`,
      { newline: true },
    ),
  );
  return false;
}

async function proveEmbeddedClose(deps: SetupDeps, g: Ground): Promise<boolean> {
  if (g.hosting !== "eks" || !releaseOffersEks(deps.releaseDir?.()?.release)) return true;
  return (
    (await proveEmbeddedHands(deps, g)) && (await proveEmbeddedNodes(deps, g)) && (await proveEmbeddedConsole(deps, g))
  );
}

function embeddedStackGroups(stack: string | undefined, network: ReturnType<typeof networkReceiptFor>) {
  return stack?.startsWith("wardensec-") && network
    ? administratorNetworkFacts(
        stack.slice("wardensec-".length),
        Object.fromEntries(Object.entries(network.groups).map(([name, id]) => [`Administrator${name}`, id])),
      )
    : {};
}

async function doAct(deps: SetupDeps, g: Ground, parsed: Parsed): Promise<number> {
  const act = actOf(g, parsed.act, deps);
  if (act === null) return ExitCode.USAGE;
  if (useStagedDefend(deps, act)) {
    deps.stdout(stagedDefendNextStep(deps, g));
    return ExitCode.CONFIG_INVALID;
  }
  if (await pullPrerequisiteBlocked(g, deps, act, goReadbackPreflight(g, deps))) return ExitCode.CONFIG_INVALID;
  if (deps.progress !== undefined) deps.progress.act = act.id;
  if (
    act.id === ACT.ecsDeploy &&
    parsed.go === undefined &&
    (reviewedGate(g, parsed, act) || (await closeDue(deps, g, (await walkNow(deps, g)).walk)))
  ) {
    if (deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"]) {
      const prior = g.journal.lines().filter(wholeApproval).at(-1);
      if (
        !prior?.plan_sha256 ||
        prior.plan_sha256 !== parsed.planSha ||
        approvalExpired(Date.parse(prior.ts), deps.now?.() ?? Date.now()) ||
        !isScopedInstaller(g.arn) ||
        !deps.bootstrapSource
      ) {
        deps.stderr(`Close requires the current approved installer session. Run ${goHint(deps, parsed)}.\n`);
        return ExitCode.CONFIG_INVALID;
      }
      return runGoCommand(deps, g, parsed);
    }
    return doClose(deps, g, parsed, act, (lines) => deps.stdout(`${lines.join("\n")}\n`));
  }
  let administratorGroups: Readonly<Record<string, string>> = {};
  if (g.hosting === "eks" && releaseOffersEks(deps.releaseDir?.()?.release)) {
    const network = networkReceiptFor(deps, g);
    const supplied = parsed.parameters;
    if (
      !network ||
      (supplied.VpcId !== undefined && supplied.VpcId !== network.vpcId) ||
      (supplied.ClusterSecurityGroupId !== undefined && supplied.ClusterSecurityGroupId !== network.apiGroup) ||
      (supplied.NodeSubnetIds !== undefined &&
        !supplied.NodeSubnetIds.split(",").every((id) => network.subnets.includes(id))) ||
      Object.keys(network.groups).some((name) => supplied[`Administrator${name}`] !== undefined)
    ) {
      deps.stderr(
        formatSetupRefusal(
          "EKS_NETWORK_UNVERIFIED",
          "CONTINGENT",
          `The step must use the approved network and subnets. Run ${eksAccessHint(deps, parsed)}.`,
          { newline: true },
        ),
      );
      return ExitCode.CONFIG_INVALID;
    }
    administratorGroups = embeddedStackGroups(act.stack?.name, network);
  }
  if (
    g.hosting === "eks" &&
    act.id !== ACT.bootstrap &&
    act.id !== ACT.stock &&
    act.id !== ACT.deploy &&
    releaseOffersEks(deps.releaseDir?.()?.release) &&
    !(await proveEmbeddedHands(deps, g))
  )
    return ExitCode.CONFIG_INVALID;
  if (isPerformedAct(act)) return doPerformed(deps, g, parsed, act);
  if (act.stack === undefined) {
    deps.stderr(
      [
        `${act.id} is ${act.kind === "handoff" ? "somebody else's step" : "a step you do at your own keyboard"}, so there is nothing here for Warden to submit.`,
        `Read it with:  ${releaseCommand("setup", "show", ["--step", act.id], releaseOf(deps))}`,
        `When it is done, \`${setupHint(deps, "plan", parsed)}\` reads your environment and ${act.verifiedBy} says so — nobody has to tell Warden.`,
        "",
      ].join("\n"),
    );
    return ExitCode.USAGE;
  }
  if (!g.catalogue.templates.has(act.id)) {
    deps.stderr(`${act.id} names a stack and this release records no template for it.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const doGate = await a17Gate(deps, g, act, null);
  if (doGate !== null) return doGate === "absent" ? ExitCode.CONFIG_INVALID : doGate;
  // Past its decision, A17 rings the gate's bell, which deploys the Defend stack.
  if (act.id === ACT.defend) return defendBellStep(deps, g, act.id, (lines) => deps.stdout(`${lines.join("\n")}\n`));
  const doTransport = await transportOf(g, deps, act);
  if (doTransport.kind === "refused") {
    deps.stderr(`${act.id}: ${doTransport.why}.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (doTransport.kind === "door") return doThroughDoor(deps, g, parsed, act, doTransport.ops);
  if (doTransport.bootstrap !== true) return doApprovedGatePlan(deps, g, parsed, act, doTransport.client);
  const protectedSetup = deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined;
  const bootstrapSource = protectedSetup
    ? (deps.bootstrapSource?.({
        region: g.session.region,
        account: g.account,
        partition: partitionOf(g.arn),
      }) ?? null)
    : null;
  if (protectedSetup && (!bootstrapSource || parsed.go === undefined)) {
    deps.stderr(
      `${act.id} requires the administrator's approved setup session before founding. Run ${goHint(deps, parsed)}.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  const mismatch = await resumeScopeRefusal(g.aws, g.orgId);
  if (mismatch !== null) {
    deps.stderr(`${mismatch}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const { ZoneA, ZoneB } = parsed.go?.bindings ?? {};
  const asked = await bootstrapAsk(
    g,
    deps,
    act,
    { ...parsed.parameters, ...administratorGroups },
    true,
    ZoneA && ZoneB ? [ZoneA, ZoneB] : undefined,
    parsed.go,
  );
  if (!asked.ok) {
    deps.stderr(`${asked.lines.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const sha = releaseShaOf(g, deps);
  if (sha === null) {
    deps.stderr(
      `${act.id}: no verified release is named for this install, so the install service has nothing to plan.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  if (asked.provenance.length > 0) deps.stdout(`${asked.provenance.join("\n")}\n`);
  // Before genesis the approval binds the card `setup show` printed (from reads only); the gate plans those values,
  // AWS's list is held to the card, and the gate applies.
  let disclosed: Parameters<typeof applyThroughGate>[1]["disclosed"];
  // The update of a stack that exists, or the act itself.
  let declaredAct = act;
  let initial: {
    readonly prepared: Prepared;
    readonly target: NonNullable<Awaited<ReturnType<typeof bootstrapTemplate>>>;
  } | null = null;
  {
    const template = g.catalogue.templates.get(act.id);
    const target =
      bootstrapSource && template && act.stack
        ? await bootstrapTemplate(g, bootstrapSource, act.stack.name, template.sha256)
        : null;
    if (bootstrapSource && target === null) {
      deps.stderr(`${act.id}: The approved setup session could not read this stack's protected release template.\n`);
      return ExitCode.CONFIG_INVALID;
    }
    const doUrl = target?.url ?? (template === undefined ? null : templateUrlOf(g, template.sha256));
    if (template === undefined || doUrl === null) {
      deps.stderr(`${noReleaseLines(g, act).join("\n")}\n`);
      return ExitCode.CONFIG_INVALID;
    }
    const doCreation = creationOf(g, deps, act, template, asked.all);
    const runtimeBytes =
      act.id === ACT.ecsDeploy && bootstrapSource !== null ? signedTemplateOf(deps, template) : undefined;
    const doPreview: Parameters<typeof preparePlan>[1]["preview"] =
      bootstrapSource === null
        ? previewOf(g, deps, doTransport, asked.all)
        : act.id !== ACT.ecsDeploy
          ? undefined
          : async () => {
              try {
                const bytes = runtimeBytes?.();
                if (!bytes) throw new Error("the signed runtime template could not be read");
                const scope = templateScope(g, act);
                const held = await readRuntimeInventory(g.aws, bytes, scope, {
                  ...(deps.sleep ? { sleep: deps.sleep } : {}),
                  resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
                });
                if (held?.Workload !== "off") throw new Error("the A05e network is not ready for workload start");
                const next = { ...asked.all, ...RUNTIME_PLACEHOLDERS };
                return { ok: true, rows: additionRows(runtimeAdditions(bytes, held, next, scope, RUNTIME_PENDING)) };
              } catch (error) {
                return { ok: false, code: "A11e", detail: runtimeInventoryRefusal(error) };
              }
            };
    const prepared = await preparePlan(
      {
        aws: g.aws,
        resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
        ...(bootstrapSource === null ? {} : { templateReader: bootstrapSource.aws }),
        journal: g.journal,
        verify: () => Promise.reject(new Error("the step summary never verifies")),
        now: () => new Date(deps.now?.() ?? Date.now()),
        sleep: deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
        out: deps.stdout,
        profile: g.session.profile,
      },
      {
        act,
        parameters: asked.all,
        templateUrl: doUrl,
        watch: watchPlanOf(g),
        templateSha256: template.sha256,
        ...(doCreation === undefined ? {} : { creation: doCreation }),
        failedCreate: bootstrapSource === null ? "gate" : "stopped-install",
        ...(doPreview === undefined ? {} : { preview: doPreview }),
      },
    );
    if (!prepared.ok) {
      deps.stderr(`${prepared.lines.join("\n")}\n`);
      return ExitCode.CONFIG_INVALID;
    }
    if (parsed.go !== undefined) {
      if (prepared.prepared.failedCreate !== undefined) {
        deps.stderr(`${act.id} found a failed stack that needs a separate review. Run ${releaseCommand("setup", "show", ["--step", act.id], releaseOf(deps))}. Nothing was submitted.
`);
        return ExitCode.CONFIG_INVALID;
      }
      const view = {
        template_sha256: template.sha256,
        parameters: prepared.prepared.plan.parameters,
        creation:
          prepared.prepared.update?.rows ??
          prepared.prepared.plan.creation?.map((r) => ({
            logicalId: r.logicalId,
            resourceType: r.type,
            action: "Add",
            replacement: "" as const,
          })),
      };
      if (!parsed.go.check(act.id, view)) return ExitCode.CONFIG_INVALID;
    } else {
      const approval = checkApprovalFlags(act, prepared.prepared.planSha256, {
        ...parsed,
        to: releaseOf(deps, parsed),
      });
      if (!approval.approved) {
        deps.stderr(`${approval.lines.join("\n")}\n`);
        return approval.exitCode ?? ExitCode.USAGE;
      }
    }
    const failed = prepared.prepared.failedCreate;
    disclosed = {
      existingResources: prepared.prepared.existingResources,
      ...(prepared.prepared.plan.creation === undefined
        ? {}
        : {
            creation: prepared.prepared.plan.creation,
            expected: {
              template: template.sha256,
              parameters: prepared.prepared.plan.parameters,
              defaults: defaultsOf(deps, template),
            },
          }),
      ...(prepared.prepared.plan.gateFields && { gateFields: prepared.prepared.plan.gateFields }),
      ...(failed === undefined ? {} : { recoverStackId: failed.stackId }),
    };
    declaredAct = prepared.prepared.act;
    if (target !== null) initial = { prepared: prepared.prepared, target };
  }
  const doSleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  // The planned signing is found or made only now, held to the plan.
  const settled = await paramsAfterApproval(asked, (lines) => deps.stdout(`${lines.join("\n")}\n`));
  if (!settled.ok) {
    const detail = settled.lines.join("\n");
    if (settled.retry) {
      const body =
        parsed.go?.resume === undefined ? detail : `${detail}\nResume this approved plan with:\n${parsed.go.resume}`;
      deps.stderr(formatSetupRefusal("SIGNER_SETTLEMENT_RETRY", "APPROVED", body, { newline: true }));
      return parsed.go === undefined ? ExitCode.RETRY : ExitCode.FAILED;
    }
    deps.stderr(formatSetupRefusal("SIGNER_SETTLEMENT_REFUSED", "APPROVED", detail, { newline: true }));
    return ExitCode.CONFIG_INVALID;
  }
  if (initial !== null && bootstrapSource !== null && parsed.go !== undefined) {
    let parameters = settled.params;
    let derivation = settled.sources ?? {};
    if (act.id === ACT.ecsDeploy) {
      try {
        const approval = parsed.go.runtimeApproval;
        const local = deps.releaseDir?.()?.release;
        const installId = releaseAtOf(g)?.installId;
        if (!approval || !local || !installId) throw new Error("the approved runtime inputs could not be verified");
        const scope = { ...templateScope(g, act), installId };
        const proof = await prepareRuntimeProof({
          inRegion: (region) => inRegion(g.aws, region),
          release: local,
          scope,
          founder: g.answers.firstOperatorEmail,
          approvedEksReaders: approval.readers,
          approveSource: async (name, source) =>
            requireRuntimeSource(g, approval.sha, name, source, undefined, parsed.go?.bindings),
        });
        const runtime = await reviewRuntimeInputs(
          doTransport.client,
          local.verified,
          initial.prepared.plan.template_sha256,
          parameters,
          proof.publication,
        );
        if (!runtime.ok) {
          refuseRuntimeReview(g.journal, deps.stderr, runtime.reason, new Date(deps.now?.() ?? Date.now()));
          return ExitCode.CONFIG_INVALID;
        }
        const proved = await proveRuntimeInputs(g.aws, proof, runtime.derived);
        derivation = proved;
        parameters = { ...parameters, ...proved };
        const template = g.catalogue.templates.get(act.id);
        const bytes = template && signedTemplateOf(deps, template)?.();
        if (!bytes) throw new Error("the signed runtime template could not be read");
        const held = await readRuntimeInventory(g.aws, bytes, scope, {
          ...(deps.sleep ? { sleep: deps.sleep } : {}),
          resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
        });
        if (held?.Workload !== "off") throw new Error("the A05e network is not ready for workload start");
        const values = { ...templateParameterDefaults(bytes), ...initial.prepared.plan.parameters, ...parameters };
        for (const [name, value] of Object.entries(values)) {
          if (name !== "Workload" && !RUNTIME_PENDING.has(name) && value !== held[name])
            throw new Error(`${name} differs from the approved A05e network`);
        }
        const rows = additionRows(
          runtimeAdditions(bytes, held, { ...initial.prepared.plan.parameters, ...parameters }, scope),
        );
        const differences = resourceDifferences(initial.prepared.update?.rows ?? [], rows);
        if (differences.length > 0) throw new Error(differences.join(", "));
      } catch (error) {
        deps.stderr(`${runtimeInventoryRefusal(error, releaseOf(deps, parsed), goLine(undefined, parsed))}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    }
    return applyInitialStack(
      g,
      deps,
      act,
      initial.prepared,
      initial.target,
      bootstrapSource,
      parsed.go,
      parameters,
      derivation,
    );
  }
  if (disclosed?.recoverStackId !== undefined) {
    const removed = await applyThroughGate(
      doTransport.client,
      { act: declaredAct, releaseSha256: sha, keeperParams: settled.params, disclosed },
      { out: (line) => deps.stdout(`${line}\n`), approve: () => Promise.resolve(true) },
    );
    deps.stdout(`${gateActLines(act, removed).join("\n")}\n`);
    if (removed.state !== "recovered") return ExitCode.FAILED;
    const gone = await awaitGateStackGone(g.aws, act, doSleep);
    if (gone !== null) {
      deps.stderr(`${act.id}: ${gone}. Nothing is retried and nothing is undone.\n`);
      return ExitCode.FAILED;
    }
    const { recoverStackId: _removed, ...creation } = disclosed;
    disclosed = creation;
  }
  if (disclosed?.expected)
    disclosed = {
      ...disclosed,
      expected: { ...disclosed.expected, parameters: { ...disclosed.expected.parameters, ...settled.params } },
    };
  let applyStarted = new Date(deps.now?.() ?? Date.now());
  const out = await applyThroughGate(
    doTransport.client,
    {
      act: declaredAct,
      releaseSha256: sha,
      keeperParams: settled.params,
      ...(disclosed === undefined ? {} : { disclosed }),
    },
    {
      out: (line) => deps.stdout(`${line}\n`),
      approve: (_sha, logicalIds) => {
        if (act.stack !== undefined) deps.recordChanges?.(act.stack.name, logicalIds);
        applyStarted = new Date(deps.now?.() ?? Date.now());
        return Promise.resolve(true);
      },
    },
  );
  deps.stdout(`${gateActLines(act, out).join("\n")}\n`);
  if (out.state === "applied")
    journalLandedCode(g.journal, act.id, settled.params, new Date(deps.now?.() ?? Date.now()));
  if (out.state === "applied" && disclosed !== undefined) {
    const end = await awaitGateStack(g.aws, act, {
      sleep: deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
      out: (line) => deps.stdout(`${line}\n`),
      now: () => deps.now?.() ?? Date.now(),
      ...(parsed.go === undefined ? {} : { progress: true as const }),
    });
    if (end.state === "running") {
      deps.stderr(`${stillRunningLines(act, end.line).join("\n")}\n`);
      return ExitCode.PARTIAL;
    }
    if (end.state === "failed") {
      const diagnosis = await bootstrapStackFailure(ecsPullContext(g, deps, act), applyStarted, end.line);
      deps.stderr(`${act.id}: ${diagnosis} Nothing is retried and nothing is undone.\n`);
      return ExitCode.FAILED;
    }
  }
  return out.state === "applied" ? ExitCode.OK : ExitCode.FAILED;
}

async function doApprovedGatePlan(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  act: Act,
  client: GateClient,
): Promise<number> {
  const guide = keeperDeploymentGuide(deps, act);
  if (guide !== null) {
    deps.stderr(`${guide}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const card = g.journal
    .lines()
    .filter((line) => line.act_id === act.id && line.status === "gate-card")
    .at(-1);
  const gateSha = card?.plan_sha256;
  const show = `${releaseCommand("setup", "show", ["--step", act.id], releaseOf(deps, parsed))}`;
  if (gateSha === undefined || parsed.go !== undefined) {
    deps.stderr(
      `${WATCH_APPROVAL_CHANGE} Read the install service's current plan with \`${show}\`. Nothing was applied.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  if (!(await stillApprovedScope(deps, g))) return ExitCode.CONFIG_INVALID;
  const approvalSha = gateApprovalSha(g, deps, act, gateSha);
  const approved = flagsApprove(deps, g, parsed, act, approvalSha);
  if (approved !== null) return approved;
  const out = await client.send({ op: "apply", plan_sha256: gateSha });
  if (!out.ok && out.awsError !== undefined) {
    const lines = awsFailureLines(`${act.id} ${act.title}`, out.awsError, {
      command: "setup",
      resume: `\`${doContinuationLine(deps, parsed, act.id, approvalSha)}\``,
      remove: "`warden uninstall`",
    });
    g.journal.append(
      { act_id: act.id, event: "failed", reason: lines.slice(0, 4).join(" ") },
      new Date(deps.now?.() ?? Date.now()),
    );
    deps.stderr(`${lines.join("\n")}\n`);
    return ExitCode.FAILED;
  }
  if (!out.ok || out.op !== "apply") {
    const why = out.ok ? "the install service did not answer an apply" : printable(out.detail, 600);
    deps.stderr(`${act.id}: ${why}. Read the current plan with \`${show}\`.\n`);
    return ExitCode.FAILED;
  }
  deps.stdout(`${act.id}: the install service applied plan ${gateSha.slice(0, 16)} to ${act.stack?.name}.\n`);
  return ExitCode.OK;
}

// A18 after genesis: the `--plan-sha` plan, through the administrator's door.
async function doThroughDoor(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  act: Act,
  ops: LocalStackOps,
): Promise<number> {
  const off = await doorReleaseRefusal(g, deps, act.id);
  if (off !== null) {
    deps.stderr(`${off.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const prepared = await doorPrepare(g, deps, act, parsed.parameters, true);
  if (!prepared.ok) {
    deps.stderr(`${prepared.lines.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (prepared.provenance.length > 0) deps.stdout(`${prepared.provenance.join("\n")}\n`);
  const approval = checkApprovalFlags(act, prepared.prepared.planSha256, { ...parsed, to: releaseOf(deps, parsed) });
  if (!approval.approved) {
    deps.stderr(`${approval.lines.join("\n")}\n`);
    return approval.exitCode ?? ExitCode.USAGE;
  }
  // executeAct prints ops.residual before AWS is asked.
  const outcome = await executeThroughDoor(
    g,
    deps,
    ops,
    prepared.prepared,
    approval.how,
    undefined,
    false,
    doContinuationLine(deps, parsed, act.id, prepared.prepared.planSha256),
  );
  if (
    outcome.state === "unknown" &&
    /^(?:CFN_OUTCOME_UNKNOWN|BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH):/.test(outcome.reason)
  )
    deps.stderr(
      `Resume this approved step with:\n${doContinuationLine(deps, parsed, act.id, prepared.prepared.planSha256)}\n`,
    );
  switch (outcome.state) {
    case "done":
    case "already":
      return ExitCode.OK;
    case "replanned":
      return ExitCode.CONFIG_INVALID;
    default:
      return ExitCode.FAILED;
  }
}

/**
 * Before genesis, for an existing stack: the gate plans (reads, never applies) the change set with setup's values,
 * and that list is the act's declaration (update-declaration.ts). An act with a value still planned (a signer not
 * yet made) keeps the template's declaration.
 */
function previewOf(
  g: Ground,
  deps: SetupDeps,
  transport: { readonly kind: string; readonly client?: GateClient; readonly bootstrap?: boolean },
  values: Readonly<Record<string, string>>,
): PrepareInput["preview"] {
  if (transport.kind !== "gate" || transport.bootstrap !== true || transport.client === undefined) return undefined;
  const releaseSha256 = releaseShaOf(g, deps);
  if (releaseSha256 === null) return undefined;
  const keeperParams = Object.fromEntries(Object.entries(values).filter(([k]) => !FACT_PARAMETERS.includes(k)));
  if (Object.values(keeperParams).some(isPlannedSigned)) return undefined;
  const client = transport.client;
  return ({ act }) => previewThroughGate(client, { releaseSha256, stack: act.stack?.name ?? "", keeperParams });
}

/** What setup asks the gate to plan; after genesis nothing (the gate plans from its fold). */
async function bootstrapAsk(
  g: Ground,
  deps: SetupDeps,
  act: Act,
  extra: Readonly<Record<string, string>>,
  bootstrap: boolean,
  approvedEcsZones?: readonly [string, string],
  approval?: NonNullable<Parsed["go"]>,
): Promise<
  | {
      ok: true;
      params: Record<string, string>;
      provenance: string[];
      /** Every value and its source: the walk's card. */
      all: Record<string, string>;
      resolution: Resolution | null;
      /** A10's planned signer values made real after approval; null when none. */
      settle: (() => Promise<Settled>) | null;
    }
  | { ok: false; lines: readonly string[] }
> {
  if (!bootstrap) return { ok: true, params: {}, provenance: [], all: {}, resolution: null, settle: null };
  const values = await actValues(g, deps, act, extra, true, approvedEcsZones, approval);
  if (values.missingTyped.length > 0) return { ok: false, lines: typedRefusal(act, values.missingTyped) };
  if (values.unreadBlocking.length > 0) return { ok: false, lines: unreadRefusal(act, values.unreadBlocking) };
  // Facts are the gate's own reads, never a request's.
  const params = Object.fromEntries(Object.entries(values.parameters).filter(([k]) => !FACT_PARAMETERS.includes(k)));
  return {
    ok: true,
    params,
    provenance: values.provenance,
    all: values.parameters,
    resolution: values.resolution,
    settle: values.settle,
  };
}

// After approval: the card's parameters, with A10's planned signer key and digest replaced by the signing found or
// made now and held to the plan. A planned value is never sent.
async function paramsAfterApproval(
  asked: {
    params: Record<string, string>;
    settle: (() => Promise<Settled>) | null;
  },
  say: (lines: readonly string[]) => void,
): Promise<
  | {
      ok: true;
      params: Record<string, string>;
      sources?: Readonly<Record<string, string>>;
    }
  | Extract<Settled, { ok: false }>
> {
  const settled = await asked.settle?.();
  if (settled?.ok === false) return settled;
  const params = { ...asked.params, ...settled?.values };
  const stillPlanned = Object.entries(params)
    .filter(([, v]) => isPlannedSigned(v))
    .map(([k]) => k);
  if (stillPlanned.length > 0)
    return {
      ok: false,
      lines: [`${stillPlanned.join(", ")} would still be a planned value. Nothing was submitted.`],
    };
  if (settled === undefined) return { ok: true, params };
  say(settled.lines);
  return { ok: true, params, sources: settled.values };
}

// What answers still need from the estate: region and cluster confirmed, the parent domain's DNS located.
const NEEDS_SESSION = "needs-session";

/** Beside saved answers: what setup go would need that they and this session do not give (operator-sets-notice.ts). */
function noticeOperatorSets(
  deps: SetupDeps,
  parsed: Parsed,
  answers: Parameters<typeof operatorSetsNotice>[0],
  callerArn: string | undefined,
): void {
  const lines = operatorSetsNotice(answers, callerArn, releaseCommand("setup", "answers", [], releaseOf(deps, parsed)));
  if (lines.length > 0) deps.stdout(`${wrapLines(lines, setupColumns(deps)).join("\n")}\n\n`);
}

function eksAnswerNext(deps: SetupDeps, parsed: Parsed): void {
  const width = setupColumns(deps);
  const lines = [
    ...wrapLines(["Next, review the network groups Warden needs in your cluster's VPC:"], width),
    ...commandLines(eksAccessHint(deps, parsed), width, "  "),
    ...wrapLines(["Then read the plan and follow the cluster access steps before approval:"], width),
    ...commandLines(goLine(undefined, parsed), width, "  "),
    "",
  ];
  deps.stdout(lines.join("\n"));
}

function replacementZone(parsed: Parsed) {
  return parsed.command === "answers" ? extractProposedDnsAnswers(parsed.answers, parsed.set).zone : undefined;
}

function answersCommand(
  deps: SetupDeps,
  parsed: Parsed,
  checkedScope?: WatchScope,
  dnsVerified?: boolean,
  callerArn?: string,
  onAnswersWritten?: () => void,
): number | typeof NEEDS_SESSION {
  const io = deps.files ?? nodeJournalIo();
  const dir = journalDirOf(parsed, deps.env);
  const read = readAnswers(dir, io, releaseOf(deps, parsed), replacementZone(parsed));
  const given = Object.entries(parsed.answers).filter(([, v]) => v !== undefined),
    shownPath = hostAnswerPath(dir, deps.env[JOURNAL_HOST_VAR]);
  const ecsOnly = eksOnlyRefusal([...given.map(([key]) => key), ...parsed.set.map(({ key }) => key)]);
  if (ecsOnly !== null) {
    deps.stderr(`${ecsOnly}\n`);
    return ExitCode.CONFIG_INVALID;
  }

  if (given.length === 0 && parsed.set.length === 0) {
    if (!read.ok) {
      deps.stdout(
        `${answerRecoveryLines(read.reason === "absent" ? missingAnswerLinesFor(deps, parsed) : [read.message], parsed, setupColumns(deps))}\n`,
      );
      return read.reason === "absent" ? ExitCode.OK : ExitCode.CONFIG_INVALID;
    }
    deps.stdout(
      [
        `The questions this install was answered with, from ${shownPath}:`,
        "",
        ...answerLines(read.answers),
        "",
        `They are yours: change one with \`${releaseCommand("setup", "answers", ["--set", "<key>=<value>"], releaseOf(deps, parsed))}\`. None of them is in AWS, and`,
        "none of them decides whether a step is done — that is read from your environment on every run.",
        "",
      ].join("\n"),
    );
    return ExitCode.OK;
  }

  // Defaults and found values are overridden only with --expert, held to the same row.
  const unasked = given.map(([key]) => key).filter((key) => needsExpert(key) && key !== "region" && !parsed.expert);
  if (unasked.length > 0) {
    deps.stderr(
      `${unasked.map((key) => flagFor(key as AnswerKey)).join(", ")} ${unasked.length === 1 ? "is" : "are"} not asked: setup finds or defaults ${unasked.length === 1 ? "it" : "them"}. Add --expert to set ${unasked.length === 1 ? "it" : "them"} anyway. Nothing was written.\n`,
    );
    return ExitCode.USAGE;
  }

  if (given.length > 0) {
    const joined = joinSetAnswers(given, parsed.set, parsed.expert);
    if (!joined.ok) {
      deps.stderr(`${joined.message}\n`);
      return joined.usage ? ExitCode.USAGE : ExitCode.CONFIG_INVALID;
    }
    // A file that failed only on a newer question keeps its other answers, so "pass just the new flags" stays true.
    const draft = answersDraft(read, joined.given);
    const missing = ASKED_KEYS.filter((key) => draft[key] === undefined || draft[key] === "");
    if (missing.length > 0) {
      deps.stderr(
        [
          `${missing.length === 1 ? "This EKS choice has" : "These EKS choices have"} no answer yet:`,
          ...missing.map((key) => `  ${flagFor(key).padEnd(24)} ${ANSWER_QUESTIONS[key]}`),
          "Nothing was written.",
          "",
        ].join("\n"),
      );
      return ExitCode.CONFIG_INVALID;
    }
    // Confirmed and found with the session unless held or typed: editing a confirmed set asks AWS nothing.
    const confirmed = [...CONFIRMED_KEYS, ...DISCOVERED_KEYS].every((key) => typeof draft[key] === "string");
    if (!confirmed) return NEEDS_SESSION;
    const validated = Answers.safeParse(draft);
    if (!validated.success) {
      const first = validated.error.issues[0];
      deps.stderr(
        `${first?.path.map(String).join(".") ?? "<root>"}: ${first?.message ?? "that value is not accepted"}. Nothing was written.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    if (validated.data.watchScope === "organization" && checkedScope !== "organization") return NEEDS_SESSION;
    if (!dnsVerified && read.ok && (read.replacingZone || hasDnsAnswerChange(read.answers, validated.data)))
      return NEEDS_SESSION;
    writeAnswers(dir, validated.data, io);
    onAnswersWritten?.();
    deps.stdout(`Written to ${shownPath}:\n\n${answerLines(validated.data).join("\n")}\n\n`);
    noticeOperatorSets(deps, parsed, validated.data, callerArn);
    eksAnswerNext(deps, parsed);
    return ExitCode.OK;
  }

  if (!read.ok) {
    deps.stderr(
      `There is nothing to change yet: ${read.reason === "absent" ? `${shownPath} does not exist` : read.message}.\n`,
    );
    return ExitCode.USAGE;
  }
  let answers = read.answers;
  for (const { key, value } of parsed.set) {
    const edited = setAnswer(answers, key, value, { expert: parsed.expert });
    if (!edited.ok) {
      deps.stderr(`${edited.message}\n`);
      return ExitCode.CONFIG_INVALID;
    }
    answers = edited.answers;
  }
  if (answers.watchScope === "organization" && checkedScope !== "organization") return NEEDS_SESSION;
  if (!dnsVerified && (read.replacingZone || hasDnsAnswerChange(read.answers, answers))) return NEEDS_SESSION;
  writeAnswers(dir, answers, io);
  onAnswersWritten?.();
  deps.stdout(`Changed in ${shownPath}:\n\n${answerLines(answers).join("\n")}\n\n`);
  noticeOperatorSets(deps, parsed, answers, callerArn);
  eksAnswerNext(deps, parsed);
  return ExitCode.OK;
}

// Region from the session, cluster confirmed (the only one, or --cluster), parent DNS found in Route 53.
async function discoverSetupAnswers(
  deps: SetupDeps,
  parsed: Parsed,
  aws: ReturnType<typeof setupAws>,
  region: string,
): Promise<{ answers: Answers; lines: readonly string[] } | null> {
  const io = deps.files ?? nodeJournalIo();
  const dir = journalDirOf(parsed, deps.env);
  const read = readAnswers(dir, io, releaseOf(deps, parsed), replacementZone(parsed));
  // answersCommand refused every --set this cannot join before the session was asked for.
  const joined = joinSetAnswers(
    Object.entries(parsed.answers).filter(([, v]) => v !== undefined),
    parsed.set,
    parsed.expert,
  );
  if (!joined.ok) {
    deps.stderr(`${joined.message}\n`);
    return null;
  }
  // Each value typed with a flag or --set is held to its own question before discovery; discovery then fills only
  // what was not typed, never an invalid typed value.
  for (const [key, value] of joined.given) {
    const field = (AnswersV2.shape as Readonly<Record<string, z.ZodType | undefined>>)[key];
    const checked = value === undefined || field === undefined ? null : field.safeParse(value);
    if (checked && !checked.success) {
      deps.stderr(
        `${key}: ${checked.error.issues[0]?.message ?? "that value is not accepted"}. Nothing was written.\n`,
      );
      return null;
    }
  }
  const draft = answersDraft(read, joined.given);
  if (typeof draft.region === "string" && draft.region !== region) {
    deps.stderr(
      `Your answers say this install is in ${draft.region} and this session is in ${region}. Run this again with --region ${draft.region}, or in a session there. Nothing was written.\n`,
    );
    return null;
  }
  const typed = Object.fromEntries(joined.given);
  const typedWhere = typed.whereDnsLives;
  const found = await discoverAnswers({
    aws,
    region,
    zone: String(draft.zone),
    ...(typeof typed.cluster === "string" ? { cluster: typed.cluster } : {}),
    ...(typedWhere === "route53-here" || typedWhere === "elsewhere" ? { whereDnsLives: typedWhere } : {}),
  });
  if (!found.ok) {
    deps.stderr(`${found.lines.join("\n")}\n`);
    return null;
  }
  const parsedAnswers = Answers.safeParse({
    ...draft,
    region,
    cluster: typeof typed.cluster === "string" ? typed.cluster : found.cluster,
    whereDnsLives: typeof typedWhere === "string" ? typedWhere : found.whereDnsLives,
  });
  if (!parsedAnswers.success) {
    const first = parsedAnswers.error.issues[0];
    deps.stderr(
      `${first?.path.map(String).join(".") ?? "<root>"}: ${first?.message ?? "that value is not accepted"}. Nothing was written.\n`,
    );
    return null;
  }
  return { answers: parsedAnswers.data, lines: found.lines };
}

function saveDiscoveredAnswers(
  deps: SetupDeps,
  parsed: Parsed,
  dir: string,
  io: JournalIo,
  found: { answers: Answers; lines: readonly string[] },
  callerArn: string,
): void {
  writeAnswers(dir, found.answers, io);
  deps.stdout(
    [
      "Confirmed and found in your environment:",
      ...found.lines,
      "",
      `Written to ${answersPath(dir)}:`,
      "",
      ...answerLines(found.answers),
      "",
      "",
    ].join("\n"),
  );
  noticeOperatorSets(deps, parsed, found.answers, callerArn);
  eksAnswerNext(deps, parsed);
}

async function askSetupAnswers(
  deps: SetupDeps,
  parsed: Parsed,
  saved: Extract<AnswersRead, { ok: false }>,
  aws: SetupAws,
  region: string,
  check: (scope: WatchScope) => Promise<SetupPlacement>,
): Promise<{
  answers: Answers;
  placement: Extract<SetupPlacement, { ok: true }>;
  hosting: HostingKind;
  ecs?: EcsAnswers;
} | null> {
  const prompt = deps.prompt?.();
  if (prompt === undefined) return null;
  try {
    const draft = answersDraft(saved, []);
    const hosting: HostingKind = parsed.hosting === "eks" ? "eks" : DEFAULT_HOSTING;
    let cluster = draft.cluster;
    if (hosting === "eks" && cluster === undefined) {
      const listed = await setupClusters(aws, region);
      if (!listed.ok) {
        deps.stderr(`${listed.lines.join("\n")}\n`);
        return null;
      }
      if (listed.clusters.length === 0) {
        deps.stderr(`No EKS clusters in ${region}. Choose another Region or start a Fargate setup.\n`);
        return null;
      }
      cluster = listed.clusters[0];
      if (listed.clusters.length > 1) {
        cluster = (await prompt.ask(`Choose an EKS cluster (${listed.clusters.join(", ")}): `)).trim();
        if (typeof cluster !== "string" || !listed.clusters.includes(cluster)) {
          deps.stderr("Choose a listed EKS cluster. No answers were saved.\n");
          return null;
        }
      }
      deps.stdout(`Runs in EKS cluster ${cluster} in ${region}.\n`);
    }
    if (hosting === "ecs" && !checkEcsWalkRelease(deps)) return null;
    let scope = WatchScope.safeParse(draft.watchScope ?? "this-account");
    if (hosting === "eks" && draft.watchScope === undefined && (saved.reason !== "absent" || parsed.command === "go")) {
      for (let attempt = 0; attempt < 3; attempt++) {
        const answer = await prompt.ask(`${WATCH_SCOPE_ANSWER} Enter for this-account: `);
        scope = WatchScope.safeParse(answer.trim() || "this-account");
        if (scope.success) break;
        if (attempt < 2) deps.stderr("Choose this-account or organization.\n");
      }
    }
    if (!scope.success) {
      deps.stderr("Choose this-account or organization to continue. Nothing was written.\n");
      return null;
    }
    const placement = await check(scope.data);
    if (!placement.ok) return null;
    const askField = async (key: "zone" | "firstOperatorEmail", question: string) => {
      for (let attempt = 0; attempt < 3; attempt++) {
        const raw = (attempt === 0 ? draft[key] : undefined) ?? (await prompt.ask(question));
        const value = typeof raw === "string" ? normalizeAnswer(key, raw) : "";
        if (AnswersV2.shape[key].safeParse(value).success) {
          if (key !== "zone" || (!/^(console|sign)\./.test(value) && value.split(".").length > 2)) return value;
          const confirm = await prompt.ask(
            `Warden needs a dedicated DNS zone. Delegating a domain you use can disrupt your site or mail. Use console.${value} and sign.${value}? [y/N] `,
          );
          if (/^y(es)?$/i.test(confirm.trim())) return value;
          if (attempt === 2) deps.stderr("No answers were saved.\n");
          continue;
        }
        const hint =
          key === "zone"
            ? (zoneLengthIssue(value) ?? "Enter a console name like wardensec.example.com")
            : "Enter a valid email address like you@example.com";
        deps.stderr(`${hint}.${attempt === 2 ? " No answers were saved." : ""}\n`);
      }
      return null;
    };
    const zone = await askField(
      "zone",
      "Subdomain for Warden (creates console.<name> and sign.<name>, e.g. warden.example.com): ",
    );
    if (zone === null) return null;
    const email = await askField("firstOperatorEmail", "Your email: ");
    if (email === null) return null;
    const retention = draft.stateRetentionDays ?? "30";
    let whereDnsLives = draft.whereDnsLives;
    if (whereDnsLives === undefined) {
      const dns = await discoverSetupDns(aws, zone);
      if (dns.ok) {
        whereDnsLives = dns.whereDnsLives;
        deps.stdout(`${dns.say}\n`);
      } else {
        deps.stderr(`${dns.lines[0]}\n`);
        const choice = await prompt.ask(
          "Where is DNS hosted? Type route53-here for Route 53 in this account, or elsewhere: ",
        );
        const selected = AnswersV2.shape.whereDnsLives.safeParse(choice.trim().toLowerCase());
        if (!selected.success) {
          deps.stderr(
            `Choose route53-here or elsewhere. Resume with \`${releaseCommand("setup", undefined, [], releaseOf(deps, parsed))} --hosting ${hosting} --region ${region}\`.\n`,
          );
          return null;
        }
        whereDnsLives = selected.data;
      }
    }
    const collected = {
      ...draft,
      region: draft.region ?? region,
      zone,
      firstOperatorEmail: email,
      stateRetentionDays: retention,
      watchScope: scope.data,
      whereDnsLives,
    };
    const result =
      hosting === "ecs"
        ? EcsAnswers.safeParse({ ...collected, v: HOSTING_ANSWERS_VERSION, hosting })
        : Answers.safeParse({ ...collected, cluster });
    if (!result.success) {
      const issue = result.error.issues[0];
      const why = issue ? ` (${issue.path.join(".") || "answers"}: ${issue.message})` : "";
      deps.stderr(`Setup could not validate the answers${why}. No answers were saved.\n`);
      return null;
    }
    if ("hosting" in result.data) {
      const read = ecsWalkAnswers(result.data);
      if (!read.ok) {
        deps.stderr(`${read.reason === "absent" ? "No ECS answers were saved." : read.message}\n`);
        return null;
      }
      return { hosting, ecs: result.data, answers: read.answers, placement };
    }
    return { hosting, answers: result.data, placement };
  } finally {
    prompt.close();
  }
}

function skipAct(deps: SetupDeps, g: Ground, parsed: Parsed, wanted: boolean): number {
  const act = actOf(g, parsed.act, deps);
  if (act === null) return ExitCode.USAGE;
  const now = new Date(deps.now?.() ?? Date.now());
  const already = skippedActs(g.journal.lines());
  if (wanted) {
    if (!already.has(act.id)) {
      deps.stdout(`${act.id} was not skipped. Nothing was changed.\n`);
      return ExitCode.OK;
    }
    journalUnskip(g.journal, act, now);
    deps.stdout(`${act.id} — ${act.title} is wanted again. Nothing in AWS changed, because nothing ever did.\n`);
    return ExitCode.OK;
  }
  if (!act.optional) {
    deps.stderr(
      [
        `${act.id} — ${act.title} is not optional in this release, and skipping it would leave the install describing`,
        "something it is not. If you truly do not want it, the honest thing is to stop here rather than to record a",
        "decision Warden would then have to reason around. Nothing was changed.",
        "",
      ].join("\n"),
    );
    return ExitCode.USAGE;
  }
  if (already.has(act.id)) {
    deps.stdout(`${act.id} is already skipped.\n`);
    return ExitCode.OK;
  }
  journalSkip(
    g.journal,
    act,
    now,
    parsed.reason ?? "the operator said they do not want this step; no reason was given",
  );
  deps.stdout(
    [
      `${act.id} — ${act.title} is skipped.`,
      "This is the one thing about an install that no read of AWS can recover, so it is written in your journal and",
      `nowhere else: ${g.journal.file}. Nothing was created, changed or deleted in your account.`,
      `Change your mind with:  ${releaseCommand("setup", "unskip", ["--step", act.id], releaseOf(deps))}`,
      "",
    ].join("\n"),
  );
  return ExitCode.OK;
}

type StepResult =
  | { go: "next" }
  // A local act not yet reported done: the cursor stays. Not a stall.
  | { go: "again" }
  | { go: "stop"; code: number }
  | { go: "quit" };

const WALK_STOPPED = [
  "",
  "Setup stopped.",
  `\`${releaseCommand("setup")}\` reads your environment and starts again at the same place whenever you want it.`,
];

// A performed act in the walk, read before its card: why it cannot run, or the hash `setup do` approves and the
// step on those reads. Null hash where the gate plans (A06c, A11): only `setup show` asks it for a plan to hash.
type PerformedWalk =
  | { ok: false; why: string }
  | { ok: true; sha: Sha256Hex | null; warning?: string; step: () => Promise<boolean> };

async function performedWalk(
  deps: SetupDeps,
  g: Ground,
  act: Act,
  prompt: SetupPrompt,
  say: (lines: readonly string[]) => void,
): Promise<PerformedWalk> {
  const cannot = (lines: readonly string[]): PerformedWalk => ({ ok: false, why: lines.join(" ") });
  switch (act.id) {
    case ACT.bootstrap: {
      if (g.hosting === "ecs") return ecsA02Walk(deps, g, (q) => prompt.ask(q), say);
      const ready = await a02Ready(deps, g);
      if (!ready.ok) return cannot(ready.lines);
      const plan = a02Plan(ready.ready.port.release.verified, ready.ready.values, {
        release: ready.ready.port.release,
        generation: ready.ready.generation,
        account: g.account,
        region: g.session.region,
        partition: partitionOf(g.arn),
      });
      if (!plan.ok) return cannot([`A02 cannot start: ${plan.unread}. Nothing was written.`]);
      return {
        ok: true,
        sha: performedSha(g, deps, act, plan.changes),
        ...(ready.ready.passRole.warning ? { warning: ready.ready.passRole.detail } : {}),
        step: () => a02Step(deps, g, ready.ready, prompt, say),
      };
    }
    case ACT.stock: {
      if (g.hosting === "ecs")
        return ecsA03Walk(
          deps,
          g,
          async (sha) => ((await confirmPlanId(prompt, sha.slice(0, 8))) ? ACT.stock : ""),
          say,
        );
      const ready = await a03Ready(deps, g);
      if (!ready.ok) return cannot(ready.lines);
      const plan = a03Plan(ready.ready.dir, ready.ready.bucket, ready.ready.stored, ready.ready.installId);
      if (!plan.ok) return cannot([`A03 cannot start: ${plan.unread}. Nothing was put.`]);
      const sha = performedSha(g, deps, act, plan.changes);
      return {
        ok: true,
        sha,
        step: () => a03Step(g, ready.ready, sha, prompt, say),
      };
    }
    case ACT.gateLearnsHub: {
      const ready = await a06cReady(deps, g);
      if (!ready.ok) return cannot(ready.lines);
      return { ok: true, sha: null, step: () => a06cStep(ready.run, prompt, say) };
    }
    case ACT.deploy: {
      const ready = await a11Ready(deps, g);
      if (!ready.ok) return cannot(ready.lines);
      return { ok: true, sha: null, step: () => a11Step(ready, g.answers.cluster, prompt, say, releaseOf(deps)) };
    }
    case ACT.defendHands:
    case ACT.defendClusters: {
      const id = act.id;
      const ready = await bellReady(deps, g);
      if (!ready.ok) return cannot([`${id} is refused: ${ready.why}. Nothing was submitted.`]);
      return {
        ok: true,
        sha: performedSha(g, deps, act, bellChanges(id, ready.facts).changes),
        // The bell, once typed, then its readback.
        step: async () => {
          const typed = await prompt.ask(
            `Type ${id} to ring the install service's reconcile trigger for it, anything else to go on: `,
          );
          if (typed.trim() !== id) return false;
          await defendBellStep(deps, g, id, say);
          return true;
        },
      };
    }
    default:
      return cannot([`${act.id} is not a step setup performs.`]);
  }
}

type EcsPerformedWalk =
  | { ok: false; why: string }
  | {
      ok: true;
      sha: Sha256Hex;
      changes: JsonValue;
      step: (stock?: import("./stock.js").WalkStockProof) => Promise<boolean>;
    };

/** ECS A02 inside the walk: the same bootstrap tree, ending in wardensec-gate with Hosting=ecs (src/setup/a02.ts). */
async function ecsA02Walk(
  deps: SetupDeps,
  g: Ground,
  ask: SetupPrompt["ask"],
  say: (lines: readonly string[]) => void,
  installerMfaWindow?: number,
  go?: Parsed["go"],
  onBootstrap?: (values: Extract<A02Values, { ok: true }>) => void,
): Promise<EcsPerformedWalk> {
  const cannot = (lines: readonly string[]): EcsPerformedWalk => ({ ok: false, why: lines.join(" ") });
  const verified = deps.releaseDir?.()?.release.verified ?? null;
  const port =
    deps.bootstrap?.({
      region: g.session.region,
      account: g.account,
      partition: partitionOf(g.arn),
      journalDir: g.journalDir,
      credentials: credentialsFor(g.session),
    }) ?? null;
  if (port === null || verified === null || port.release.verified.release_sha256 !== verified.release_sha256) {
    return cannot(["ECS A02 could not open the administrator bootstrap port for this Region and release."]);
  }
  const ecs = {
    ...(deps.approvedEksReadersSha256 === undefined ? {} : { approvedEksReadersSha256: deps.approvedEksReadersSha256 }),
    port,
    read: g.aws,
    forwardingOrgId: g.orgId,
    defendLicensed: g.defendLicensed,
    ...(g.typedParameters ? { typed: g.typedParameters } : {}),
    answers: g.answers,
    account: g.account,
    callerArn: g.arn,
    ...(installerMfaWindow === undefined ? {} : { installerMfaWindow }),
    ...(g.session.auth === undefined ? {} : { sessionAuth: g.session.auth }),
  };
  if (g.approvedPreflight && !g.approvedBootstrapValues)
    return cannot([
      formatSetupRefusal(
        "GO_APPROVAL",
        "APPROVED",
        `The approved plan has no A02 inputs. Run ${setupHint(deps, "go")} to review the current account.`,
      ),
    ]);
  const reads = { ...port, aws: g.observeCaller(port.aws) };
  const ready = await ecsA02Ready(
    { ...ecs, port: reads },
    false,
    g.approvedBootstrapValues,
    deps.foundationWalk?.approvalSha,
  );
  if (!ready.ok) return cannot(ready.lines);
  onBootstrap?.(ready.values);
  say(ready.lines);
  return {
    ok: true,
    sha: ready.sha,
    changes: ready.changes,
    step: async () => {
      const serialGrant = a02SerialGrant(deps, g, go);
      const result = await runEcsA02(ecs, ready, {
        heldSession: deps.heldSession,
        dnsChanges: dnsChangeJournal(g.journalDir),
        ...a02Resume(go),
        ask,
        ...(deps.foundationWalk === undefined ? {} : { walk: deps.foundationWalk }),
        ...(serialGrant === undefined ? {} : { serialGrant }),
        ...(deps.recordChanges === undefined ? {} : { recordChanges: deps.recordChanges }),
        ...(deps.onDnsHandoff === undefined ? {} : { onDnsHandoff: deps.onDnsHandoff }),
        say,
        ...bootstrapIdInput(g.journalDir, deps.files, deps.approvedReaderInstallId),
        drawBytes: deps.drawBytes ?? ((n) => new Uint8Array(randomBytes(n))),
        sleep: deps.sleep ?? ((ms: number) => new Promise((done) => setTimeout(done, ms))),
      });
      if (result.state !== "done") return false;
      recordInstallerRelease(deps, g.journalDir, verified.text.release, result);
      return true;
    },
  };
}

/** ECS A03 inside the walk: the release and image stock, held to the ECS install service (src/setup/ecs-stock.ts). */
async function ecsA03Walk(
  deps: SetupDeps,
  g: Ground,
  approve: (sha: string) => Promise<string>,
  say: (lines: readonly string[]) => void,
): Promise<EcsPerformedWalk> {
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null || !hasEcsImage(dir.release.verified.text)) {
    return { ok: false, why: ECS_IMAGE_REQUIRED };
  }
  const plan = await ecsStockPlan(g.aws, dir, g.account, g.session.region, g.arn);
  if (!plan.ok) return { ok: false, why: `ECS A03 stopped: ${plan.detail}` };
  say(plan.lines);
  return {
    ok: true,
    sha: plan.sha,
    changes: plan.changes,
    step: async (walk) =>
      (
        await walkA03({
          aws: g.aws,
          dir,
          account: g.account,
          bucket: plan.bucket,
          installId: plan.installId,
          stored: plan.stored,
          verifyStock: true,
          ...(walk === undefined ? {} : { walk }),
          ask: () => approve(plan.sha),
          say,
        })
      )?.ok === true,
  };
}

async function setupWordsDrawn(
  deps: SetupDeps,
  g: Ground,
  act: Act,
  parsed: Parsed,
  say: (lines: readonly string[]) => void,
): Promise<string | null> {
  const probe = await actValues(g, deps, act, parsed.parameters);
  if (
    !probe.unreadBlocking.some((b) => b.unread.source === "genesisCommitment" && b.unread.why.startsWith(NO_COMMITMENT))
  )
    return null;
  const drawn = drawPendingWords({
    journal: g.journal,
    answers: g.answers,
    drawBytes: deps.drawBytes,
    now: () => new Date(deps.now?.() ?? Date.now()),
  });
  const saved = saveSetupWordsOrRefuse(
    () =>
      commitSetupWords({
        dir: g.journalDir,
        key: drawn.commitment,
        lines: drawn.lines,
        files: deps.files,
        explicitPath: parsed.setupWordsFile,
        keep: () => drawn.keep(),
      }),
    releaseCommand("setup", "show", ["--step", act.id], releaseOf(deps, parsed)),
  );
  if (!saved.ok) return saved.refusal;
  say(["", ...setupWordsSavedLines(deps.env[JOURNAL_HOST_VAR] || g.journalDir, saved.name), ""]);
  return null;
}

async function walkOneAct(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  prompt: SetupPrompt,
  progress: WalkProgress,
  line: ActLine,
): Promise<StepResult> {
  const act = line.act;
  if (useStagedDefend(deps, act)) {
    deps.stdout(stagedDefendNextStep(deps, g));
    return { go: "stop", code: ExitCode.OK };
  }
  if (await pullPrerequisiteBlocked(g, deps, act, preflightScreenOf(g, deps)))
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  const nowMs = (): number => deps.now?.() ?? Date.now();
  const now = (): Date => new Date(nowMs());
  const say = (lines: readonly string[]): void => deps.stdout(`${lines.join("\n")}\n`);
  const local = act.stack === undefined;
  const verbose = parsed.long || parsed.verbose;
  const promptView = { optional: act.optional, local, verbose, columns: setupColumns(deps) };
  const showDecision = () => say(actPromptLines(act, promptView));
  const question = actPromptQuestion(act, promptView);
  const retryPrompt = (lines: readonly string[]) => say(verbose ? lines : ["Choose one of the options in the prompt."]);
  const head = headroom(g.session.expiresAt, act.disclosure.typicalMs, nowMs(), isSession(g.arn, deps.env));
  const warnings = actWarnings(line, head.verdict === "tight" || head.verdict === "expired" ? head.sentence : null);

  let yours: readonly string[] = [];
  // A parameter: a local act has no resolution; the stack path passes what it read.
  const card = (
    planSha256: string | null,
    parameters?: Readonly<Record<string, JournalParameter>>,
    template?: { url: string; sha256: string },
    estateNotes: readonly string[] = [],
    cannotRun?: string,
    updated?: { act: Act; view: UpdateView },
    creation?: Readonly<ReturnType<typeof templateResources>>,
  ): string =>
    renderCard({
      act: updated?.act ?? act,
      ...(creation === undefined ? {} : { creation }),
      ...(updated === undefined ? {} : { update: updated.view }),
      total: g.catalogue.acts.length,
      priceRegion: g.session.region,
      actor: printable(g.arn),
      sessionNote: sessionNote(g, deps.env, nowMs()),
      sessionWarning: recordedExpiryWarning(g.session, nowMs()),
      columns: setupColumns(deps),
      release: g.catalogue.release,
      capabilitiesSha256: g.capabilitiesSha256,
      actsSha256: g.catalogue.sha256,
      ...(planSha256 === null ? {} : { planSha256 }),
      ...(parameters === undefined ? {} : { parameters }),
      ...(template === undefined ? {} : { templateUrl: template.url, templateSha256: template.sha256 }),
      warnings,
      estateNotes,
      ...(g.hosting === "ecs" ? { hosting: "ecs" as const } : {}),
      ...(cannotRun === undefined ? {} : { cannotRun }),
      ...(yours.length === 0 ? {} : { yoursIrreversible: yours }),
      long: true,
    });

  progress.act = act.id;

  if (local) {
    const showDetails = () => {
      const sha = performed?.ok === true ? performed.sha : null;
      deps.stdout(`${card(sha, undefined, undefined, [], performed?.ok === false ? performed.why : undefined)}\n`);
      say([
        ...detail.diagnostics,
        ...localActNote(
          act,
          g.catalogue.notes.get(act.id),
          performed === null ? {} : performed.ok ? { planSha256: performed.sha } : { cannotRun: true },
        ),
      ]);
      if (isReleaseAct(act))
        say(publishInstructionLines(g.release, launcherReleaseOf(deps.releaseDir?.() ?? null)?.releaseSha256 ?? null));
    };
    const detail = performedWalkPrompt(prompt, act, verbose, say, showDetails);
    const performed = isPerformedAct(act) ? await performedWalk(deps, g, act, detail.prompt, detail.say) : null;
    const started = now();
    const screen = act.verifiedBy === PREFLIGHT_ROW ? await preflightScreenOf(g, deps, parsed.parameters)() : null;
    if (screen !== null) yours = oneWayChanges(screen);
    if (performed?.ok === true && performed.warning !== undefined) warnings.push(`! ${performed.warning}`);
    if (verbose) showDetails();
    else {
      if (performed?.ok === true) say(walkStep(act));
      else showDecision();
      if (warnings.length > 0) say(warnings);
      if (performed?.ok === false) say([performed.why]);
    }
    g.journal.append({ act_id: act.id, event: "shown", status: act.kind }, now());
    // A00: the one screen, and its outcome line with the refusal's sentence id.
    if (screen !== null) {
      if (verbose || screen.verdict !== "go") say(["", ...preflightLines(screen)]);
      else detail.say(preflightLines(screen));
      journalOutcome(g.journal, {
        act: act.id,
        started,
        finished: new Date(Math.max(now().getTime(), started.getTime())),
        outcome: screen.verdict === "go" ? "verified" : screen.verdict === "refused" ? "refused" : "unknown",
        ...(screen.refusal === null ? {} : { refusal: screen.refusal }),
      });
    }
    if (screen !== null && screen.verdict !== "go") return { go: "stop", code: ExitCode.CONFIG_INVALID };
    // A02, A03, A06c, A11, A17b and A17c: Warden performs each itself.
    if (performed?.ok === true) {
      const applied = await detail.run(performed.step);
      if (detail.stopped()) return { go: "quit" };
      if (applied) return { go: "again" };
    }
    for (;;) {
      const choice = readLocalChoice(await prompt.ask(question), act);
      if (choice.kind === "quit") return { go: "quit" };
      if (choice.kind === "show") {
        showDetails();
        continue;
      }
      if (choice.kind === "again") {
        retryPrompt(choice.lines);
        continue;
      }
      if (choice.kind === "skip") {
        if (!(await stillApprovedScope(deps, g))) return { go: "stop", code: ExitCode.CONFIG_INVALID };
        const skipped = walkSkip(deps, g, act, now());
        if (skipped) return { go: "next" };
        continue;
      }
      say(["Reading your environment again."]);
      return { go: "again" };
    }
  }

  // ---- a stack act: the gate's plan as the card, the typed id, then the gate applies it ----
  // Before genesis too, in the bootstrap window: the workstation holds no CloudFormation write.
  const template = g.catalogue.templates.get(act.id);
  if (template === undefined) {
    deps.stderr(`${act.id} names a stack and this release records no template for it.\n`);
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }
  const walkGate = await a17Gate(deps, g, act, (q) => prompt.ask(q));
  if (walkGate === "absent") return { go: "next" };
  if (walkGate !== null) return { go: "stop", code: walkGate };
  // The readback was the yes; A17 rings the gate's bell and reads back its stack.
  if (act.id === ACT.defend) {
    const code = await defendBellStep(deps, g, act.id, say, undefined, true);
    return code === ExitCode.OK ? { go: "again" } : { go: "stop", code };
  }
  const walkTransport = await transportOf(g, deps, act);
  if (walkTransport.kind === "refused") {
    deps.stderr(`${act.id}: ${walkTransport.why}.\n`);
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }
  // A18 after genesis: the walk never applies it.
  if (walkTransport.kind === "door") {
    say([
      "",
      `${act.id} is a new approver set, started deliberately and never from setup:`,
      `  ${releaseCommand("setup", "show", ["--step", act.id, "--parameter", "GenesisCommitment=<commitment>"], releaseOf(deps, parsed))}`,
      `  ${releaseCommand("setup", "do", ["--step", act.id, "--plan-sha", "<hash>", "--yes", "--parameter", "GenesisCommitment=<commitment>"], releaseOf(deps, parsed))}`,
      "Nothing was submitted.",
    ]);
    return { go: "next" };
  }
  const bootstrap = walkTransport.bootstrap === true;
  const wordsRefusal = bootstrap && act.id === ACT.hub ? await setupWordsDrawn(deps, g, act, parsed, say) : null;
  if (wordsRefusal !== null) {
    deps.stderr(wordsRefusal);
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }
  const asked = await bootstrapAsk(g, deps, act, parsed.parameters, bootstrap);
  if (!asked.ok) {
    deps.stderr(`${asked.lines.join("\n")}\n`);
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }
  const sha = releaseShaOf(g, deps);
  if (sha === null) {
    deps.stderr(
      `${act.id}: no verified release is named for this install, so the install service has nothing to plan.\n`,
    );
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }

  let disclosed: Parameters<typeof applyThroughGate>[1]["disclosed"];
  // The update of a stack that exists, or the act itself.
  let declaredAct = act;
  // Before genesis the card comes from reads only: a change set on a new stack creates its record, so nothing
  // exists until the act id is typed.
  if (bootstrap) {
    if (deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined) {
      deps.stderr(`${act.id} requires the administrator's approved setup session. Run ${goHint(deps, parsed)}.\n`);
      return { go: "stop", code: ExitCode.CONFIG_INVALID };
    }
    const templateUrl = templateUrlOf(g, template.sha256);
    if (templateUrl === null) {
      deps.stderr(`${noReleaseLines(g, act).join("\n")}\n`);
      return { go: "stop", code: ExitCode.CONFIG_INVALID };
    }
    const walkCreation = creationOf(g, deps, act, template, asked.all);
    const walkPreview = previewOf(g, deps, walkTransport, asked.all);
    const prepared = await preparePlan(
      {
        aws: g.aws,
        resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
        journal: g.journal,
        verify: () => Promise.reject(new Error("the step summary never verifies")),
        now,
        sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
        out: (text: string) => deps.stdout(`${text}\n`),
        profile: g.session.profile,
      },
      {
        act,
        parameters: asked.all,
        templateUrl,
        watch: watchPlanOf(g),
        templateSha256: template.sha256,
        ...(walkCreation === undefined ? {} : { creation: walkCreation }),
        failedCreate:
          deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] === undefined
            ? "gate"
            : "stopped-install",
        ...(walkPreview === undefined ? {} : { preview: walkPreview }),
      },
    );
    if (!prepared.ok) {
      deps.stderr(`${prepared.lines.join("\n")}\n`);
      return { go: "stop", code: ExitCode.CONFIG_INVALID };
    }
    const plan = prepared.prepared;
    const resolution = asked.resolution as Resolution;
    const walkCaller = callerWarning(g.catalogue, act, g.arn, resolution);
    if (walkCaller.length > 0) say(walkCaller);
    const notes = [
      ...(plan.failedCreate === undefined ? [] : failedCreateLines(plan.failedCreate)),
      ...estateNotes(g, act, resolution),
      BOOTSTRAP_RESIDUAL,
    ];
    const printCard = (): void => {
      if (asked.provenance.length > 0) say(asked.provenance);
      deps.stdout(
        `${card(
          plan.planSha256,
          journalParameters(plan.plan.parameters, plan.noEcho),
          { url: plan.templateUrl, sha256: template.sha256 },
          notes,
          undefined,
          plan.update === undefined ? undefined : { act: plan.act, view: plan.update },
          plan.plan.creation,
        )}\n`,
      );
    };
    if (verbose) printCard();
    showDecision();
    g.journal.append({ act_id: act.id, event: "shown", plan_sha256: plan.planSha256, status: "card" }, now());
    let typed = false;
    while (!typed) {
      const choice = readWalkChoice(walkApproval(await prompt.ask(question), act), act, plan.planSha256);
      switch (choice.kind) {
        case "quit":
          return { go: "quit" };
        case "show":
          printCard();
          break;
        case "again":
          retryPrompt(choice.lines);
          break;
        case "skip":
          if (!(await stillApprovedScope(deps, g))) return { go: "stop", code: ExitCode.CONFIG_INVALID };
          if (walkSkip(deps, g, act, now())) return { go: "next" };
          break;
        case "approve":
          typed = true;
          break;
      }
    }
    g.journal.append({ act_id: act.id, event: "approved", plan_sha256: plan.planSha256, status: "typed" }, now());
    disclosed = {
      existingResources: plan.existingResources,
      ...(plan.plan.creation === undefined
        ? {}
        : {
            creation: plan.plan.creation,
            expected: {
              template: template.sha256,
              parameters: plan.plan.parameters,
              defaults: defaultsOf(deps, template),
            },
          }),
      ...(plan.plan.gateFields && { gateFields: plan.plan.gateFields }),
      ...(plan.failedCreate === undefined ? {} : { recoverStackId: plan.failedCreate.stackId }),
    };
    declaredAct = plan.act;
  } else if (asked.provenance.length > 0) say(asked.provenance);

  // Typed; the planned signing is found or made only now, held to the plan.
  const settled = await paramsAfterApproval(asked, say);
  if (!settled.ok) {
    say(settled.lines);
    return { go: "stop", code: ExitCode.CONFIG_INVALID };
  }
  // After genesis the card is the gate's plan, before it AWS's list: then a typed id or a confirmation.
  if (disclosed?.expected)
    disclosed = {
      ...disclosed,
      expected: { ...disclosed.expected, parameters: { ...disclosed.expected.parameters, ...settled.params } },
    };
  let confirmed = true;
  const decisionDetails: string[] = [];
  let applyStarted = now();
  const out = await applyThroughGate(
    walkTransport.client,
    {
      act: declaredAct,
      releaseSha256: sha,
      keeperParams: settled.params,
      ...(disclosed === undefined ? {} : { disclosed }),
    },
    {
      out: (line) => {
        if (!verbose && !bootstrap) decisionDetails.push(line);
        else say([line]);
      },
      approve: async (planSha256) => {
        if (bootstrap) {
          for (;;) {
            const answer = readChangeSetConfirmation(await prompt.ask(CHANGE_SET_QUESTION));
            if (answer === "stop") {
              confirmed = false;
              return false;
            }
            if (answer === "run") {
              applyStarted = now();
              say([
                "",
                "Executing. From here Ctrl-C stops the watching and nothing else: CloudFormation goes on with what you",
                "approved, and Warden holds nothing that could cancel it.",
              ]);
              return true;
            }
            say([CHANGE_SET_AGAIN]);
          }
        }
        showDecision();
        for (;;) {
          const approval = gateApprovalSha(g, deps, act, planSha256);
          const choice = readWalkChoice(walkApproval(await prompt.ask(question), act), act, approval);
          if (choice.kind === "show") say(decisionDetails);
          if (choice.kind === "approve") return stillApprovedScope(deps, g);
          if (choice.kind === "quit" || choice.kind === "skip") return false;
          if (choice.kind === "again") retryPrompt(choice.lines);
        }
      },
    },
  );
  say(gateActLines(act, out));
  if (out.state === "recovered") {
    const gone = await awaitGateStackGone(
      g.aws,
      act,
      deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    );
    if (gone !== null) {
      say([`${act.id}: ${gone}. Nothing is retried and nothing is undone.`]);
      return { go: "stop", code: ExitCode.FAILED };
    }
    return { go: "again" };
  }
  if (out.state === "applied") {
    g.journal.append({ act_id: act.id, event: "executed", plan_sha256: out.planSha256, status: "gate" }, now());
    journalLandedCode(g.journal, act.id, settled.params, now());
    if (!bootstrap) return { go: "again" };
    // Before genesis the walk waits; a row that cannot answer yet is EXECUTED, not verified.
    const end = await awaitGateStack(g.aws, act, {
      sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
      out: (line) => say([line]),
      now: nowMs,
    });
    if (end.state === "running") {
      say(stillRunningLines(act, end.line));
      return { go: "stop", code: ExitCode.PARTIAL };
    }
    if (end.state === "failed") {
      const diagnosis = await bootstrapStackFailure(ecsPullContext(g, deps, act), applyStarted, end.line);
      say([`${act.id}: ${diagnosis} Nothing is retried and nothing is undone.`]);
      return { go: "stop", code: ExitCode.FAILED };
    }
    say([
      `${act.id} ran through the install service and is NOT yet verified: its row is read again with the environment.`,
    ]);
    return { go: "next" };
  }
  if (out.state === "not_approved" && !confirmed) {
    g.journal.append({ act_id: act.id, event: "shown", plan_sha256: out.planSha256, status: "not_executed" }, now());
    say(WALK_STOPPED);
    return { go: "stop", code: ExitCode.OK };
  }
  return { go: "stop", code: ExitCode.FAILED };
}

/** Principle 7: the gate applies the installer's values. */
const BOOTSTRAP_RESIDUAL =
  "Before the first signature the install service applies this in its bootstrap window on your session's request: nothing signed re-checks these values until the first signature records them.";

async function stillApprovedScope(deps: SetupDeps, g: Ground): Promise<boolean> {
  const saved =
    g.hosting === "ecs"
      ? ecsWalkAnswers(heldHosting(g.journalDir, deps.files).raw)
      : readAnswers(g.journalDir, deps.files ?? nodeJournalIo());
  if (!saved.ok || saved.answers.watchScope !== g.answers.watchScope) {
    deps.stderr(
      "The saved Watch scope could not be matched to this plan. Read the plan again. This step made no changes.\n",
    );
    return false;
  }
  if (g.orgId === "") return true;
  const placement = await setupHubPlacement(g.aws, g.account, saved.answers.watchScope, g.orgId);
  if (!placement.ok) deps.stderr(`${placement.lines.join("\n")}\n`);
  return placement.ok;
}

function walkSkip(deps: SetupDeps, g: Ground, act: Act, now: Date): boolean {
  const say = (lines: readonly string[]): void => deps.stdout(`${lines.join("\n")}\n`);
  if (!act.optional) {
    say([
      "",
      `${act.id} — ${act.title} is not optional in this release, and skipping it would leave the install describing`,
      "something it is not. If you truly do not want it, the honest thing is to stop here rather than to record a",
      "decision Warden would then have to reason around. Nothing was changed.",
    ]);
    return false;
  }
  journalSkip(g.journal, act, now, "the operator said they do not want this step; no reason was given");
  say([
    "",
    `${act.id} — ${act.title} is skipped.`,
    "This is the one thing about an install that no read of AWS can recover, so it is written in your journal and",
    `nowhere else: ${g.journal.file}. Nothing was created, changed or deleted in your account.`,
    `Change your mind with:  ${releaseCommand("setup", "unskip", ["--step", act.id], releaseOf(deps))}`,
  ]);
  return true;
}

/** Once A13 is done, record the adopted release from setup's fold so the launcher's admin trees can run. */
async function recordGenesisAdoption(deps: SetupDeps, g: Ground, parsed: Parsed, walk: Walk): Promise<boolean> {
  if (walk.lines.find((l) => l.act.id === ACT.genesis)?.state !== "done") return false;
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null) return false;
  const reads = setupA17Reads({
    aws: g.aws,
    readOnly: readOnlyAws({ region: g.session.region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
    account: g.account,
    region: g.session.region,
    partition: partitionOf(g.arn),
  });
  const status = async (): Promise<UpgradeStatus> => {
    const folded = await reads.fold();
    const adopted = "state" in folded ? folded.state.trust.adopted : null;
    const verified = dir.release.verified;
    const install = "state" in folded ? folded.state.genesis?.hub?.install_id : undefined;
    const ours = adopted !== null && adopted.release_sha256 === verified.release_sha256;
    return {
      mode: "state" in folded ? "post_genesis" : "degraded",
      running: [],
      adopted: ours
        ? {
            release_sha256: verified.release_sha256,
            version: verified.text.release,
            seq: verified.text.seq,
            rollback_floor: verified.text.rollback_floor,
          }
        : null,
      adoptions: [],
      stacks: [],
      rollout: "unread",
      ...(install === undefined ? {} : { install_id: install }),
    };
  };
  return await recordAdoption(status, journalDirOf(parsed, deps.env), deps.now?.() ?? Date.now());
}

const setupAlertInput = (deps: SetupDeps, g: Ground, step: string, extra?: AlertInputExtra) => ({
  step,
  answers: g.answers,
  at: { partition: partitionOf(g.arn), region: g.session.region, account: g.account },
  aws: (region: string) =>
    region === g.session.region ? g.aws : setupAws(regionAwsOpts(region, credentialsFor(g.session), deps)),
  ...extra,
  ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
  ...(deps.now === undefined ? {} : { now: deps.now }),
});

function doStandaloneAct(deps: SetupDeps, g: Ground, parsed: Parsed): Promise<number> {
  const act = g.catalogue.acts.find((item) => item.id === parsed.act);
  if (act === undefined || useStagedDefend(deps, act)) return doAct(deps, g, parsed);
  const base = { release: releaseOf(deps, parsed), retryCommand: setupHint(deps, "plan", parsed) };
  return runStandaloneActWithAlerts({
    actId: act.id,
    catalogueActIds: g.catalogue.acts.map((item) => item.id),
    genesisLanded: () => genesisLanded(g),
    alertInput: (id, cache) => setupAlertInput(deps, g, id, { ...base, cache }),
    runAct: () => doAct(deps, g, parsed),
    stdout: deps.stdout,
    stderr: deps.stderr,
  });
}

function stopForDeniedSourceReads(
  deps: SetupDeps,
  parsed: Parsed,
  reads: readonly DeniedSourceRead[],
  session: SetupSession,
  arn: string,
  planInputsUnread = false,
): number | null {
  const deviceProblem = session.auth === "iam-access-key" && isIamUser(arn) ? mfaDeviceProblemFromEnv(deps.env) : null;
  const checks = reads.map((read) => ({
    ...read,
    required:
      read.required ||
      (planInputsUnread &&
        ![
          "iam:SimulatePrincipalPolicy",
          "organizations:ListRoots",
          "organizations:ListAWSServiceAccessForOrganization",
          "organizations:ListDelegatedAdministrators",
        ].includes(read.check)),
  }));
  const required = checks.filter((check) => check.required);
  if (required.length === 0 && deviceProblem === null) return null;
  const unread = required.some((check) => check.unreadCause !== undefined);
  const stage = goSessionStage(deps.env[GO_RUN_ENV]);
  const signIn =
    !unread &&
    deviceProblem === null &&
    isIamUser(arn) &&
    session.auth === "iam-access-key" &&
    (stage?.planning === true || (parsed.command === "walk" && validGoRunId(deps.env[GO_RUN_ENV])));
  const detail = required.length > 0 ? deniedSourceReadRows(checks, signIn).map(({ sentence }) => sentence) : [];
  const next = goLine(parsed.planSha, parsed);
  if (!unread && deviceProblem !== null)
    return writeStop(deps.stderr, {
      code: deviceProblem.code,
      cause: deviceProblem.reason,
      detail,
      next,
    });
  const result = writeStop(deps.stderr, {
    code: unread
      ? raiseSetupRefusal("SOURCE_READ_UNREAD", "PREFLIGHT")
      : raiseSetupRefusal("SOURCE_READ_DENIED", ["PREFLIGHT", "APPROVED"]),
    cause: unread
      ? "Warden could not confirm the required AWS reads."
      : "AWS denied a required read. Check access for the selected AWS identity before resuming.",
    detail: unread ? [...detail, "Nothing was approved or changed."] : detail,
    next,
  });
  return signIn ? GO_SOURCE_MFA_EXIT : result;
}

async function runWalk(deps: SetupDeps, g: Ground, parsed: Parsed): Promise<number> {
  const nowMs = (): number => deps.now?.() ?? Date.now();
  const say = (lines: readonly string[]): void => deps.stdout(`${wrapLines(lines, setupColumns(deps)).join("\n")}\n`);

  const preflight = preflightScreenOf(g, deps, parsed.parameters, undefined, { inventory: true });
  const screen = await preflight();
  const denied = stopForDeniedSourceReads(deps, parsed, requiredSetupReads(g), g.session, g.arn);
  if (denied !== null) return denied;
  for (const row of deniedSourceReadRows(g.sourceReads(), false)) say([row.sentence]);
  if (
    screen.rows.some(
      (row) => (row.id === "REVIEW_IN_PROGRESS" || row.id === "BOOTSTRAP_STACK_EXISTS") && row.status === "refuse",
    )
  ) {
    deps.stderr(`${preflightBlockLines(screen, setupHint(deps, "go", parsed)).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const first = await walkNow(deps, g, preflight);
  const atTerminal = deps.isTTY && deps.prompt !== undefined;
  const due = atTerminal ? null : await closeDue(deps, g, first.walk);
  const closure = due
    ? closeDueLines(g.hosting, g.catalogue.release, setupBootstrapState(due, deps.now?.() ?? Date.now()))
    : [];
  say(
    planLines(first.walk, g.catalogue, first.unavailable, closure, {
      cardFollows: atTerminal,
      concise: atTerminal && !parsed.verbose && !parsed.long,
      columns: setupColumns(deps),
    }),
  );
  // Once per walk.
  let genesisRecorded = await recordGenesisAdoption(deps, g, parsed, first.walk);

  const prompt = deps.isTTY ? deps.prompt?.() : undefined;
  if (prompt === undefined) {
    const named = first.walk.adoption !== undefined || first.walk.upgrade === true;
    if (!due && first.walk.cursor === null && named) return ExitCode.OK;
    say(noTerminalLines(due ? deployActOf(g) : first.walk.cursor, null, releaseOf(deps, parsed)));
    return ExitCode.OK;
  }

  const progress = deps.progress ?? newProgress();
  const announced = new Set<string>();
  const confirmed = new Set<string>();
  const alertCache: AlertRouteCache = new Map();
  let current = first;
  let bootstrapClosed = false;
  let bootstrapHeld = false;
  try {
    for (;;) {
      const walk = current.walk;
      // Hand-offs reached: the cursor never sits on one, so they are said here.
      const at = walk.cursor === null ? walk.lines.length : walk.lines.findIndex((l) => l.act.id === walk.cursor);
      for (const l of walk.lines.slice(0, at < 0 ? walk.lines.length : at)) {
        if (l.state !== "handoff" || announced.has(l.act.id)) continue;
        announced.add(l.act.id);
        say(handoffLines(l.act, g.catalogue.notes.get(l.act.id), l.why));
        g.journal.append(
          { act_id: l.act.id, event: "handoff", status: "handoff", reason: handoffReason(l.why) },
          new Date(nowMs()),
        );
      }
      const walkAlert = (id: string) =>
        setupAlertInput(deps, g, id, {
          release: releaseOf(deps, parsed),
          retryCommand: setupHint(deps, "plan", parsed),
          cache: alertCache,
        });
      if (!(await checkWalkCompletedAlerts(walk, confirmed, walkAlert, say))) return ExitCode.FAILED;
      // B9: R11 answered for A11, so the bootstrap window closes, once per walk.
      if (!bootstrapClosed && A11_DONE(walk)) {
        bootstrapClosed = true;
        bootstrapHeld = (await closeBootstrapStep(deps, g, prompt, say)) === "held";
      }
      if (walk.cursor === null && walk.adoption !== undefined) {
        say(["", ...adoptionNext(walk.adoption), "", "Setup stops here until approvers adopt this release."]);
        return bootstrapHeld ? ExitCode.FAILED : ExitCode.OK;
      }
      if (walk.cursor === null && walk.upgrade === true) {
        say(["", ...upgradeNext(releaseOf(deps) ?? "<release>")]);
        return bootstrapHeld ? ExitCode.FAILED : ExitCode.OK;
      }
      if (walk.cursor === null) {
        say(await closingLines(walk, g.answers, await hubClosingFacts(g.aws), walkAlert(ACT.hub)));
        return bootstrapHeld ? ExitCode.FAILED : ExitCode.OK;
      }
      const line = walk.lines.find((l) => l.act.id === walk.cursor);
      if (line === undefined) return ExitCode.FAILED;

      const step = await walkOneAct(deps, g, parsed, prompt, progress, line);
      if (step.go === "quit") {
        say(WALK_STOPPED);
        return ExitCode.OK;
      }
      if (step.go === "stop") return step.code;

      const before = walk.cursor;
      current = await walkNow(deps, g);
      if (!genesisRecorded) genesisRecorded = await recordGenesisAdoption(deps, g, parsed, current.walk);
      if (step.go === "next" && current.walk.cursor === before) {
        // Ran, read again, cursor unmoved: Warden never retries a mutating call itself, so the walk stops.
        say([
          "",
          `${before} ran and your environment still does not report it as done.`,
          "Warden does not retry a stack operation on its own, so setup stops here rather than offering you the",
          `same step again. \`${setupHint(deps, "plan", parsed)}\` prints what every row read; nothing has been undone.`,
        ]);
        return ExitCode.FAILED;
      }
      say([
        "",
        `${stepsDone(current.walk.lines.filter((l) => l.state === "done").length, current.walk.lines.length)}.`,
      ]);
    }
  } finally {
    prompt.close();
  }
}

const GO_DELEGATION_POLL_MS = 30_000;
const GO_DELEGATION_WAIT_MS = 2 * 60 * 60_000;
const GO_SOURCE_MFA_EXIT = 72;
const GO_PLAN_SESSION_EXIT = 73;
const GO_ISSUE_SESSION_EXIT = 74;
const SHA256_HEX = /^[0-9a-f]{64}$/;

const EKS_APPROVAL_READS = new Set<ParameterSource>([
  "clusterVpcId",
  "clusterSecurityGroupId",
  "clusterPrivateSubnetIds",
  "clusterEndpointSubnetIds",
  "clusterAuditLogGroup",
  "clusterPodIdentityAddon",
  "clusterOidcIssuerHost",
  "clusterExistingOidcProviderArn",
  "vpcEndpointIngressCidr",
  "vpcRouteTableIds",
  "vpcS3EndpointId",
  "addressVpcId",
  "addressClusterSecurityGroupId",
  "addressInternetGatewayId",
  "addressEdgeSubnetCidrs",
  "addressEdgeAvailabilityZones",
]);
const ZONE_APPROVAL_READS = new Set<ParameterSource>(["addressExistingZoneId", "addressZoneId"]);
const FOUNDATION_TRUST = "foundation trust";
const FoundationTrust = z.strictObject({
  principalArn: z.string(),
  InstallerTrust: z.string(),
  InstallerPrincipals: z.string(),
  PermissionSetName: z.string(),
});

async function goPlanOf(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  commitment: string | null,
  controller: PreflightScreen["controller"],
  preflightFacts: ReturnType<typeof approvalPreflight>,
  previousApproval: string | undefined,
  sharedEndpoints: PreflightScreen["sharedEndpoints"],
  network: ReturnType<typeof networkReceiptFor>,
  observedApplier: Described | null | undefined,
  silenceCountsFrom: string | undefined,
  recordedBindings: GoBindings | undefined,
  bootstrapObjectUids: string | undefined,
  defaultAccount: DefaultServiceAccountPlan | undefined,
  foundationTrust: z.infer<typeof FoundationTrust> | undefined,
  clusterRead?: (ref: KubeRef) => Promise<KubeObject | null>,
) {
  if (
    network &&
    parsed.parameters.InstanceTypes &&
    !parsed.parameters.InstanceTypes.split(",").every((type) => /^(?:m5|c5|r5|m6g|c6g|r6g)\.[a-z0-9]+$/.test(type))
  ) {
    return {
      ok: false as const,
      lines: [
        "The selected node shape does not support dedicated console security groups. Use the default embedded node shape or Fargate hosting.",
      ],
    };
  }
  const override = edgeOverrideRefusal(parsed.parameters, g.hosting, g.answers.zone);
  if (override !== null) return { ok: false as const, lines: [override] };
  const supplied = parsed.parameters.ReuseEndpointIds;
  if (g.hosting === "eks" && (sharedEndpoints === undefined || (network !== null && sharedEndpoints === ""))) {
    return {
      ok: false as const,
      lines: ["The shared VPC endpoint path could not be verified. Use Fargate hosting or restore the VPC read."],
    };
  }
  if (parsed.parameters.VpcId !== undefined) {
    return { ok: false as const, lines: ["Remove the VPC override. Setup reads the VPC from the selected hosting."] };
  }
  if (parsed.parameters.Hosting !== undefined && parsed.parameters.Hosting !== g.hosting) {
    return {
      ok: false as const,
      lines: ["The hosting parameter differs from your setup choice. Remove the override."],
    };
  }
  if (g.hosting === "eks" && supplied !== undefined && supplied !== sharedEndpoints) {
    return {
      ok: false as const,
      lines: [
        "The supplied endpoint IDs differ from the qualified endpoints. Remove the override and read the setup plan again.",
      ],
    };
  }
  const dir = deps.releaseDir?.() ?? null;
  if (dir === null)
    return {
      ok: false as const,
      lines: ["This build carries no verified release directory, so there is no plan to make."],
    };
  if (g.capabilitiesSha256 === null)
    return {
      ok: false as const,
      lines: [
        "The capability manifest could not be verified, so there is no whole plan to approve.",
        SETUP_BUNDLE_REMEDY.capabilities,
      ],
    };
  const releaseSha256 = dir.release.verified.release_sha256;
  // Read first, so the plan never says create over roles that exist.
  const peer =
    foundationTrust?.InstallerTrust === "iam-user-mfa" && g.answers.secondInstallerArn === g.arn
      ? foundationTrust.InstallerPrincipals.split(",").find((arn) => arn !== g.arn)
      : undefined;
  const operatorRoles = await resolveOperatorRoles(
    g.aws,
    peer ? { ...g.answers, secondInstallerArn: peer } : g.answers,
    g.arn,
  );
  if (!operatorRoles.ok) {
    return { ok: false as const, lines: [`A02 cannot be planned: ${operatorRoles.unread}. Nothing was written.`] };
  }
  const typicalMs = setupTimes(g.catalogue, g.hosting);
  const estimateMinutes = installEstimateMinutes(g.hosting, typicalMs, APPROVED_ROUND_TRIP);
  // One MFA issuance must carry the largest single step whole: a fresh EKS A10 step can need more than the
  // estimate-based window (48 min against 52.4 min), so the fresh window covers that step, capped at one hour.
  const stepNeeds = g.catalogue.acts.map((act) => {
    const step = actStepBudget(
      { id: act.id, ...(act.stack === undefined ? {} : { deploy_window: true }) },
      typicalMs.get(act.id) ?? act.disclosure.typicalMs,
      false,
      APPROVED_ROUND_TRIP,
    );
    return step.workMs + step.closeMs;
  });
  const freshWindow = freshInstallerWindowSeconds(estimateMinutes, stepNeeds);
  let bindings: GoBindings | undefined;
  if (dir.release.verified.manifest.files[`${APPLIER_STACK}.zip`] !== undefined) {
    try {
      bindings = await readGoBindings(g.aws, g.session.region, g.hosting === "ecs", freshWindow, recordedBindings);
    } catch (error) {
      return { ok: false as const, lines: [error instanceof Error ? error.message : runtimeInventoryRefusal(error)] };
    }
  }
  const windowSeconds = bindings ? Number(bindings.InstallerMfaWindow) : freshWindow;
  const stackTemplates = dir.release.verified.text.files;
  // A signed install bundle lists its chart archive along with all stack templates.
  const planUsesTemplates = hasStockedChart(dir.release.verified);
  let zoneOnly = false;
  let runtimeReviewShell = false;
  if (planUsesTemplates && g.hosting === "ecs") {
    try {
      const held = await describeOneStack(g.aws, STACK_NAMES.runtime, true, true);
      runtimeReviewShell = held?.StackStatus === "REVIEW_IN_PROGRESS";
      zoneOnly = g.answers.whereDnsLives === "route53-here" && (held === null || runtimeReviewShell);
    } catch (error) {
      return { ok: false as const, lines: [runtimeInventoryRefusal(error)] };
    }
  }
  const scopeReads = new Set<ParameterSource>();
  if (planUsesTemplates) {
    scopeReads.add("consoleTargetNaming");
    if (g.catalogue.parameters.get(ACT.hub)?.some((p) => p.from === "managementAccount"))
      scopeReads.add("managementAccount");
    if (g.hosting === "eks") for (const source of EKS_APPROVAL_READS) scopeReads.add(source);
    if (g.answers.whereDnsLives === "route53-here") for (const source of ZONE_APPROVAL_READS) scopeReads.add(source);
  }
  const scope =
    scopeReads.size === 0
      ? null
      : await resolveSources(
          {
            aws: installationReads(g, deps),
            answers: g.answers,
            account: g.account,
            region: g.session.region,
            partition: partitionOf(g.arn),
            hosting: g.hosting,
            setupOrganizationId: g.orgId,
            ...(g.hosting === "eks" && network ? { planSharedNetwork: true as const } : {}),
            typed: {
              ...parsed.parameters,
              ...(sharedEndpoints === undefined ? {} : { ReuseEndpointIds: sharedEndpoints }),
            },
            address: addressReader({
              ...addressScope(g, deps),
              ...(zoneOnly ? { zoneOnly: true } : {}),
            }),
          },
          scopeReads,
        );
  if (
    network &&
    (scope?.values.get("clusterVpcId") !== network.vpcId ||
      scope?.values.get("clusterSecurityGroupId") !== network.apiGroup ||
      !scope.values
        .get("clusterPrivateSubnetIds")
        ?.split(",")
        .every((id) => network.subnets.includes(id)))
  )
    return {
      ok: false as const,
      lines: [
        formatSetupRefusal(
          "EKS_NETWORK_CHANGED",
          "APPROVED",
          `The private cluster network changed. Run ${eksAccessHint(deps, parsed)} to verify it again.`,
        ),
      ],
    };
  const observed = new Map(scope?.values);
  if (bindings?.ZoneA !== undefined && bindings.ZoneB !== undefined) {
    observed.set("ecsZoneA", bindings.ZoneA);
    observed.set("ecsZoneB", bindings.ZoneB);
    observed.set("s3PrefixListId", bindings.S3PrefixListId);
  }
  if (scope !== null) {
    const missing = [...scopeReads].filter((source) => !scope.values.has(source));
    if (scope.unread.length > 0 || missing.length > 0)
      return {
        ok: false as const,
        lines: [
          "Setup could not verify the existing resources it would change. Nothing was submitted.",
          ...scope.unread.map(unreadLine),
        ],
      };
    for (const mappings of g.catalogue.parameters.values()) {
      for (const p of mappings) {
        const value = scope.values.get(p.from);
        if (value === undefined) continue;
        // Several steps take a parameter with the same name from their own readers.
        if (parsed.parameters[p.name] !== undefined && parsed.parameters[p.name] !== value)
          return {
            ok: false as const,
            lines: [
              `${p.name} differs from the existing resource read for setup. Remove the override and read the plan again.`,
            ],
          };
      }
    }
  }
  let eksReaders: Awaited<ReturnType<typeof readEksReaderPlan>> | undefined;
  const selected = parsed.parameters[WATCH_INSIDE_EKS];
  const manual = parsed.parameters[WATCH_INSIDE_EKS_MANUAL];
  const approvedInstallId =
    dir.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
      ? (releaseAtOf(g)?.installId ??
        plannedInstallId(g.journalDir, () => drawInstallId(deps.drawBytes ?? ((n) => randomBytes(n))), deps.files))
      : undefined;
  const plannedReaderInstallId =
    approvedInstallId ??
    releaseAtOf(g)?.installId ??
    (commitment === null || (selected === undefined && manual === undefined)
      ? undefined
      : plannedInstallId(
          g.journalDir,
          () => drawInstallId(() => Buffer.from(sha256Hex(commitment).slice(0, 16), "hex")),
          deps.files,
        ));
  if (selected !== undefined || manual !== undefined) {
    if (g.hosting !== "ecs") {
      return { ok: false as const, lines: ["WatchInsideEks applies to Warden's own-network hosting."] };
    }
    try {
      eksReaders = await readEksReaderPlan({
        selected,
        ...(manual === undefined ? {} : { manual }),
        partition: partitionOf(g.arn),
        account: g.account,
        installId: plannedReaderInstallId,
        release: dir.release.verified.text.release,
        proof: (grant, cluster) => {
          const review = readerAccessReview(grant, cluster);
          return recordedReaderProof(review, reviewedReaderReceipts(review, g.journalDir, deps.files));
        },
        regionalRead: (region) =>
          g.observeReadOnly(
            readOnlyAws({
              region,
              credentials: credentialsFor(g.session),
              ...(deps.loader === undefined ? {} : { loader: deps.loader }),
            }),
          ),
      });
    } catch {
      return {
        ok: false as const,
        lines: ["The selected EKS clusters could not be verified. Check the cluster ARNs and your EKS read access."],
      };
    }
  }
  const publicReaders = (eksReaders ?? []).filter(({ publicEndpoint }) => publicEndpoint);
  const readerProofs = publicReaders.flatMap(({ proof }) => (proof ? [proof] : []));
  let supportsPackagedReaders = false;
  if (publicReaders.length) {
    const gateTemplate = dir.release.read("wardensec-gate.yaml");
    const released = stackTemplates.find(({ name }) => name === "wardensec-gate.yaml");
    if (gateTemplate && released && sha256Hex(gateTemplate) === released.sha256) {
      const template = parseTemplateStrict(gateTemplate);
      supportsPackagedReaders = z
        .object({ Parameters: z.object({ ApprovedEksReadersSha256: z.object({}) }) })
        .safeParse(template).success;
    }
  }
  const readerBundle = JSON.stringify(readerProofs);
  const readerProofSha256 =
    supportsPackagedReaders &&
    readerProofs.length === publicReaders.length &&
    Buffer.byteLength(readerBundle) <= EKS_READER_PLAN_MAX_BYTES
      ? sha256Hex(readerBundle)
      : undefined;
  const haveBootstrapTemplates = [
    "wardensec-base.yaml",
    "wardensec-base-sign-in.yaml",
    "wardensec-boundaries.yaml",
    "wardensec-gate.yaml",
    "wardensec-base-deploy.yaml",
    "wardensec-release.yaml",
  ].every((name) => stackTemplates.some((f) => f.name === name));
  const bootstrap: Parameters<typeof performedCommits>[0]["bootstrap"] =
    haveBootstrapTemplates && (g.hosting === "ecs" || scope !== null)
      ? {
          parameters:
            g.hosting === "ecs"
              ? readerProofSha256
                ? { ApprovedEksReadersSha256: readerProofSha256 }
                : {}
              : {
                  VpcId: scope?.values.get("clusterVpcId") ?? "",
                  ClusterSecurityGroupId: scope?.values.get("clusterSecurityGroupId") ?? "",
                  PrivateSubnetIds: scope?.values.get("clusterPrivateSubnetIds") ?? "",
                  ...(bootstrapObjectUids === undefined ? {} : { BootstrapObjectUIDs: bootstrapObjectUids }),
                  ...(network === null
                    ? {}
                    : {
                        AdministratorAlbSecurityGroupId: network.groups.AlbSecurityGroupId,
                        AdministratorConsoleSecurityGroupId: network.groups.ConsoleSecurityGroupId,
                        AdministratorChecksSecurityGroupId: network.groups.ChecksSecurityGroupId,
                        AdministratorHandsSecurityGroupId: network.groups.HandsSecurityGroupId,
                        AdministratorNodeSecurityGroupId: network.groups.NodeSecurityGroupId,
                      }),
                },
          account: g.account,
          region: g.session.region,
          partition: partitionOf(g.arn),
        }
      : undefined;
  let approvedNetwork: ApprovedNetwork | null;
  try {
    approvedNetwork = await networkForApproval(deps, g, dir.release.read("wardensec-base-deploy.yaml"), scope?.values);
  } catch (e) {
    return {
      ok: false as const,
      lines: [e instanceof Error ? e.message : "The selected EKS network could not be verified."],
    };
  }
  const foundation = await readFoundationTargets(
    {
      aws: g.aws,
      answers: g.answers,
      region: g.session.region,
      ...(g.typedParameters ? { typed: g.typedParameters } : {}),
    },
    g.account,
    scope?.values.get("clusterAuditLogGroup") ?? "",
  );
  if (!foundation.ok)
    return { ok: false as const, lines: [`A02 cannot start: ${foundation.unread}. Nothing was written.`] };
  const reservation =
    dir.release.verified.manifest.files[`${APPLIER_STACK}.zip`] === undefined
      ? "no"
      : await readApplierReservation(g.aws, observedApplier);
  if (reservation === null) return { ok: false as const, lines: [APPLIER_QUOTA_UNREAD] };
  const performed = performedCommits({
    applierReservation: reservation,
    foundation: foundation.base,
    ...(g.typedParameters ? { typed: g.typedParameters } : {}),
    ...(approvedNetwork ? { approvedNetwork: JSON.stringify(approvedNetwork) } : {}),
    defendLicensed: g.defendLicensed,
    sbomSourceAccount: g.typedParameters?.SbomExport === "yes" ? g.typedParameters.SbomAdminAccount || g.account : "",
    release: dir,
    installerMfaWindow: windowSeconds,
    ...(bindings === undefined ? {} : { regionalS3PrefixListId: bindings.S3PrefixListId }),
    ...(foundationTrust === undefined ? { callerArn: g.arn } : { trust: foundationTrust }),
    hosting: g.hosting,
    answers: g.answers,
    releaseSha256,
    organizationId: g.orgId,
    operatorRoles,
    ...(bootstrap === undefined ? {} : { bootstrap }),
  });
  if (planUsesTemplates) {
    for (const step of [ACT.bootstrap, ACT.stock]) {
      const unread = performed.committed[step]?.[`${step} cannot be planned`];
      if (unread !== undefined) return { ok: false as const, lines: [`${step} cannot be planned. ${unread}.`] };
    }
  }
  const trail = await resolveSources(
    {
      aws: installationReads(g, deps),
      typed: parsed.parameters,
      answers: g.answers,
      account: g.account,
      region: g.session.region,
      partition: partitionOf(g.arn),
    },
    new Set(["trailLogGroupName", "trailLogGroupInAccount"]),
  );
  const trailName = trail.values.get("trailLogGroupName");
  const trailHere = trail.values.get("trailLogGroupInAccount");
  if (trail.unread.length > 0 || trailName === undefined || trailHere === undefined) {
    return { ok: false as const, lines: trail.unread.map(unreadLine) };
  }
  if (g.hosting === "eks" && planUsesTemplates) observed.set("baseNodeRoleArn", g.answers.nodeRoleArn ?? "");
  const enabled = await enabledRegionsReader(g.aws)();
  const optedOut = auditOptOutOf(g.answers.auditRegionOptOut);
  const optOutProblem = enabled.ok
    ? auditOptOutProblem(optedOut, enabled.regions, g.session.region)
    : optedOut.length === 0
      ? null
      : "Setup could not verify the enabled Regions for your forwarding opt-outs.";
  if (optOutProblem !== null) return { ok: false as const, lines: [optOutProblem] };
  const memberTemplate = dir.release.verified.text.files.find((file) => file.name === REGIONAL_AUDIT_TEMPLATE);
  if (planUsesTemplates && memberTemplate === undefined)
    return { ok: false as const, lines: ["The verified release lacks the regional forwarding template."] };
  if (!enabled.ok && memberTemplate !== undefined)
    return { ok: false as const, lines: ["Setup could not read the enabled Regions for the forwarding plan."] };
  const regionalAudit = enabled.ok
    ? regionalAuditIntent({
        enabled: enabled.regions,
        optedOut,
        home: g.session.region,
        account: g.account,
        partition: partitionOf(g.arn),
        ...(memberTemplate === undefined ? {} : { templateSha256: memberTemplate.sha256 }),
      })
    : undefined;
  const basePlan = buildWholePlan({
    releaseBackedWindow: approvedInstallId !== undefined,
    hosting: g.hosting,
    catalogue: g.catalogue,
    answers: g.answers,
    organizationId: g.orgId,
    organizationIdentityId: g.orgIdentityId,
    capabilitiesSha256: g.capabilitiesSha256,
    account: g.account,
    region: g.session.region,
    partition: partitionOf(g.arn),
    ...(regionalAudit === undefined
      ? {}
      : {
          regionalAudit: {
            ...regionalAudit,
            ...(dir.release.verified.manifest.files["wardensec-applier.zip"] === undefined
              ? {}
              : { committed: regionalWalkSettings(g.account, g.session.region) }),
          },
        }),
    releaseSha256,
    pairing: deps.submitFirstSignature !== undefined && goSessionStage(deps.env[GO_RUN_ENV]) !== null,
    signerZipSha256: signerZipOf(dir.release.verified),
    commitment,
    ...(observed.size === 0 ? {} : { observed }),
    typed: {
      ...parsed.parameters,
      ...(controller === undefined
        ? {}
        : { ControllerServiceAccount: controller.serviceAccount, ControllerRoleArn: controller.roleArn }),
      ...(sharedEndpoints === undefined ? {} : { ReuseEndpointIds: sharedEndpoints }),
      TrailLogGroupName: trailName,
      TrailLogGroupInAccount: trailHere,
    },
    performed: performed.committed,
    inventory: performed.inventory,
    resourceIds: performed.resourceIds,
    performedDerived: performed.derived,
    foundationDefaultBusRules: performed.foundationDefaultBusRules,
  });
  if (bindings) {
    const foundation = basePlan.acts.find(({ id }) => id === ACT.bootstrap)?.committed ?? {};
    const network = basePlan.acts.find(({ id }) => id === ACT.ecsNetwork)?.committed ?? {};
    const committed = {
      InstallerMfaWindow: foundation["wardensec-base InstallerMfaWindow"],
      S3PrefixListId: foundation["wardensec-gate S3PrefixListId"],
      ...(bindings.ZoneA === undefined ? {} : { ZoneA: network.ZoneA, ZoneB: network.ZoneB }),
    };
    for (const name of Object.keys(committed) as (keyof GoBindings)[]) {
      if (
        committed[name] !== bindings[name] ||
        (parsed.parameters[name] !== undefined && parsed.parameters[name] !== bindings[name])
      )
        return { ok: false as const, lines: [bindingRefusal(name).message] };
    }
  }
  const installId = plannedReaderInstallId;
  const deployIndex = basePlan.acts.findIndex((act) => act.id === ACT.ecsDeploy);
  const plan =
    eksReaders === undefined
      ? basePlan
      : installId === undefined || deployIndex < 0 || !readerProofSha256
        ? { ...basePlan, eksReaders, ...(supportsPackagedReaders ? { eksReaderReceiptPending: true as const } : {}) }
        : {
            ...basePlan,
            eksReaders,
            eksReaderInstallId: installId,
            ...(readerProofSha256 ? { eksReaderProofSha256: readerProofSha256 } : {}),
            acts: [
              ...basePlan.acts.slice(0, deployIndex),
              {
                id: "A11r",
                title: "Prepare read-only EKS access",
                actions: actionNames(EKS_READER_ACTIONS),
                does: "performed" as const,
                committed: {},
                derived: [],
                irreversible: [],
                usd_per_month: 0,
              },
              ...basePlan.acts.slice(deployIndex),
            ],
          };
  let chart: ReturnType<typeof setupChartObjects> | undefined;
  if (g.hosting === "eks" && planUsesTemplates) {
    try {
      const release = dir.release.verified.text;
      const archive = dir.release.read(chartArchiveName(release.chart.version));
      const size = footprintSizeOf(plan.acts.find((step) => step.id === ACT.cluster)?.committed.FootprintSize);
      if (archive === null || size === null) throw new Error("Unread chart");
      const files = chartFilesOf(archive, release.chart.tgz_sha256, release.image);
      chart = setupChartObjects(
        files,
        size,
        bootstrapObjectUids === undefined || defaultAccount === undefined
          ? undefined
          : {
              uids: z.record(z.string(), z.string()).parse(JSON.parse(bootstrapObjectUids)),
              releaseSha256,
              defaultAccount,
              ...(clusterRead === undefined ? {} : { newborns: await setupChartNewborns(files, size, clusterRead) }),
            },
      );
    } catch {
      return {
        ok: false as const,
        lines: ["Setup could not render the Kubernetes object list from the verified release. Nothing was submitted."],
      };
    }
  }
  const projected: PlanAct[] = [];
  const existingSettings = new Map<string, Readonly<Record<string, string>>>();
  const foundationRules = new Map(
    A02_GATE_OUTPUTS.map(({ name, stack, output }) => [
      `${STACK_NAMES.gate} ${name}`,
      `the verified ${stack} output ${output}`,
    ]),
  );
  if (approvedInstallId !== undefined)
    foundationRules.set(`${STACK_NAMES.base} InstallId`, `the approved install id ${approvedInstallId}`);
  for (let step of plan.acts) {
    if (step.id === ACT.bootstrap && approvedInstallId !== undefined)
      step = {
        ...step,
        derived: step.derived.map((value) => ({ ...value, rule: foundationRules.get(value.name) ?? value.rule })),
      };
    if (step.id === ACT.deploy && chart !== undefined) {
      projected.push({ ...step, chart });
      continue;
    }

    const active = g.catalogue.acts.find((act) => act.id === step.id);
    const template = g.catalogue.templates.get(step.id);
    if (active === undefined || template === undefined || !planUsesTemplates) {
      projected.push(step);
      continue;
    }
    const groups = embeddedStackGroups(active.stack?.name, network);
    if (Object.keys(groups).length > 0)
      step = {
        ...step,
        committed: { ...step.committed, ...groups },
        derived: step.derived.filter(({ name }) => !Object.hasOwn(groups, name)),
      };
    const extra: Record<string, string> = {};
    if (step.id === "A07") extra.EdgeZoneIds = "<approved console zone>";
    if (step.id === ACT.hub) {
      if (silenceCountsFrom !== undefined)
        step = {
          ...step,
          committed: { ...step.committed, [SILENCE_COUNTS_FROM]: silenceCountsFrom },
          derived: step.derived.filter(({ name }) => name !== SILENCE_COUNTS_FROM),
        };
      const protectedSetup = dir.release.verified.manifest.files["wardensec-applier.zip"] !== undefined;
      const codeStore = protectedSetup
        ? hubArchiveStore(dir.release.read(template.file), dir.release.verified)
        : "release";
      if (codeStore === null)
        return {
          ok: false as const,
          lines: ["A06: the signed hub archive locations could not be verified. Nothing was submitted."],
        };
      const protectedHub = codeStore === "deployment";
      const rules = new Map<string, string>();
      for (const { parameter, file, line } of hubDeploymentArchives(dir.release.verified)) {
        if (protectedHub && !line)
          return {
            ok: false as const,
            lines: [`A06: the verified release does not list ${file}. Nothing was submitted.`],
          };
        extra[parameter] = line === undefined ? "" : protectedHub ? "<A02 object version>" : "<A03 object version>";
        if (protectedHub && line)
          rules.set(
            parameter,
            `the verified version of ${file} at code/${line.sha256} in the protected deployment bucket A02 creates`,
          );
      }
      if (rules.size > 0)
        step = {
          ...step,
          derived: step.derived.map((value) => ({ ...value, rule: rules.get(value.name) ?? value.rule })),
        };
      // A02 creates these roles, or the account already holds them; the step confirms each with iam:GetRole.
      for (const k of ["AnalystRoleName", "OperatorRoleName"] as const) extra[k] = OPERATOR_ROLE_DEFAULTS[k];
      extra.AuditorRoleName = operatorRoles.roles === "create" ? OPERATOR_ROLE_DEFAULTS.AuditorRoleName : "";
      if (g.hosting === "ecs") {
        // A05e creates this gateway endpoint. A06 reuses it and creates no gateway on those route tables.
        extra.ReuseS3EndpointId = "<wardensec-ecs S3EndpointId>";
        extra.ReuseEndpointIds = "<wardensec-ecs InterfaceEndpointIds>";
        extra.EndpointIngressCidr = ECS_NETWORK_CIDR;
        extra.RouteTableIds = "";
        extra.ClusterAuditLogGroup = "";
      }
    }
    if (step.id === ACT.frontDoor && g.hosting === "ecs") {
      extra.ControllerRoleArn = "";
      extra.ControllerServiceAccount = "";
    }
    if (step.id === ACT.frontDoor && network) {
      extra.AdministratorAlbSecurityGroupId = network.groups.AlbSecurityGroupId;
      extra.AdministratorConsoleSecurityGroupId = network.groups.ConsoleSecurityGroupId;
    }
    if (step.id === ACT.frontDoor && step.committed.PagerTopicArn === undefined)
      extra.PagerTopicArn = `arn:${partitionOf(g.arn)}:sns:${g.session.region}:${g.account}:wardensec-pager`;
    if (dir.release.verified.manifest.files["wardensec-applier.zip"] !== undefined && active.stack) {
      try {
        const operation = stackOperation(step.id);
        const bytes = signedTemplateOf(deps, template)?.();
        if (!operation || !bytes) throw new Error(`${step.id} has no verified settings registry`);
        const names = Object.keys(
          z.object({ Parameters: z.record(z.string(), z.unknown()) }).parse(parseTemplateStrict(bytes)).Parameters,
        );
        const key = active.stack.name;
        if (!existingSettings.has(key)) {
          const stack = await describeOneStack(inRegion(g.aws, active.stack.region), key, true, true);
          existingSettings.set(
            key,
            Object.fromEntries(
              stack?.StackStatus === "REVIEW_IN_PROGRESS"
                ? []
                : (stack?.Parameters ?? []).flatMap(({ ParameterKey, ParameterValue }) =>
                    ParameterKey !== undefined && ParameterValue !== undefined ? [[ParameterKey, ParameterValue]] : [],
                  ),
            ),
          );
        }
        step = commitWalkStack(step, operation, names, {
          ...templateParameterDefaults(bytes),
          ...existingSettings.get(key),
          ...extra,
          ...(step.id === ACT.hub
            ? {
                ProxiedRegions:
                  existingSettings.get(key)?.ProxiedRegions?.trim() ||
                  (enabled.ok ? [...new Set([...enabled.regions, g.session.region])].sort().join(",") : ""),
              }
            : {}),
          ...(step.id === ACT.ecsDeploy ? { LogSuspended: "false" } : {}),
        });
      } catch (error) {
        if (step.id === ACT.ecsDeploy) return { ok: false as const, lines: [runtimeInventoryRefusal(error)] };
        const why = error instanceof Error ? printable(error.message, 240) : "the settings could not be verified";
        return {
          ok: false as const,
          lines: [`${step.id} could not verify its approved settings (${why}). Nothing was submitted.`],
        };
      }
    }
    if (step.id === "A10b") {
      projected.push({
        ...step,
        inventory: ["Modify Alb in place to enable deletion protection, then verify the physical attribute."],
      });
      continue;
    }
    const predict = creationOf(g, deps, active, template, { ...extra, ...step.committed });
    try {
      if (predict === undefined) throw new Error("Unread template");
      if (step.id === ACT.ecsDeploy) {
        const network = projected.find((earlier) => earlier.id === ACT.ecsNetwork);
        if (network?.creation === undefined) throw new Error("Unread prior phase");
        const protectedRuntime = dir.release.verified.manifest.files["wardensec-applier.zip"] !== undefined;
        const existing = new Set(network.creation.map((r) => r.logicalId));
        let creation: ReturnType<typeof templateResources>;
        if (protectedRuntime) {
          const bytes = signedTemplateOf(deps, template)?.();
          if (!bytes || network.template_sha256 !== template.sha256)
            throw new Error("the two phases must use the same signed runtime template");
          const declared = parseTemplateStrict(bytes);
          const names = z.object({ Parameters: z.record(z.string(), z.unknown()) }).parse(declared).Parameters;
          const bound = new Set([
            ...Object.keys(step.committed),
            ...step.derived.flatMap(({ name, source }) =>
              source !== undefined || RUNTIME_PENDING.has(name) ? [name] : [],
            ),
          ]);
          for (const name of Object.keys(names)) {
            if (!bound.has(name)) throw new Error(`${name} is outside the approved runtime settings`);
          }
          const scope = templateScope(g, active);
          const common = {
            InstallId: "<A02 InstallId>",
            Vpc: "<A02 OwnVpcId>",
            ZoneA: "<A05e ZoneA>",
            ZoneB: "<A05e ZoneB>",
            S3PrefixListId: "<A02 S3PrefixListId>",
            OrgId: g.orgId,
          };
          creation = runtimeAdditions(
            bytes,
            { ...common, ...network.committed },
            { ...common, ...step.committed, ...RUNTIME_PLACEHOLDERS },
            scope,
            new Set([
              ...RUNTIME_PENDING,
              ...Object.keys(common).filter((name) => name !== "OrgId" && step.committed[name] === undefined),
            ]),
          );
          const held = runtimeReviewShell
            ? null
            : await readRuntimeInventory(g.aws, bytes, scope, {
                ...(deps.sleep ? { sleep: deps.sleep } : {}),
                resourceReader: (region, stackId) => readBootstrapResources(g, deps, region, stackId),
              });
          if (held?.Workload === "off") {
            const liveAfter = { ...held, ...step.committed, ...RUNTIME_PLACEHOLDERS };
            const live = runtimeAdditions(bytes, held, liveAfter, scope, RUNTIME_PENDING);
            const differences = resourceDifferences(additionRows(creation), additionRows(live));
            if (differences.length > 0) throw new Error(differences.join(", "));
          }
        } else {
          creation = predict().filter((r) => !existing.has(r.logicalId));
        }
        projected.push({
          ...step,
          creation,
          addsToExistingStack: true as const,
          ...(protectedRuntime
            ? { inventory: ["Modifies 0 resources. Replaces 0 resources. Removes 0 resources."] }
            : {}),
        });
      } else {
        const next = predict();
        const forwarderNotAvailable =
          step.id === ACT.watchers &&
          g.session.region !== step.region &&
          !next.some((row) => row.logicalId === "HubTrailGlobalAudit");
        projected.push({
          ...step,
          creation: next,
          ...(forwarderNotAvailable && {
            inventory: ["Global IAM and sign-in audit forwarding is unavailable in this release."],
          }),
        });
      }
    } catch (error) {
      if (step.id === ACT.ecsDeploy) return { ok: false as const, lines: [runtimeInventoryRefusal(error)] };
      return {
        ok: false as const,
        lines: [`${step.id}: the resources from the verified template could not be determined. Nothing was submitted.`],
      };
    }
  }
  const install = approvedInstallId ?? releaseAtOf(g)?.installId ?? "<install-id>";
  const suppliedAccess =
    operatorRoles.roles === "existing"
      ? [
          `${OPERATOR_ROLE_NAMES[0]} can list wardensec-state-${g.account}-${install} and read current and previous object versions under wardensec/, except the console intent key. It can list versions matching wardensec/${install}/defend/head.json and wardensec/${install}/defend/ledger/*.`,
          ...(dir.release.verified.manifest.files["wardensec-notary.zip"] === undefined
            ? []
            : [
                `${OPERATOR_ROLE_NAMES[2]} can invoke arn:aws:lambda:${g.session.region}:${g.account}:function:wardensec-authority-notary:live.`,
              ]),
        ]
      : [];
  const intent = {
    ...plan,
    estimate_minutes:
      approvedInstallId === undefined
        ? estimateMinutes
        : Math.ceil(
            estimateRunDuration(
              { ...plan, acts: projected },
              g.hosting,
              plan.watch_scope,
              typicalMs,
              APPROVED_ROUND_TRIP,
            ).totalMs / 60_000,
          ),
    preflight: preflightFacts,
    ...(approvedInstallId === undefined ? {} : { install_id: approvedInstallId }),
    ...(previousApproval === undefined ? {} : { previous_approval: previousApproval }),
    ...(operatorRoles.trustSha256 === undefined ? {} : { supplied_roles_sha256: operatorRoles.trustSha256 }),
    acts: projected,
  };
  return {
    ok: true as const,
    plan: intent,
    typicalMs,
    estimateMinutes: intent.estimate_minutes,
    windowSeconds,
    bindings,
    freshWindow,
    trailNote: trail.provenance.get("trailLogGroupName"),
    rolesNote: operatorRoles.plan,
    suppliedAccess,
  };
}

// Read the kept zone and A02 readiness before approval. A completed A02 can belong to an earlier release.
async function goBlocker(
  deps: SetupDeps,
  g: Ground,
  preflight: () => Promise<PreflightScreen>,
  windowSeconds?: number,
  onBootstrap?: (values: Extract<A02Values, { ok: true }>) => void,
): Promise<string[] | null> {
  const { walk } = await walkNow(deps, g, preflight);
  const settled = (id: string): boolean => {
    const l = walk.lines.find((x) => x.act.id === id);
    return l !== undefined && (l.state === "done" || l.state === "executed" || l.state === "skipped");
  };
  const kept = settled("A08")
    ? null
    : await keptZoneStop({ aws: g.aws, scopedInstaller: isScopedInstaller(g.arn) }, g.answers.zone, g.answers);
  if (kept !== null) return [`A08 would stop: ${kept}`];
  if (settled("A02")) return null;
  if (deps.bootstrap === undefined) return null;
  if (g.hosting === "ecs") {
    const ready = await ecsA02Walk(
      deps,
      g,
      async () => "",
      () => undefined,
      windowSeconds,
      undefined,
      onBootstrap,
    );
    return ready.ok ? null : [ready.why];
  }
  const ready = await a02Ready(deps, g, windowSeconds);
  if (!ready.ok) return ready.lines;
  onBootstrap?.(ready.ready.values);
  return null;
}

type GoStage = ReturnType<typeof goSessionStage>;

function sharedReader(deps: SetupDeps, g: Ground, access: EksAccess | null, target: SharedTarget) {
  let source: BootstrapSource | null | undefined;
  if (isScopedInstaller(g.arn)) {
    try {
      source = deps.bootstrapSource?.({ region: g.session.region, account: g.account, partition: partitionOf(g.arn) });
    } catch {
      throw new SharedSessionUnavailable();
    }
    if (!source?.sharedReads || !source.sharedDetails) throw new SharedSessionUnavailable();
  }
  const aws =
    source?.sharedReads ??
    runtimeAwsCaller({ ...regionAwsOpts(g.session.region, credentialsFor(g.session), deps), allow: SHARED_READS });
  return observeShared(
    aws,
    (cluster) => {
      if (!access || !deps.eksAccessReader || cluster !== g.answers.cluster)
        throw new ClusterAccessUnavailable("Cluster access unavailable");
      return Promise.resolve({ get: deps.eksAccessReader(access.cluster) });
    },
    target,
    source?.sharedDetails ??
      sharedDetails({
        region: g.session.region,
        transport: deps.awsTransport,
        credentials: () => {
          const snapshot = credentialsFor(g.session);
          if (!snapshot) throw new Error("Approved setup session unavailable");
          return snapshot;
        },
      }),
  );
}

interface ApprovedGoInputs {
  baseline?: SharedSettingsBaseline;
  plan: WholePlan & { readonly install_id?: string };
  parameters: Readonly<Record<string, string>>;
  answers: Answers;
  hosting: HostingKind;
  preflight: PreflightScreen;
  diagnostics: readonly string[];
  bindings?: GoBindings;
  access: EksAccess | null;
  bootstrapValues?: Extract<A02Values, { ok: true }>;
  silenceCountsFrom?: string;
  applierAtApproval: string | null;
  windowSeconds: number;
}

interface GoExecutionSession {
  stage: GoStage;
  approvalEnd: number;
  sourceExpiry: number | null;
}

type GoReceipt = ReturnType<typeof parseGoSessionReceipt>;

const INVALID_GO_RECEIPT = "The AWS session does not cover the approved plan because its receipt is invalid.";

async function runRecordedGo(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  stage: NonNullable<GoStage>,
  prior: JournalLine | undefined,
  receipt: GoReceipt,
  sealed: Buffer | undefined,
  commitment: string | undefined,
): Promise<number> {
  const sha = parsed.planSha;
  const resume = goLine(sha, parsed);
  const refused = (reason: string, command = resume) => refuseGoApproval(deps, parsed, reason, command);
  if (!prior || sha === undefined || (!stage.planning && receipt === null)) return refused(INVALID_GO_RECEIPT);
  const now = deps.now?.() ?? Date.now();
  const acceptedAt = Date.parse(prior.ts);
  if (approvalExpired(acceptedAt, now)) {
    deps.stderr(`${expiredPlanLine(parsed, goRecordedDeadlines(g.journal.lines(), sha, now))}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (prior !== g.journal.lines().filter(wholeApproval).at(-1)) return refused("A later plan was approved.");
  const inputs = readApprovedGoInputs<ApprovedGoInputs>(deps, g.journalDir, prior, sha);
  if (
    !inputs ||
    inputs.plan.account !== g.account ||
    (inputs.baseline ? baselineSha256(inputs.baseline) : undefined) !== inputs.plan.baselineSha256 ||
    inputs.plan.region !== g.session.region ||
    inputs.plan.acts_sha256 !== g.catalogue.sha256 ||
    inputs.hosting !== g.hosting ||
    inputs.plan.release_sha256 !== deps.releaseDir?.()?.release.verified.release_sha256
  )
    return refused(
      "The recorded execution inputs could not be verified. Make a new plan with:",
      goLine(undefined, parsed),
    );
  if (
    canonicalJson(inputs.answers) !== canonicalJson(g.answers) ||
    canonicalJson(inputs.parameters) !== canonicalJson(parsed.parameters)
  )
    return refused("The plan changed since that hash was taken. Make a new plan with:", goLine(undefined, parsed));
  const approvedLicence = inputs.plan.setup_license?.sha256;
  if (approvedLicence !== (sealed === undefined ? undefined : sha256Hex(sealed)))
    return refused("The sealed licence differs from the approved plan.");
  const expiry = g.session.expiresAt?.getTime() ?? null;
  const iamUser = isIamUser(g.arn);
  const windowSeconds = inputs.windowSeconds;
  if (stage.planning) {
    if (prior.actor !== g.arn) return refused("The AWS identity differs from the recorded approval.");
    if (iamUser ? !["iam-access-key", "launcher-mfa"].includes(g.session.auth ?? "") : expiry === null)
      return refused("The source session cannot carry the approved plan.");
    const mfaStarted = deps.env[MFA_STARTED_ENV] ?? "";
    const trustDeadline = /^[1-9][0-9]{9}$/.test(mfaStarted) ? (Number(mfaStarted) + windowSeconds) * 1000 : Infinity;
    const needsMfa =
      iamUser &&
      (g.session.auth === "iam-access-key" ||
        Math.min(expiry ?? Infinity, trustDeadline) - now < (inputs.plan.estimate_minutes ?? 0) * 60_000);
    writeGoPlan(
      g.journalDir,
      `go-${stage.run}.sha`,
      goSessionReceipt(sha, iamUser ? windowSeconds : 0, iamUser ? 0 : (expiry ?? 0), needsMfa ? "renew" : "none"),
      deps.files,
    );
    deps.stdout(`Continuing plan ${sha.slice(0, 8)}, approved ${prior.ts.slice(0, 16).replace("T", " ")} UTC.\n`);
    return GO_ISSUE_SESSION_EXIT;
  }
  const deadline = stage.deadlineMs;
  if (
    !receipt ||
    receipt.seconds !== (deadline === null ? 0 : windowSeconds) ||
    (deadline === null && (iamUser || expiry === null))
  )
    return refused("The AWS session does not cover the approved plan.");
  let executionDeps = deps;
  let sourceExpiry = receipt.expiry || null;
  if (sourceExpiry !== null && isScopedInstaller(g.arn)) {
    const source = deps.bootstrapSource?.({
      region: g.session.region,
      account: g.account,
      partition: partitionOf(g.arn),
    });
    const renewed = source?.expiresAt;
    // Two issuances can expire in the same second. A timestamp alone does not identify the source.
    if (source && renewed !== undefined) {
      const identity = await source.aws.call("sts", "GetCallerIdentity", {}, CallerIdentityOut).catch(() => null);
      if (
        !prior.actor ||
        !identity ||
        identity.Account !== g.account ||
        !prior.actor.includes(":assumed-role/") ||
        principalOf(identity.Arn) !== principalOf(prior.actor) ||
        !Number.isSafeInteger(renewed) ||
        !Number.isSafeInteger(source.issuedAt) ||
        source.issuedAt < acceptedAt ||
        source.issuedAt > now ||
        source.issuedAt >= renewed
      )
        return refused("The source session could not be verified against the approved role.");
      sourceExpiry = renewed;
      // Use the snapshot just verified for the rest of this installer process. A new process checks again.
      executionDeps = {
        ...deps,
        bootstrapSource: (scope) =>
          scope.account === g.account && scope.region === g.session.region && scope.partition === partitionOf(g.arn)
            ? source
            : null,
      };
    }
  }
  if ([deadline, expiry, sourceExpiry].some((end) => end !== null && end <= now)) {
    const window = setupBootstrapState(await readBootstrapStack(g.aws, STACK_NAMES.gate).catch(() => null), now);
    const deadlines = goRecordedDeadlines(g.journal.lines(), sha, now, window);
    const stop = goSessionStop(resume, deadline !== null, setupColumns(deps), undefined, deadlines);
    deps.stderr(`${stop.lines.join("\n")}\n`);
    return stop.exit;
  }
  if (deadline !== null && !coversApprovedSession(g.session.expiresAt, deadline, now, windowSeconds))
    return refused("The AWS session does not cover the approved plan.");

  if (
    inputs.preflight.rows.some((row) => row.id === "PARENT_ZONE" && row.status === "ok") &&
    (await readParentZone(g.aws, g.answers.zone, { scopedInstaller: isScopedInstaller(g.arn) })) === false
  ) {
    deps.stderr(
      formatSetupRefusal(
        "GO_PREFLIGHT_CHANGED",
        "APPROVED",
        `Preflight changed (PARENT_ZONE).\nMake a new plan with:\n${goLine(undefined, parsed)}`,
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  g.orgId = inputs.plan.organization_id;
  g.orgIdentityId = inputs.plan.organization_identity_id ?? inputs.plan.organization_id;
  g.approvedPreflight = inputs.preflight;
  g.approvedAccess = inputs.access;
  g.approvedNetwork = inputs.plan.embedded_network ?? null;
  if (inputs.bootstrapValues) g.approvedBootstrapValues = inputs.bootstrapValues;
  // Read the release store created by A02 and check outstanding window cleanup before any further write.
  g.release = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account);
  const blocked = await a02PendingClosure(
    deps.bootstrap?.({
      region: g.session.region,
      account: g.account,
      partition: partitionOf(g.arn),
      journalDir: g.journalDir,
      credentials: credentialsFor(g.session),
    }) ?? null,
  );
  if (blocked !== null) {
    deps.stderr(`${blocked.join("\n")}\n`);
    return ExitCode.FAILED;
  }
  return executeGo(
    executionDeps,
    g,
    parsed,
    sha,
    inputs,
    { stage, approvalEnd: acceptedAt + APPROVAL_LIFETIME_MS, sourceExpiry },
    sealed,
    commitment,
  );
}

const PREFLIGHT_RESOURCES = "preflight resources";
const APPLIER_RESERVATION = "wardensec-applier ApplierReserveConcurrency";
const PreflightResources = z.object({
  base: z.string().nullable(),
  vpc: z.string().nullable(),
  nat: z.string().nullable(),
  applier: z.string().nullable(),
  reserve: z.enum(["yes", "no"]).optional(),
  // Whether the approval read the cluster's Pod Identity agent; absent on approvals recorded before it was kept.
  podIdentityAgent: z.boolean().nullable().optional(),
});
const ReservationReceipt = z.object({
  stack: z.string(),
  sha: z.string(),
  reserved: z.union([z.literal(0), z.literal(1), z.literal(2)]),
});

function readPreflightJson<T>(schema: z.ZodType<T>, contents: () => string | undefined): T | null {
  try {
    return schema.parse(JSON.parse(contents() ?? ""));
  } catch {
    return null;
  }
}

async function describeDeployedApplier(aws: AwsCaller): Promise<Described | null | undefined> {
  const stack = await describeOneStack(aws, APPLIER_STACK, true, true).catch(() => undefined);
  // A pending CREATE has no deployed handler. The bootstrap receipt path owns its recovery.
  return stack?.StackStatus === "REVIEW_IN_PROGRESS" ? null : stack;
}

function approvedApplierEffect(
  stack: Described,
  scope: { account: string; region: string; partition: string; installId: string },
  zipSha256: string,
  legacy = false,
): { id: string; reserve: "yes" | "no"; reserved: 0 | 1 | 2; legacy: boolean } | null {
  const params = new Map(stack.Parameters?.map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]));
  const reserve = params.get("ApplierReserveConcurrency");
  const prefix = `arn:${scope.partition}:cloudformation:${scope.region}:${scope.account}:stack/${APPLIER_STACK}/`;
  const id = stack.StackId;
  return id?.startsWith(prefix) &&
    stackUuidOf(id) &&
    stack.StackName === APPLIER_STACK &&
    stack.RoleARN === undefined &&
    ["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(stack.StackStatus ?? "") &&
    params.size === stack.Parameters?.length &&
    params.get("InstallId") === scope.installId &&
    params.get("ApplierZipSha256") === zipSha256 &&
    isPinnedS3Version(params.get("ApplierZipVersion")) &&
    (reserve === "yes" || reserve === "no")
    ? { id, reserve, reserved: reserve === "yes" ? APPLIER_RESERVED_SLOTS : 0, legacy }
    : null;
}
/** What the scope check read, carried into `go`: its lines for the plan file and the facts the summary words need. */
interface GoPlacement {
  readonly lines: readonly string[];
  readonly management?: boolean;
}

async function goOutputs(deps: SetupDeps, g: Ground, act: PlanAct): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const readOnly = readOnlyAws({
    region: g.session.region,
    credentials: credentialsFor(g.session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  const stacks = new Set(
    act.derived.flatMap((d) => {
      const rule =
        d.source === undefined
          ? null
          : outputOf(d.source, g.answers, act.creation === undefined ? undefined : g.hosting);
      return rule === null ? [] : [rule.stack];
    }),
  );
  for (const stack of stacks) {
    const record = await readExecutedStack(readOnly, stack).catch(() => null);
    for (const [key, value] of Object.entries(record?.outputs ?? {})) out.set(`${stack}.${key}`, value);
  }
  return out;
}

function goDelegation(
  deps: SetupDeps,
  g: Ground,
  say: (lines: readonly string[]) => void,
  deadlineMs: number | null,
  resume: string,
  onState?: (state: DnsHandoffState) => void,
): Promise<boolean> {
  const reader = addressReader({
    aws: g.aws,
    region: g.session.region,
    account: g.account,
    scopedInstaller: isScopedInstaller(g.arn),
  });
  return runGoDelegation({
    aws: g.aws,
    readOnly: readOnlyAws({
      region: g.session.region,
      credentials: credentialsFor(g.session),
      ...(deps.loader ? { loader: deps.loader } : {}),
    }),
    zone: g.answers.zone,
    whereDnsLives: g.answers.whereDnsLives,
    readDelegation: async (zoneId) => {
      const r = await reader.delegation({
        zone: g.answers.zone,
        whereDnsLives: g.answers.whereDnsLives,
        zoneId,
        polling: true,
      });
      return !r.ok
        ? { ok: false, why: printable(r.why, 300) }
        : r.value.parentNsTtl === undefined
          ? { ok: true }
          : { ok: true, parentNsTtl: r.value.parentNsTtl };
    },
    say,
    stderr: deps.stderr,
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    now: deps.now ?? Date.now,
    pollMs: GO_DELEGATION_POLL_MS,
    defaultWaitMs: GO_DELEGATION_WAIT_MS,
    deadlineMs,
    resume,
    ...(onState ? { onState } : {}),
  });
}

async function runGoCommand(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  placement: GoPlacement = { lines: [] },
  receipt: GoReceipt = null,
): Promise<number> {
  const print = (lines: readonly string[]): void => deps.stdout(`${lines.join("\n")}\n`);
  const nowMs = (): number => deps.now?.() ?? Date.now();
  const terminal = wordsAtTerminal(deps) && deps.prompt !== undefined;
  const given = parsed.planSha?.trim().toLowerCase();
  if (given !== undefined && !SHA256_HEX.test(given)) {
    deps.stderr("--plan-sha needs the full 64-character plan hash. Nothing was done.\n");
    return ExitCode.CONFIG_INVALID;
  }
  const commitment = drawnCommitment(g.journal);
  const start = goStart({ drawn: commitment !== undefined, atTerminal: terminal, planSha: given !== undefined });
  if (start.kind === "refuse") {
    deps.stderr(`${start.why}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  // Drawn words stay in memory until they are shown, directly above the approval prompt: they are journaled in that
  // same step, so a run stopped earlier (an error, Ctrl-C) leaves no commitment for words nobody saw, and the next run
  // draws new ones. They never reach the plan file or the run log.
  let pending =
    start.kind === "draw"
      ? drawPendingWords({
          journal: g.journal,
          answers: g.answers,
          drawBytes: deps.drawBytes,
          now: () => new Date(nowMs()),
        })
      : null;
  const activeCommitment = pending?.commitment ?? commitment;
  const file = `setup-${activeCommitment}.sealed`;
  const io = deps.files ?? nodeJournalIo();
  const {
    sealed,
    defendLicensed,
    check: licenceCheck,
  } = resolveCarriedLicence({
    pending,
    licensePath: parsed.license,
    account: g.account,
    nowMs: nowMs(),
    io,
    journalDir: g.journalDir,
    sidecarFile: file,
    journal: g.journal,
  });
  if (defendLicensed !== undefined) g.defendLicensed = defendLicensed;
  const licenceLines = licenceEntryLines({
    carried: sealed !== undefined,
    defendLicensed: g.defendLicensed === true,
    wordsDrawn: pending === null,
    carryCommand:
      (parsed.region ? `AWS_REGION=${quoteCommandArgument(parsed.region)} ` : "") +
      withSourceProfile(setupHint(deps, undefined, parsed), parsed.sourceProfile) +
      " --license <license-file>" +
      (Object.keys(parsed.parameters).length
        ? `\nThis command starts a new plan with default parameters. To keep your choices, add the license in Settings after running:\n  ${goLine(undefined, parsed)}`
        : ""),
    ...(licenceCheck === undefined ? {} : { check: licenceCheck }),
  });
  const showWords = (): string | undefined => {
    if (pending === null) return;
    const { commitment, lines, code, keep } = pending;
    const name = commitSetupWords({
      dir: g.journalDir,
      key: commitment,
      lines,
      files: deps.files,
      explicitPath: parsed.setupWordsFile,
      ...(sealed === undefined ? {} : { sealed: { file, bytes: sealed } }),
      keep,
    });
    print(["", ...setupWordsSavedLines(deps.env[JOURNAL_HOST_VAR] || g.journalDir, name), ""]);
    pending = null;
    return code;
  };
  const stage = goSessionStage(deps.env[GO_RUN_ENV]);
  const prior =
    given === undefined
      ? undefined
      : g.journal
          .lines()
          .filter((line) => wholeApproval(line) && line.plan_sha256 === given)
          .at(-1);
  if (
    (!stage || stage.planning) &&
    (!prior || parsed.license !== undefined) &&
    (sealed !== undefined || licenceCheck !== undefined || parsed.license !== undefined || terminal)
  )
    print(licenceLines);
  if (stage && (!stage.planning || prior))
    return await runRecordedGo(deps, g, parsed, stage, prior, receipt, sealed, activeCommitment);
  return await withSetupWordsRefusal(
    () => approveAndRunGo(deps, g, parsed, placement, given, activeCommitment, showWords, sealed),
    deps.stderr,
    setupHint(deps, "go", parsed),
  );
}

async function approveAndRunGo(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  placement: GoPlacement,
  planSha: string | undefined,
  commitment: string | undefined,
  showWords: () => string | undefined,
  sealed: Buffer | undefined,
): Promise<number> {
  const columns = setupColumns(deps);
  const print = (lines: readonly string[]): void => deps.stdout(`${wrapLines(lines, columns).join("\n")}\n`);
  const nowMs = (): number => deps.now?.() ?? Date.now();
  const terminal = wordsAtTerminal(deps) && deps.prompt !== undefined;
  let given = planSha;
  const approvals = g.journal.lines().filter(wholeApproval);
  const prior = given === undefined ? undefined : approvals.filter((line) => line.plan_sha256 === given).at(-1);
  const stage = goSessionStage(deps.env[GO_RUN_ENV]);
  const approvedAt = prior === undefined ? null : Date.parse(prior.ts);
  const newPlan = goLine(undefined, parsed);
  const approvalStop = () => expiredPlanLine(parsed, goRecordedDeadlines(g.journal.lines(), given, nowMs()));
  const expiredApproval = () => approvedAt !== null && approvalExpired(approvedAt, nowMs());
  if (expiredApproval()) {
    deps.stderr(`${approvalStop()}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  let opening: string | undefined;
  if (prior !== undefined && prior !== approvals.at(-1)) {
    deps.stderr(`A later plan was approved. Run ${setupHint(deps, "go", parsed)} to review the current plan.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (stage?.planning && prior !== undefined && prior.actor !== g.arn) {
    deps.stderr(
      `The AWS identity differs from the recorded approval. Run ${setupHint(deps, "go", parsed)} to approve under this identity.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  if (stage !== null && !stage.planning && given === undefined) {
    return writeStop(deps.stderr, {
      code: raiseSetupRefusal("GO_APPROVAL", "CONTINGENT"),
      cause: "The approved AWS session requires its exact plan hash. Review and approve the plan again.",
      next: setupHint(deps, "go", parsed),
    });
  }
  const iamUser = /^arn:aws[a-z-]*:iam::[0-9]{12}:user\//.test(g.arn);
  const approvalMfa = stage?.planning === true && iamUser && g.session.auth === "iam-access-key";
  if (stage?.planning && !iamUser && !g.arn.includes(":assumed-role/")) {
    deps.stderr("Sign in with an IAM user or an AWS role before running setup. Nothing was applied.\n");
    return ExitCode.CONFIG_INVALID;
  }
  if (stage?.planning && iamUser && !approvalMfa && g.session.auth !== "launcher-mfa") {
    const entry = iamUserEntryRefusals({
      arn: g.arn,
      session: g.session,
      env: deps.env,
      peopleRoleProblem: null,
      planning: true,
    });
    deps.stderr(formatEntryRefusals(entry, setupHint(deps, "go", parsed)));
    return ExitCode.CONFIG_INVALID;
  }
  if (stage?.planning && !iamUser && g.session.expiresAt === null) {
    deps.stderr(
      `AWS did not report when your role session expires. Sign in with a profile that supplies its expiry, then run ${setupHint(deps, "go", parsed)}.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  const sourceLifeMs = g.session.expiresAt === null ? null : g.session.expiresAt.getTime() - nowMs();
  const estimate = installEstimateMinutes(g.hosting, setupTimes(g.catalogue, g.hosting));
  if (
    stage?.planning &&
    prior === undefined &&
    g.session.auth !== "launcher-mfa" &&
    sourceLifeMs !== null &&
    sourceLifeMs < estimate * 60_000
  ) {
    const fresh = freshAwsSession(
      classifySource({ arn: g.arn, expiresAtMs: g.session.expiresAt?.getTime() ?? null, nowMs: nowMs() }),
      g.session.expiresAt?.getTime() ?? null,
      parsed.sourceProfile ?? g.session.profile,
    );
    deps.stderr(
      formatSetupRefusal(
        "SETUP_SESSION_TOO_SHORT",
        "PREFLIGHT",
        `The source session expires at ${g.session.expiresAt?.toISOString()}. Setup needs at least ${estimate} minutes left on the current AWS session to start. ${fresh} Then run ${setupHint(deps, "go", parsed)}.`,
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  const scopedInstaller = isScopedInstaller(g.arn);
  const subject = prior?.evidence?.find((entry) => entry.label === "controller subject")?.value;
  const handedOff = g.hosting === "eks" && scopedInstaller && prior !== undefined;
  // The approved controller identity is its digest alone: the readable entries beside it pass through the journal sweep,
  // which may rewrite the role ARNs they hold.
  const controllerBaseline = approvedControllerDigest(prior?.evidence);
  const refuseController = (code: string, sentence: string) => {
    const command = controllerNewPlanLine(parsed, deps.launcherTrust === undefined && !deps.env[JOURNAL_HOST_VAR]);
    deps.stderr(`${code}: ${sentence}\nMake a new plan with:\n${command}\n`);
    return ExitCode.CONFIG_INVALID;
  };
  const pinnedArn = `arn:${partitionOf(g.arn)}:eks:${g.session.region}:${g.account}:cluster/${g.answers.cluster}`;
  const observe = async (account: ControllerAccount) => {
    const cluster = await clusterOf(g);
    const reader = deps.controllerAccountReader;
    if (!cluster || !reader || cluster.arn !== pinnedArn) return null;
    return readControllerIdentity(
      g.aws,
      (ref) => reader(cluster, g.session)(ref),
      { name: g.answers.cluster, arn: cluster.arn },
      account,
    );
  };
  const changedController = () =>
    refuseController(
      raiseSetupRefusal("GO_PREFLIGHT_CHANGED", "APPROVED"),
      "The load balancer controller’s identity changed since approval.",
    );
  const unreadController = () =>
    refuseController(
      raiseSetupRefusal("GO_CONTROLLER_IDENTITY_UNREAD", "APPROVED"),
      "The load balancer controller’s identity could not be verified.",
    );
  let observed: ControllerIdentity | undefined;
  let carried: PreflightScreen["controller"];
  if (handedOff && (deps.controllerPods !== undefined || prior.parameters?.CONTROLLER_SERVICE_ACCOUNT !== undefined)) {
    const account = subject === undefined ? undefined : controllerAccount(subject);
    if (!controllerBaseline || !subject || !account)
      return refuseController(
        raiseSetupRefusal("GO_CONTROLLER_BASELINE_MISSING", "APPROVED"),
        "The approved controller identity is missing.",
      );
    const live = await observe(account);
    if (!live) return unreadController();
    if ("code" in live) return refuseController(live.code, live.sentence);
    // The digest binds the cluster ARN, the ServiceAccount and every role ARN the approval read. The role carried into
    // the preflight is the live one the digest just matched: approval required it to equal the approved controller role.
    if (controllerIdentityDigest(live.identity) !== controllerBaseline || live.identity.irsa === null)
      return changedController();
    observed = live.identity;
    carried = { serviceAccount: subject, roleArn: live.identity.irsa };
  }
  const localRelease = deps.releaseDir?.()?.release;
  const networkRequired = g.hosting === "eks" && releaseOffersEks(localRelease);
  if (
    g.hosting === "eks" &&
    deps.eksAccessReader === undefined &&
    localRelease?.verified.manifest.files["wardensec-applier.zip"] !== undefined
  ) {
    deps.stderr(
      `The Kubernetes access reader is unavailable. Run ${setupHint(deps, "go", parsed)} from the installer again.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  const network = networkRequired ? networkReceiptFor(deps, g) : null;
  if (networkRequired && !network) {
    deps.stderr(
      formatSetupRefusal(
        "EKS_NETWORK_UNVERIFIED",
        "CONTINGENT",
        `Have the administrator run ${eksAccessHint(deps, parsed)} to verify the embedded network.`,
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  const preflight = preflightScreenOf(g, deps, parsed.parameters, carried, {
    inventory: true,
    ...(prior?.plan_sha256 === undefined ? {} : { approval: prior.plan_sha256 }),
  });
  const screen = await preflight();
  const stopForDenied = (before?: ReadonlySet<DeniedSourceRead>) => {
    const reads = before === undefined ? requiredSetupReads(g) : g.sourceReads().filter((read) => !before.has(read));
    const stop = stopForDeniedSourceReads(deps, parsed, reads, g.session, g.arn, before !== undefined);
    if (stop !== null) g.sourceDenialReported = true;
    return stop;
  };
  // A known collision or refusal cannot be cleared by authenticating to complete an unrelated read.
  if (
    prior === undefined &&
    screen.rows.some(
      (row) => row.status === "refuse" && row.id !== "SOURCE_READ_DENIED" && row.id !== "SOURCE_READ_UNREAD",
    )
  ) {
    deps.stderr(`${preflightBlockLines(screen, setupHint(deps, "go", parsed)).join("\n")}\n`);
    if (given === undefined && screen.rows.some((r) => /^(BOOTSTRAP_STACK_EXISTS|DNS_ANSWER_CONFLICT)$/.test(r.id)))
      deps.stderr("No plan was made, so there is nothing to approve.\n");
    return ExitCode.CONFIG_INVALID;
  }
  const unread = stopForDenied();
  if (unread !== null) return unread;
  const applierZip = deps.releaseDir?.()?.release.verified.manifest.files[`${APPLIER_STACK}.zip`]?.sha256;
  const applierScope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn) };
  const applier = applierZip === undefined ? null : await describeDeployedApplier(g.aws);
  const isActivated = (held: Described | null | undefined) =>
    held?.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "ApplierZipVersion" && !!ParameterValue,
    );
  const applierEffect = (held: Described, installId: string | undefined) => {
    if (!installId || !applierZip) return null;
    const scope = { ...applierScope, installId };
    if (g.hosting !== "ecs" || !applierHostingDiffers(held, "ecs"))
      return approvedApplierEffect(held, scope, applierZip);
    if (scopedInstaller) return null;
    // An administrator's approved resume can migrate a legacy archive. Its reservation still belongs to the same
    // administrator-owned stack and must be verified before it is used in the plan.
    const legacyZip = held.Parameters?.find(({ ParameterKey }) => ParameterKey === "ApplierZipSha256")?.ParameterValue;
    return legacyZip && /^[0-9a-f]{64}$/.test(legacyZip) ? approvedApplierEffect(held, scope, legacyZip, true) : null;
  };
  const currentApplier = applier && isActivated(applier) ? applierEffect(applier, releaseAtOf(g)?.installId) : null;
  const currentNetwork = preflightNetworkOwnership(screen.facts);
  const clusterStackInstalledAgent = async () => {
    const cluster = await readBootstrapStack(g.aws, STACK_NAMES.cluster).catch(() => null);
    return (
      cluster !== null &&
      !/^(DELETE_|ROLLBACK_|CREATE_FAILED)/.test(cluster.status) &&
      cluster.parameters.ExistingPodIdentityAddon === ""
    );
  };
  const currentBase = screen.facts.foundation?.baseId ?? null;
  const previous = readPreflightJson(
    PreflightResources,
    () => prior?.evidence?.find(({ label }) => label === PREFLIGHT_RESOURCES)?.value,
  );
  const changedPreflight = (ids: readonly string[], details: readonly string[] = [], advancing = newPlan) => {
    deps.stderr(
      [
        formatSetupRefusal("GO_PREFLIGHT_CHANGED", "APPROVED", `Preflight changed (${ids.join(", ")}).`),
        ...details,
        advancing === newPlan ? "Make a new plan with:" : "Resume the approved plan with:",
        advancing,
        "",
      ].join("\n"),
    );
    return ExitCode.CONFIG_INVALID;
  };
  const unknownReservation = (
    detail = "Setup could not verify the applier’s approved Lambda concurrency reservation.",
  ) => changedPreflight(["LAMBDA_CONCURRENCY"], [detail], goLine(given, parsed));
  if (applier && g.hosting === "eks" && applierHostingDiffers(applier, "eks"))
    return unknownReservation(
      `The deployment applier is configured for ECS and the installation uses EKS. Run \`${latestBaseUpdateCommand()}\`.`,
    );
  if (applier && !scopedInstaller && g.hosting === "ecs" && applierHostingDiffers(applier, "ecs"))
    deps.stdout("Update wardensec-applier for ECS before bootstrap closure.\n");
  if (applier && scopedInstaller && g.hosting === "ecs" && applierHostingDiffers(applier, "ecs"))
    return unknownReservation(
      `The deployment applier is configured for another hosting. Resume from the administrator session with \`${latestBaseUpdateCommand()}\`.`,
    );
  if (applier === undefined || (isActivated(applier) && currentApplier === null)) return unknownReservation();
  if (prior && currentApplier && previous === null) return changedPreflight(["LAMBDA_CONCURRENCY"]);
  if (previous?.applier && previous.applier !== currentApplier?.id) return unknownReservation();
  if (applierZip && prior && previous) {
    const lines = g.journal.lines();
    const createdBase = lines.find(
      (line) =>
        line.status === RUNTIME_SOURCE_RECEIPT &&
        line.act_id === ACT.bootstrap &&
        line.evidence?.some(({ label, value }) => label === "whole approval" && value === given) &&
        line.evidence?.some(({ label, value }) => label === "stack" && value === STACK_NAMES.base),
    )?.stack_id;
    // A02 records its stacks' receipts only when it completes. A session that ends inside A02 (after the base, before
    // the release store or gate) leaves a base this approval made but no receipt for it yet: that base is the plan's
    // own progress when the approval read no base, A02 began under this approval, and the base carries the install
    // id the approved plan pinned (the plan hash binds it, rechecked below). Any other base still differs.
    const approvalAt = lines.reduce(
      (at, line, index) => (wholeApproval(line) && line.plan_sha256 === given ? index : at),
      -1,
    );
    const bootstrapBegun = lines
      .slice(approvalAt + 1)
      .some((line) => line.act_id === ACT.bootstrap && line.event === "approved" && line.status === "go");
    const pinnedInstall = keptInstallId(g.journalDir, deps.files);
    const ownBase =
      previous.base === null &&
      createdBase === undefined &&
      approvalAt >= 0 &&
      bootstrapBegun &&
      pinnedInstall !== undefined &&
      screen.facts.foundation?.baseInstallId === pinnedInstall
        ? currentBase
        : null;
    const approvedBase = previous.base ?? createdBase ?? ownBase;
    if ((approvedBase ?? null) !== currentBase)
      return changedPreflight(
        ["VPC_QUOTA"],
        ["The administrator base stack identity differs from the approved setup plan."],
      );
  }
  if (previous?.vpc && previous.vpc !== currentNetwork.vpc) return changedPreflight(["VPC_QUOTA"]);
  if (previous?.nat && previous.nat !== currentNetwork.nat) return changedPreflight(["EIP_QUOTA"]);
  if (previous && currentNetwork.vpc && !screen.facts.network?.vpcs.some(({ id }) => id === currentNetwork.vpc))
    return changedPreflight(["VPC_QUOTA"]);
  if (previous && screen.facts.ecsNatExpected && currentNetwork.nat === null) return changedPreflight(["EIP_QUOTA"]);
  const { exactReservation, proofFile } = goReservationProof(deps, g, stage, unknownReservation);
  let reserved = 0;
  if (prior && given && previous?.applier === null && currentApplier) {
    if (previous.reserve !== currentApplier.reserve) return unknownReservation();
    if (!scopedInstaller && (stage?.planning === true || (stage === null && prior.actor === g.arn))) {
      const verified = await exactReservation(currentApplier, given);
      if (verified === null) return ExitCode.CONFIG_INVALID;
      reserved = verified;
    } else {
      const path = join(g.journalDir, proofFile(given));
      const receipt = readPreflightJson(ReservationReceipt, () =>
        deps.files ? deps.files.read(path) : readFileSync(path, "utf8"),
      );
      if (receipt?.stack !== currentApplier.id || receipt.sha !== given || receipt.reserved !== currentApplier.reserved)
        return unknownReservation();
      reserved = receipt.reserved;
    }
  }
  // The approval offered the agent and the cluster stack now holds the one A05 installed: the approved row stands.
  const wardenAgent =
    previous?.podIdentityAgent === false &&
    preflightPodIdentityAgent(screen.facts) === true &&
    (await clusterStackInstalledAgent());
  const facts = approvalPreflight(
    previous
      ? preflightScreen(preflightBeforeInstallEffects(screen.facts, { ...previous, wardenAgent }, reserved))
      : screen,
  );
  if (applierZip) {
    const {
      base,
      vpc,
      nat,
      applier: stack,
    } = previous ?? { base: currentBase, ...currentNetwork, applier: currentApplier?.id ?? null };
    facts.INSTALL_RESOURCE_BASELINE = sha256Hex(JSON.stringify([base, vpc, nat, stack]));
  }
  if (!handedOff && g.hosting === "eks" && screen.controller !== undefined) {
    const account = controllerAccount(screen.controller.serviceAccount);
    const live = account && (await observe(account));
    if (!live) return unreadController();
    if ("code" in live) return refuseController(live.code, live.sentence);
    observed = live.identity;
    if (prior !== undefined && controllerIdentityDigest(observed) !== controllerBaseline) {
      if (!controllerBaseline)
        return refuseController(
          raiseSetupRefusal("GO_CONTROLLER_BASELINE_MISSING", "APPROVED"),
          "The approved controller identity is missing.",
        );
      return changedController();
    }
    if (observed.irsa !== screen.controller.roleArn)
      return refuseController(
        raiseSetupRefusal("GO_CONTROLLER_IDENTITY_UNREAD", "APPROVED"),
        "The controller’s ServiceAccount annotation does not match its running Pod identity.",
      );
  }
  if (observed !== undefined) facts.CONTROLLER_IDENTITY = controllerIdentityDigest(observed);
  if (prior !== undefined) {
    const recorded = prior.parameters ?? {};
    const changed = [...new Set([...Object.keys(recorded), ...Object.keys(facts)])].filter((id) => {
      const field = recorded[id];
      return typeof field !== "object" || field.sha256 !== facts[id];
    });
    if (changed.length > 0) {
      const details = screen.rows
        .filter((row) => changed.includes(row.id) && row.status === "refuse")
        .map((row) => row.sentence);
      deps.stderr(
        [
          formatSetupRefusal("GO_PREFLIGHT_CHANGED", "APPROVED", `Preflight changed (${changed.sort().join(", ")}).`),
          ...details,
          "Make a new plan with:",
          newPlan,
          "",
        ].join("\n"),
      );
      return ExitCode.CONFIG_INVALID;
    }
  }
  if (screen.verdict !== "go") {
    deps.stderr(`${preflightBlockLines(screen, setupHint(deps, "go", parsed)).join("\n")}\n`);
    if (given === undefined && screen.refusal === "BOOTSTRAP_STACK_EXISTS")
      deps.stderr("No plan was made, so there is nothing to approve.\n");
    return ExitCode.CONFIG_INVALID;
  }
  if (
    screen.controller &&
    parsed.parameters.ControllerRoleArn !== undefined &&
    screen.controller.roleArn !== parsed.parameters.ControllerRoleArn
  ) {
    deps.stderr(
      formatSetupRefusal(
        "CONTROLLER_SERVICE_ACCOUNT",
        "PREFLIGHT",
        "ControllerRoleArn does not match the running controller. Remove that override and read the setup plan again.",
        { prefix: "A10 refused", newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  }
  const latest = approvals.at(-1);
  const shown =
    given === undefined
      ? undefined
      : g.journal
          .lines()
          .filter((line) => line.event === "shown" && line.status === "go" && line.plan_sha256 === given)
          .at(-1);
  let recordedBindings: GoBindings | undefined;
  if (applierZip !== undefined && given !== undefined) {
    if (prior === undefined && shown === undefined) {
      deps.stderr(
        `The plan changed since that hash was taken. Nothing was applied.\nMake a new plan with:\n${newPlan}\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    try {
      recordedBindings = readRecordedBindings((prior ?? shown)?.evidence, g.hosting === "ecs");
    } catch (error) {
      deps.stderr(`${error instanceof Error ? error.message : runtimeInventoryRefusal(error)}\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  let silenceCountsFrom: string | undefined;
  let foundationTrust: z.infer<typeof FoundationTrust> | undefined;
  if (applierZip !== undefined) {
    const trustReads = new Set(g.sourceReads());
    if (given !== undefined) {
      const path = join(g.journalDir, `go-${given}.foundation-trust`);
      const held = readPreflightJson(FoundationTrust, () =>
        deps.files ? deps.files.read(path) : readFileSync(path, "utf8"),
      );
      const digest = (prior ?? shown)?.evidence?.find(({ label }) => label === FOUNDATION_TRUST)?.value;
      if (held && digest === sha256Hex(JSON.stringify(held))) foundationTrust = held;
    } else {
      const base = await describeOneStack(g.aws, STACK_NAMES.base, true, true).catch(() => undefined);
      if (base !== undefined) {
        const trust = await readInstallerTrust(g.aws, g.arn, g.answers.secondInstallerArn, base);
        if (!trust.ok) {
          const deniedTrust = stopForDenied(trustReads);
          if (deniedTrust !== null) return deniedTrust;
          deps.stderr(`Cannot verify installer trust: ${trust.unread}. Nothing was changed.\n`);
          return ExitCode.CONFIG_INVALID;
        }
        const held = Object.fromEntries(
          (base?.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
        );
        foundationTrust = {
          principalArn: trust.principalArn,
          InstallerTrust: held.InstallerTrust ?? trust.base.InstallerTrust ?? "",
          InstallerPrincipals: held.InstallerPrincipals ?? trust.base.InstallerPrincipals ?? "",
          PermissionSetName: held.PermissionSetName ?? trust.base.PermissionSetName ?? "",
        };
      }
    }
    if (foundationTrust === undefined) {
      const deniedTrust = stopForDenied(trustReads);
      if (deniedTrust !== null) return deniedTrust;
      deps.stderr(`Setup could not verify the approved InstallerTrust. Run ${setupHint(deps, "go", parsed)} again.\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  if (applierZip !== undefined && Object.hasOwn(g.catalogue.defaults.get(ACT.hub) ?? {}, SILENCE_COUNTS_FROM)) {
    if (given !== undefined) {
      silenceCountsFrom = (prior ?? shown)?.evidence?.find(({ label }) => label === SILENCE_COUNTS_FROM)?.value;
    } else {
      const held = await readBootstrapStack(g.aws, STACK_NAMES.hub).catch(() => null);
      silenceCountsFrom = held?.parameters[SILENCE_COUNTS_FROM] ?? String(Math.floor(nowMs() / 1000));
    }
    if (!/^(0|[1-9][0-9]*)$/.test(silenceCountsFrom ?? "")) {
      deps.stderr(
        `The plan does not bind SilenceCountsFrom. Run ${newPlan} to review it again. Nothing was applied.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
  }
  // Once an approval expires, a fresh review of identical changes needs a different hash, including for flag approval.
  const previousApproval =
    prior === undefined && latest !== undefined && approvalExpired(Date.parse(latest.ts), nowMs())
      ? String(latest.seq)
      : (prior ?? latest)?.evidence?.find((entry) => entry.label === "previous approval")?.value;
  const controllerGrant = observed && {
    namespace: observed.namespace,
    name: observed.name,
    cluster_arn: observed.clusterArn,
  };
  let access: EksAccess | null = null;
  let accessCheck: Awaited<ReturnType<typeof checkEksAccess>> | null = null;
  let bootstrapObjectUids: string | undefined;
  let defaultAccount: DefaultServiceAccountPlan | undefined;
  let clusterRead: ((ref: KubeRef) => Promise<KubeObject | null>) | undefined;
  if (g.hosting === "eks" && deps.eksAccessReader !== undefined) {
    access = await eksAccessOf(deps, g, observed);
    if (access !== null) {
      const installId = keptInstallId(g.journalDir, deps.files);
      const receipts = accessReceipts(g.journalDir, access.cluster.arn, access.sha256, deps.files);
      const get = deps.eksAccessReader(access.cluster);
      let bootstrapAnnotations: Readonly<Record<string, string>> | undefined;
      const local = deps.releaseDir?.()?.release;
      if (prior && given && local && installId) {
        const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn), installId };
        try {
          const edge = await runtimeSource(g.aws, local, scope, STACK_NAMES.edge);
          requireRuntimeSource(g, given, STACK_NAMES.edge, edge, undefined, recordedBindings);
          const target = edge.outputs.ConsoleTargetGroupArn;
          if (
            target &&
            verifiedConsoleTargetPrefix(target, scope.region, scope.account, installId) === access.targetPrefix &&
            target.startsWith(`arn:${scope.partition}:`)
          ) {
            const expected = bootstrapNamespaceAnnotations(local.verified.release_sha256, target);
            const namespace = await get({ apiVersion: "v1", kind: "Namespace", namespace: null, name: "wardensec" });
            const held = z
              .object({ metadata: z.object({ annotations: z.record(z.string(), z.string()) }) })
              .safeParse(namespace);
            if (
              held.success &&
              Object.entries(expected).every(([key, value]) => held.data.metadata.annotations[key] === value)
            )
              bootstrapAnnotations = expected;
          }
        } catch {
          // Inconclusive evidence gives the routine access check no install-owned differences to accept.
        }
      }
      accessCheck = await checkEksAccess(
        access.manifest,
        get,
        receipts,
        installId && (handedOff || bootstrapAnnotations !== undefined)
          ? {
              installId,
              networkInstall: network?.installId,
              scopedInstaller: handedOff,
              ...(bootstrapAnnotations === undefined ? {} : { bootstrapAnnotations }),
            }
          : undefined,
      );
      if (accessCheck.state === "applied") {
        const identities = seedIdentities(access.manifest, receipts);
        if (identities === null || identities === "{}") {
          deps.stderr(
            `Setup could not verify BootstrapObjectUIDs for the cluster access manifest. Run ${setupHint(deps, "go", parsed)} again.\n`,
          );
          return ExitCode.CONFIG_INVALID;
        }
        bootstrapObjectUids = identities;
        clusterRead = get;
        const defaultRef = {
          apiVersion: "v1",
          kind: "ServiceAccount",
          namespace: "wardensec",
          name: "default",
        } as const;
        const liveDefault = await get(defaultRef).catch(() => null);
        const accountPlan = installId ? planDefaultServiceAccount(liveDefault, installId) : null;
        if (accountPlan === null) {
          deps.stderr(
            `Setup could not verify the default ServiceAccount in the wardensec namespace. Run ${setupHint(deps, "go", parsed)} again.\n`,
          );
          return ExitCode.CONFIG_INVALID;
        }
        defaultAccount = accountPlan;
        if (given !== undefined) {
          const approved = readPreflightJson(
            DefaultAccountReview,
            () => (prior ?? shown)?.evidence?.find(({ label }) => label === "default ServiceAccount")?.value,
          );
          const equal = approved && sha256Hex(JSON.stringify(approved)) === sha256Hex(JSON.stringify(accountPlan));
          const applied =
            approved &&
            bootstrapAnnotations !== undefined &&
            approved.uid === accountPlan.uid &&
            accountPlan.paths.length === 0 &&
            canonicalJson(approved.fields) === canonicalJson(accountPlan.fields);
          if (!approved || (!equal && !applied)) {
            deps.stderr(
              `The approved ServiceAccount wardensec/default has changed. Run ${setupHint(deps, "go", parsed)} again.\n`,
            );
            return ExitCode.CONFIG_INVALID;
          }
          defaultAccount = approved;
        }
        if (
          given !== undefined &&
          (prior ?? shown)?.evidence?.find(({ label }) => label === "BootstrapObjectUIDs")?.value !==
            sha256Hex(identities)
        ) {
          deps.stderr(
            `The approved BootstrapObjectUIDs could not be verified. Run ${setupHint(deps, "go", parsed)} to review the cluster access objects again.\n`,
          );
          return ExitCode.CONFIG_INVALID;
        }
      }
    }
  }
  // A rollback that ended after the last run is recorded before the plan and its steps read the stacks. When this read
  // fails, for example because somebody replaced the stack, nothing is recorded. Each step reads its own stack again,
  // and names the reason when it stops.
  if (given !== undefined) {
    const known = g.sourceReads().map(({ check, target }) => `${check} ${target}`);
    const stuck = await readUnseenRollbacks(g.aws, g.journal, new Date(nowMs()));
    g.extraReads = g.sourceReads().filter(({ check, target }) => !known.includes(`${check} ${target}`));
    if (stuck.length > 0) {
      for (const { stackId, region } of stuck)
        deps.stderr(
          `${[`${stackId} is UPDATE_ROLLBACK_FAILED: CloudFormation could not put setup's last change back.`, ...stuckRollbackLines(stackId, region)].join("\n")}\n`,
        );
      return ExitCode.FAILED;
    }
  }
  const planReads = new Set(g.sourceReads());
  const made = await goPlanOf(
    deps,
    g,
    parsed,
    commitment ?? null,
    screen.controller,
    facts,
    previousApproval,
    screen.sharedEndpoints,
    network,
    applier,
    silenceCountsFrom,
    recordedBindings,
    bootstrapObjectUids,
    defaultAccount,
    foundationTrust,
    clusterRead,
  );
  if (!made.ok) {
    const deniedInputs = stopForDenied(planReads);
    if (deniedInputs !== null) return deniedInputs;
    deps.stderr(`${made.lines.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (
    g.hosting === "eks" &&
    deps.eksAccessReader !== undefined &&
    (access === null || accessCheck?.state !== "applied")
  ) {
    if (access !== null && accessCheck !== null) {
      print(
        administratorPlanLines(
          {
            ...made.plan,
            ...(network === null ? {} : { embedded_network: network }),
            eks_access_sha256: access.sha256,
            eks_target_prefix: access.targetPrefix,
            ...(controllerGrant && { eks_controller: controllerGrant }),
          },
          { accessStop: true, columns: setupColumns(deps), typicalMs: made.typicalMs },
        ),
      );
      accessReceipts(g.journalDir, access.cluster.arn, access.sha256, deps.files).offer();
    }
    if (given !== undefined && accessCheck?.state === "different") {
      deps.stderr(
        `The approved BootstrapObjectUIDs could not be verified for ${accessCheck.objects.join(", ")}. Run ${setupHint(deps, "go", parsed)} to review the cluster access objects again.\n`,
      );
    } else {
      deps.stderr(
        `${(
          access === null || accessCheck === null
            ? [
                "Setup stopped before approval. The cluster access manifest could not be made from this release and cluster.",
              ]
            : eksAccessBlockLines(accessCheck, access.path, access.sha256, made.plan.release, goLine(undefined, parsed))
        ).join("\n")}\n`,
      );
    }
    return ExitCode.CONFIG_INVALID;
  }
  let baseline: SharedSettingsBaseline | undefined;
  // After A02, current settings can already include our changes. Carry the approval that saw the original estate.
  const original = approvals.filter((line) => line.evidence?.some((e) => e.label === "shared baseline")).at(-1);
  const started = releaseAtOf(g)?.installId !== undefined;
  if (
    made.plan.install_id &&
    made.plan.first_signature_actions?.length &&
    (given !== undefined || !started || original !== undefined)
  ) {
    const installId = made.plan.install_id;
    if (given === undefined && !started) {
      try {
        const cut = dnsChangeJournal(g.journalDir).readCut(g.answers.zone);
        const targets = sharedTargets(
          made.plan,
          g.answers.cluster,
          g.hosting,
          screen.sharedEndpoints ?? "",
          g.answers.zone,
          cut?.parentZoneId,
        );
        baseline = await captureSharedBaseline(
          {
            schemaVersion: 1,
            installId,
            account: g.account,
            region: g.session.region,
            hosting: g.hosting,
            capturedAt: new Date(nowMs()).toISOString(),
          },
          targets,
          (target) => sharedReader(deps, g, access, target),
        );
      } catch (error) {
        deps.stderr(`${sharedReadStop(error, "before", g.session.profile).join("\n")}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    } else {
      const record = given === undefined ? original : (prior ?? shown);
      const file = `go-${given ?? record?.plan_sha256}.baseline`;
      baseline = approvedBaseline(
        readGoFile(deps, g.journalDir, file),
        installId,
        record?.evidence?.find((e) => e.label === "shared baseline")?.value,
      );
      if (
        !baseline ||
        baseline.account !== g.account ||
        baseline.region !== g.session.region ||
        baseline.hosting !== g.hosting
      ) {
        deps.stderr(`${changedBaselineStop(file)}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    }
  }
  const plan = {
    ...made.plan,
    ...(baseline ? { baselineSha256: baselineSha256(baseline) } : {}),
    ...(network === null ? {} : { embedded_network: network }),
    ...(access === null ? {} : { eks_access_sha256: access.sha256, eks_target_prefix: access.targetPrefix }),
    ...(controllerGrant && { eks_controller: controllerGrant }),
    ...(sealed === undefined || commitment === undefined
      ? {}
      : {
          setup_license: {
            key: setupLicenseKey(commitment),
            sha256: createHash("sha256").update(sealed).digest("hex"),
          },
        }),
  };
  const sha = wholePlanSha256(plan);
  const { windowSeconds, bindings } = made;
  const checkpoints = setupCheckpointTimes(plan, made.typicalMs);
  const { renewMfa, ...signIn } = planSession({
    arn: g.arn,
    auth: g.session.auth,
    expiresAt: g.session.expiresAt,
    mfaStarted: deps.env[MFA_STARTED_ENV] ?? "",
    windowSeconds,
    estimateMinutes: made.estimateMinutes,
    checkpoints,
    nowMs: nowMs(),
    planning: stage?.planning === true,
    approvalMfa,
  });
  const bindingEvidence = [
    ...(plan.baselineSha256 ? [{ label: "shared baseline", value: plan.baselineSha256 }] : []),
    ...Object.entries(bindings ?? {}).map(([label, value]) => ({ label, value })),
    ...(bootstrapObjectUids === undefined
      ? []
      : [{ label: "BootstrapObjectUIDs", value: sha256Hex(bootstrapObjectUids) }]),
    ...(defaultAccount === undefined
      ? []
      : [{ label: "default ServiceAccount", value: JSON.stringify(defaultAccount) }]),
    ...(foundationTrust === undefined
      ? []
      : [{ label: FOUNDATION_TRUST, value: sha256Hex(JSON.stringify(foundationTrust)) }]),
  ];
  const capacity = screen.rows.find((row) => row.id === "LAMBDA_CONCURRENCY" && row.status === "posture")?.sentence;
  const followUp = screen.rows.filter((r) => r.id === "DEFEND_CONTROL_PLANE_SUBNETS").map((r) => r.sentence);
  if (g.hosting === "eks" && screen.controller !== undefined) {
    followUp.push(
      "R9 checks the controller’s KeepOffWardensecEdge and KeepOffWardensecEdgeSgAndPool denies after A10 creates the console endpoint. Apply the policy shown by R9 if it remains open.",
    );
  }
  const diagnostics = [
    ...placement.lines,
    ...signIn.lines,
    ...(capacity === undefined ? [] : [capacity]),
    ...screen.rows.filter((r) => r.id === "IMAGE_PULL_POLICY" || r.id === "IMAGE_PULL_UNREAD").map((r) => r.sentence),
    ...followUp,
    ...(screen.approvalChecks ?? []),
    ...deniedSourceReadRows(g.sourceReads(), false).map(({ sentence }) => sentence),
    ...(screen.contingent ?? []),
    PULL_LIMIT,
    ...(made.rolesNote === null ? [] : [made.rolesNote]),
    ...made.suppliedAccess,
  ];
  const planFacts = await readGoPlanFacts(g, deps, plan, given, nowMs);
  const hostDir = deps.env[JOURNAL_HOST_VAR] || g.journalDir;
  const view = {
    ...(g.hosting === "ecs"
      ? {
          ecsSteps: new Map(
            g.catalogue.acts.filter((a) => a.id === ACT.ecsNetwork || a.id === ACT.ecsDeploy).map((a) => [a.id, a]),
          ),
        }
      : {}),
    typicalMs: made.typicalMs,
    trailNote: made.trailNote,
    approve: goLine(sha, parsed),
    facts: {
      ...planFacts,
      logPoliciesAfterInstall: screen.facts.logPolicyQuota?.afterInstall,
      approvalMfa: approvalMfa || renewMfa,
      typicalMs: made.typicalMs,
      sessionWork: {
        checkpoints,
        now: nowMs(),
        expiry: g.session.expiresAt?.getTime() ?? null,
        mode: signIn.mode,
        freshAtStart: signIn.freshAtStart,
        ...(iamUser ? { renewalMs: windowSeconds * 1000 } : {}),
      },
      ...(iamUser && !bindings ? { mfaWindowMinutes: windowSeconds / 60 } : {}),
      trailNote: made.trailNote,
      management: placement.management,
    },
  };
  const short = sha.slice(0, 8);
  if (!(await stillApprovedScope(deps, g))) return ExitCode.CONFIG_INVALID;
  let bootstrapValues: Extract<A02Values, { ok: true }> | undefined;
  const blocked = await goBlocker(
    plan.eksReaderProofSha256 ? { ...deps, approvedEksReadersSha256: plan.eksReaderProofSha256 } : deps,
    g,
    preflight,
    stage === null ? undefined : windowSeconds,
    (values) => {
      bootstrapValues = values;
    },
  );
  const denied = stopForDenied();
  if (denied !== null) return denied;
  if (blocked !== null) {
    const next =
      given === undefined
        ? "No plan was made, so there is nothing to approve."
        : "Setup stopped before applying the approved plan.";
    deps.stderr(`${[...blocked, next].join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const settings = () =>
    planSettings(plan.acts, (act) => {
      const template = g.catalogue.templates.get(act.id);
      return templateNoEcho(template === undefined ? undefined : signedTemplateOf(deps, template)?.());
    });
  if (given === undefined) {
    if (foundationTrust)
      writeGoPlan(g.journalDir, `go-${sha}.foundation-trust`, JSON.stringify(foundationTrust), deps.files);
    if (baseline) writeGoPlan(g.journalDir, `go-${sha}.baseline`, canonicalJson(baseline), deps.files);
    writeGoPlan(g.journalDir, planSettingsFile(sha), JSON.stringify(settings()), deps.files);
    for (const row of plan.eksReaders ?? []) {
      if (row.administrator?.accessPlan)
        accessReceipts(g.journalDir, row.arn, row.administrator.accessPlan, deps.files).offer();
    }
    const nodeStep = plan.acts.find((step) => step.id === ACT.cluster);
    const forecast =
      nodeStep === undefined ? [] : nodeForecastLines(nodeStep.committed, await readNodeScheduling(deps, g));
    const reviewed = await showGoPlan(
      deps,
      parsed,
      plan,
      { ...view, facts: { ...view.facts, columns } },
      {
        dir: g.journalDir,
        hostDir,
        short,
        terminal,
        approvalEnd: nowMs() + APPROVAL_LIFETIME_MS,
        advice: approvalAdvice(screen.rows),
        diagnostics: [...diagnostics, ...forecast],
      },
    );
    g.journal.append(
      {
        act_id: "-",
        event: "shown",
        plan_sha256: sha,
        status: "go",
        ...(bindingEvidence.length === 0 && silenceCountsFrom === undefined
          ? {}
          : {
              evidence: [
                ...bindingEvidence,
                ...(silenceCountsFrom === undefined ? [] : [{ label: SILENCE_COUNTS_FROM, value: silenceCountsFrom }]),
              ],
            }),
      },
      new Date(nowMs()),
    );

    if (!reviewed) {
      deps.stdout(`Review stopped. Reopen the full plan with:\n${goLine(undefined, parsed, ["--full"])}\n`);
      return ExitCode.OK;
    }
    const readerPending =
      plan.eksReaders?.some(({ publicEndpoint }) => publicEndpoint) && plan.eksReaderInstallId === undefined;
    if (parsed.full || parsed.verbose) {
      showWords();
      if (parsed.full && !readerPending) deps.stdout(`approve it:  ${view.approve}\n`);
      return ExitCode.OK;
    }
    if (readerPending) return ExitCode.OK;
    if (!terminal || deps.prompt === undefined) {
      showWords();
      deps.stdout(`approve it:  ${view.approve}\n`);
      return ExitCode.OK;
    }
    if (bindings) {
      try {
        await readGoBindings(g.aws, g.session.region, g.hosting === "ecs", made.freshWindow, bindings);
      } catch (error) {
        deps.stderr(`${error instanceof Error ? error.message : runtimeInventoryRefusal(error)}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    }
    const prompt = deps.prompt();
    let asked: Awaited<ReturnType<typeof askGoApproval>>;
    try {
      asked = await askGoApproval((q) => prompt.ask(q), short, false, `${approvalQuestion(short)} `);
    } finally {
      prompt.close();
    }
    if (asked.kind !== "approved") {
      print(["Plan left unapproved. Nothing was applied."]);
      return asked.kind === "cancelled" ? ExitCode.CONFIG_INVALID : ExitCode.OK;
    }
    opening = showWords();
    // Only the process that displayed the plan can turn the reply into a full approval. The launcher reads the full
    // hash from this run's file to carry it into a fresh session, and as the sign that the plan was approved.
    given = sha;
    const run = deps.env[GO_RUN_ENV];
    if (validGoRunId(run)) writeGoPlan(g.journalDir, `go-${run}.plan-sha`, `${sha}\n`, deps.files);
  }
  // The deployment bundle must supply the scoped access-entry authority before this plan can be applied.
  if (plan.eksReaders?.some(({ publicEndpoint }) => publicEndpoint) && plan.eksReaderInstallId === undefined) {
    const unprepared = plan.eksReaders.find(({ publicEndpoint, proof }) => publicEndpoint && !proof);
    const command = unprepared?.administrator?.accessPlan;
    deps.stderr(
      plan.eksReaderReceiptPending && unprepared && command
        ? `The selected cluster’s reader receipt is missing. Run ${readerAccessCommand(unprepared.arn, command, plan.release)}.\n`
        : `${EKS_READER_WORDS.unavailable}\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }

  if (given !== sha) {
    deps.stderr(
      [
        "The plan changed since that hash was taken. Nothing was applied.",
        ...planSettingChanges(readPlanSettings(g.journalDir, given, deps.files), settings()),
        `approved  ${given}`,
        `this plan ${sha}`,
        WATCH_APPROVAL_CHANGE,
        `Read it with \`${goLine(undefined, parsed, ["--full"])}\` and approve the new plan.`,
        "",
      ].join("\n"),
    );
    return ExitCode.CONFIG_INVALID;
  }

  const expires = g.session.expiresAt?.getTime() ?? null;
  const acceptedAt = approvedAt ?? nowMs();
  const approvalEnd = acceptedAt + APPROVAL_LIFETIME_MS;
  const plannedReservation = plan.acts.find(({ id }) => id === ACT.bootstrap)?.committed[APPLIER_RESERVATION];
  const inputs: ApprovedGoInputs = {
    ...(baseline ? { baseline } : {}),
    plan,
    parameters: parsed.parameters,
    answers: g.answers,
    hosting: g.hosting,
    preflight: {
      verdict: screen.verdict,
      refusal: screen.refusal,
      rows: screen.rows,
      ...(screen.controller && { controller: screen.controller }),
    },
    diagnostics,
    ...(bindings === undefined ? {} : { bindings }),
    access,
    ...(bootstrapValues === undefined ? {} : { bootstrapValues }),
    ...(silenceCountsFrom === undefined ? {} : { silenceCountsFrom }),
    applierAtApproval: currentApplier?.id ?? null,
    windowSeconds,
  };
  const rememberApproval = () => {
    const recorded = JSON.stringify(inputs);
    writeGoPlan(g.journalDir, goInputsFile(sha), recorded, deps.files);
    g.journal.append(
      {
        act_id: "-",
        event: "approved",
        plan_sha256: sha,
        status: "go",
        evidence: [
          { label: APPROVED_GO_INPUTS, value: sha256Hex(recorded) },
          ...bindingEvidence,
          ...(silenceCountsFrom === undefined ? [] : [{ label: SILENCE_COUNTS_FROM, value: silenceCountsFrom }]),
          {
            label: PREFLIGHT_RESOURCES,
            value: JSON.stringify({
              base: currentBase,
              ...currentNetwork,
              applier: currentApplier?.id ?? null,
              reserve: plannedReservation,
              podIdentityAgent: preflightPodIdentityAgent(screen.facts),
            }),
          },
          ...(sealed
            ? [
                { label: "sealed licence", value: sha256Hex(sealed) },
                { label: "licensed product", value: g.defendLicensed ? "defend" : "watch" },
              ]
            : []),
          ...(previousApproval === undefined ? [] : [{ label: "previous approval", value: previousApproval }]),
          ...(screen.controller === undefined
            ? []
            : [
                { label: "controller subject", value: screen.controller.serviceAccount },
                { label: "controller role", value: screen.controller.roleArn },
                ...(observed === undefined ? [] : controllerEvidence(observed)),
              ]),
        ],
        parameters: Object.fromEntries(
          Object.entries(facts).map(([id, digest]) => [id, { noEcho: true as const, sha256: digest }]),
        ),
      },
      new Date(acceptedAt),
    );
    print([`You can continue this plan until ${new Date(approvalEnd).toISOString()}.`]);
  };
  if (expiredApproval()) {
    deps.stderr(`${approvalStop()}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (stage !== null) {
    if (prior === undefined) rememberApproval();
    if (opening !== undefined && plan.first_signature_actions?.length)
      writeGoPlan(g.journalDir, `go-${stage.run}.sha.pair`, opening, deps.files);
    writeGoPlan(
      g.journalDir,
      `go-${stage.run}.sha`,
      goSessionReceipt(
        sha,
        iamUser ? windowSeconds : 0,
        iamUser ? 0 : (expires ?? 0),
        approvalMfa || renewMfa ? "renew" : "none",
      ),
      deps.files,
    );
    return GO_ISSUE_SESSION_EXIT;
  }
  if (prior === undefined) rememberApproval();
  return executeGo(deps, g, parsed, sha, inputs, { stage, approvalEnd, sourceExpiry: null }, sealed, commitment);
}

function goReservationProof(
  deps: SetupDeps,
  g: Ground,
  stage: GoStage,
  unknownReservation: (detail?: string) => number,
) {
  const applierScope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn) };
  const proofFile = (sha: string) => `go-${stage?.run ?? sha}.reservation`;
  const exactReservation = async (
    effect: NonNullable<ReturnType<typeof approvedApplierEffect>>,
    sha: string,
  ): Promise<0 | 1 | 2 | null> => {
    const actual = await readApplierConcurrency({
      ...applierScope,
      credentials: credentialsFor(g.session),
      loader: deps.loader,
    });
    if (actual === "denied") {
      unknownReservation(
        "The administrator needs lambda:GetFunctionConcurrency on wardensec-applier and wardensec-applier-fuse before setup can resume.",
      );
      return null;
    }
    if (actual === "unread") {
      unknownReservation();
      return null;
    }
    let slots: 0 | 1 | 2 | null = null;
    if (effect.reserve === "yes") {
      if (actual.applier === 1 && actual.fuse === 1) slots = APPLIER_RESERVED_SLOTS;
      else if (effect.legacy && actual.applier === 1 && actual.fuse === "absent") slots = 1;
    } else if (actual.applier === null && (actual.fuse === null || (effect.legacy && actual.fuse === "absent"))) {
      slots = 0;
    }
    if (slots === null) {
      unknownReservation();
      return null;
    }
    const recorded = JSON.stringify({ stack: effect.id, sha, reserved: slots });
    writeGoPlan(g.journalDir, proofFile(sha), recorded, deps.files);
    if (stage !== null) writeGoPlan(g.journalDir, `go-${sha}.reservation`, recorded, deps.files);
    return slots;
  };
  return { proofFile, exactReservation };
}

async function executeGo(
  deps: SetupDeps,
  g: Ground,
  parsed: Parsed,
  sha: string,
  inputs: ApprovedGoInputs,
  execution: GoExecutionSession,
  sealed: Buffer | undefined,
  commitment: string | undefined,
): Promise<number> {
  const { stage, approvalEnd, sourceExpiry } = execution;
  const {
    plan,
    preflight: screen,
    diagnostics,
    bindings,
    access,
    silenceCountsFrom,
    windowSeconds,
    applierAtApproval,
  } = inputs;
  const deadline = stage?.deadlineMs ?? null;
  const expires = g.session.expiresAt?.getTime() ?? null;
  const nowMs = (): number => deps.now?.() ?? Date.now();
  const resume = goLine(sha, parsed);
  if (deps.progress !== undefined) deps.progress.resume = resume;
  const observeWindow = async () => {
    const live = await readBootstrapStack(g.aws, STACK_NAMES.gate).catch(() => null);
    const at = nowMs();
    rememberGoWindow(g.journal, sha, setupBootstrapState(live, at), at);
    return live;
  };
  const trustProblem = await readApprovedPeopleTrust(g.aws, g.answers, g.arn, plan.supplied_roles_sha256);
  if (trustProblem !== null) return refuseGoApproval(deps, parsed, trustProblem, goLine(undefined, parsed));
  await observeWindow();
  const deadlines = (window?: Parameters<typeof goRecordedDeadlines>[3]) =>
    goRecordedDeadlines(g.journal.lines(), sha, nowMs(), window);
  const approvalStop = () => expiredPlanLine(parsed, deadlines());
  const expiredApproval = (): SetupStop => ({
    code: raiseSetupRefusal("GO_APPROVAL_EXPIRED", "APPROVED"),
    cause: "The plan needs a new approval.",
    next: goLine(undefined, parsed),
  });
  const sessionStop = (cause?: string): SetupStop =>
    nowMs() >= approvalEnd
      ? expiredApproval()
      : {
          ...goSessionIssue(resume, deadline !== null, cause, [], parsed.sourceProfile ?? g.session.profile),
          origin: awsExpired ? "aws" : "warden",
        };
  const terminal = wordsAtTerminal(deps) && deps.prompt !== undefined;
  const print = (lines: readonly string[]): void => deps.stdout(`${wrapLines(lines, setupColumns(deps)).join("\n")}\n`);
  const hostDir = deps.env[JOURNAL_HOST_VAR] || g.journalDir;
  const wordsFile = () => {
    if (!commitment) return undefined;
    const name = setupWordsFileName(commitment);
    const explicit = parsed.setupWordsFile === undefined ? undefined : resolve(parsed.setupWordsFile);
    const local = explicit ?? join(g.journalDir, name);
    return (deps.files?.exists(local) ?? existsSync(local)) ? (explicit ?? join(hostDir, name)) : undefined;
  };
  const scopedInstaller = isScopedInstaller(g.arn);
  const boundSession = stage === null ? undefined : scopedInstaller ? ("installer" as const) : ("bootstrap" as const);
  const applierZip = deps.releaseDir?.()?.release.verified.manifest.files[`${APPLIER_STACK}.zip`]?.sha256;
  const plannedReservation = plan.acts.find(({ id }) => id === ACT.bootstrap)?.committed[APPLIER_RESERVATION];
  const unknownReservation = (
    detail = "Setup could not verify the applier’s approved Lambda concurrency reservation.",
  ) => {
    deps.stderr(
      formatSetupRefusal(
        "GO_PREFLIGHT_CHANGED",
        "APPROVED",
        `Preflight changed (LAMBDA_CONCURRENCY).\n${detail}\nResume the approved plan with:\n${resume}`,
        { newline: true },
      ),
    );
    return ExitCode.CONFIG_INVALID;
  };
  const { exactReservation, proofFile } = goReservationProof(deps, g, stage, unknownReservation);
  const readActiveApplier = async () => {
    const stack = await describeOneStack(g.aws, APPLIER_STACK, true, true);
    if (
      !stack?.Parameters?.some(
        ({ ParameterKey, ParameterValue }) => ParameterKey === "ApplierZipVersion" && ParameterValue,
      )
    )
      return null;
    const location = releaseAtOf(g);
    if (!location?.installId || !applierZip) throw new Error("The applier's release store could not be verified.");
    const scope = {
      account: g.account,
      region: g.session.region,
      partition: partitionOf(g.arn),
      installId: location.installId,
    };
    const effect = approvedApplierEffect(stack, scope, applierZip);
    if (!effect) throw new Error("The applier's approved identity could not be verified.");
    return effect;
  };
  const validReservation = (active: NonNullable<Awaited<ReturnType<typeof readActiveApplier>>>, name: string) => {
    const proof = readPreflightJson(ReservationReceipt, () => readGoFile(deps, g.journalDir, name));
    return proof?.stack === active.id && proof.sha === sha && proof.reserved === active.reserved;
  };
  let applierMigrated = false;
  if (!scopedInstaller && g.hosting === "ecs" && applierZip) {
    const stack = await describeDeployedApplier(g.aws);
    if (stack === undefined)
      return unknownReservation("Could not read Hosting on wardensec-applier through DescribeStacks.");
    if (stack && applierHostingDiffers(stack, "ecs")) {
      const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn) };
      const port = deps.bootstrap?.({ ...scope, journalDir: g.journalDir, credentials: credentialsFor(g.session) });
      const pins = plan.acts.find(({ id }) => id === ACT.bootstrap)?.committed;
      if (
        !port ||
        pins?.["wardensec-applier.zip sha256"] !== applierZip ||
        pins?.["wardensec-applier.yaml sha256"] !==
          port.release.verified.manifest.files["wardensec-applier.yaml"]?.sha256 ||
        nowMs() >= approvalEnd
      )
        return unknownReservation("The approved ECS applier migration could not be verified.");
      const result = await applyEcsApplierMigration(
        deps,
        port,
        scope,
        (lines) => print(lines),
        async () => nowMs() < approvalEnd,
      );
      if (!result) return ExitCode.FAILED;
      applierMigrated = true;
    }
  }
  if (stage !== null && applierZip) {
    let active: Awaited<ReturnType<typeof readActiveApplier>>;
    try {
      active = await readActiveApplier();
    } catch (error) {
      if (classifyExpiry(error) === "expired") {
        const stop = goSessionStop(resume, deadline !== null, setupColumns(deps), undefined, deadlines());
        deps.stderr(`${stop.lines.join("\n")}\n`);
        return stop.exit;
      }
      return unknownReservation();
    }
    if (applierAtApproval !== null && active?.id !== applierAtApproval) return unknownReservation();
    if (active && applierAtApproval === null) {
      if (active.reserve !== plannedReservation) return unknownReservation();
      if (scopedInstaller) {
        if (!validReservation(active, proofFile(sha)) && !validReservation(active, `go-${sha}.reservation`))
          return unknownReservation();
      } else if (!validReservation(active, proofFile(sha)) && (await exactReservation(active, sha)) === null) {
        return ExitCode.CONFIG_INVALID;
      }
    }
  }
  if (applierMigrated) {
    const store = await describeOneStack(g.aws, RELEASE_STACK, true, true);
    if (
      store?.Parameters?.some(
        ({ ParameterKey, ParameterValue }) => ParameterKey === "BootstrapPrincipalArn" && ParameterValue === "",
      )
    ) {
      print(["The ECS applier is ready. Continue the approved setup in the scoped installer session."]);
      return GO_RESUME_EXIT;
    }
  }
  const sessionEnd = Math.min(deadline ?? Infinity, expires ?? Infinity, sourceExpiry ?? Infinity);
  const windowScope = { region: g.session.region, account: g.account, partition: partitionOf(g.arn) };
  const source = scopedInstaller ? deps.bootstrapSource?.(windowScope) : undefined;
  const door = scopedInstaller
    ? source
    : deps.bootstrap?.({ ...windowScope, journalDir: g.journalDir, credentials: credentialsFor(g.session) });
  const serialReadback = scopedInstaller
    ? source?.serialReadback
    : door
      ? callerWindowPort({ aws: door.aws, account: g.account, partition: windowScope.partition, roleGeneration: "2" })
      : undefined;
  const closure = scopedInstaller ? source?.closure?.(g.journalDir) : door?.window.closure;
  let awsExpired = false;
  let expiryStep: string | undefined;
  const endedWhile = () => {
    const when = Number.isFinite(sessionEnd) ? ` at ${new Date(sessionEnd).toISOString()}` : "";
    return `Your sign-in ended${when}${expiryStep === undefined ? "" : ` while setup was running ${expiryStep}`}.`;
  };

  const launcherRun = stage?.run ?? deps.env[GO_RUN_ENV];
  const name = `run-${sha.slice(0, 24)}.log`;
  const logPath = join(g.journalDir, name);
  const continued = deps.files?.exists(logPath) ?? existsSync(logPath);
  const append = goLog(logPath, continued, deps.files);
  const privateValues = privateGoValues(parsed);
  const planHashes = new Set([
    BUILT_IN_ROOT_SHA256,
    sha,
    plan.release_sha256,
    plan.acts_sha256,
    ...(plan.eks_access_sha256 ? [plan.eks_access_sha256] : []),
    ...(plan.embedded_network ? [plan.embedded_network.network_sha256] : []),
    ...plan.acts.map((a) => a.template_sha256 ?? ""),
  ]);
  const scrub = (text: string) => cleanGoLog(text, privateValues, planHashes);
  const log = (text: string) => append(scrub(text));
  const progress = goProgress(deps.stdout, terminal && !parsed.verbose, nowMs, deps.stdoutColumns ?? (() => 80));
  const settlingProgress = goSettling(progress, log, nowMs);
  let stopReported = false;
  let stopDiagnostics: readonly string[] = [];
  const stop = (issue: SetupStop) => {
    progress.clear();
    stopReported = true;
    return reportApprovedStop(issue, plan, g.aws, {
      columns: setupColumns(deps),
      approvalEnd,
      deadlines,
      nowMs: nowMs(),
      path: join(hostDir, name),
      write: deps.stderr,
      append,
      scrub,
    });
  };
  const session = (columns: number) =>
    sessionCard({
      columns,
      session: g.session,
      arn: g.arn,
      account: g.account,
      now: nowMs(),
      env: deps.env,
    });
  const screenPrint = (lines: readonly string[]) =>
    progress.say(`${wrapLines(lines, setupColumns(deps)).join("\n")}\n`);
  const say = (lines: readonly string[]) => {
    log(`${lines.join("\n")}\n`);
    if (parsed.verbose) print(lines);
  };
  if (!continued) log(`Plan ${sha} approved. ${plan.acts.length} steps.\n${session(100)}${diagnostics.join("\n")}\n`);
  if (!continued) {
    print([
      `Installing Warden: ${plan.acts.length} steps.${parsed.verbose ? ` Plan ${sha.slice(0, 16)} approved.` : ""}`,
      `Run log: ${join(hostDir, name)}`,
    ]);
  }
  if (parsed.verbose && !continued) print([session(setupColumns(deps)), ...diagnostics]);

  const planned = new Map(plan.acts.map((a) => [a.id, a]));
  const runtimeApproval =
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
      ? {
          sha,
          ...(plan.install_id === undefined ? {} : { installId: plan.install_id }),
          readers: (plan.eksReaders ?? []).flatMap(({ publicEndpoint, proof }) =>
            publicEndpoint && proof ? [proof] : [],
          ),
        }
      : undefined;
  const approvedReleaseBucket = async (installId: string) => {
    const release = deps.releaseDir?.()?.release;
    if (!release || !runtimeApproval) throw new Error("the approved release store could not be verified");
    const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn), installId };
    const store = await runtimeSource(g.aws, release, scope, RELEASE_STACK);
    requireRuntimeSource(g, sha, RELEASE_STACK, store, undefined, bindings);
    const bucket = `wardensec-release-${scope.account}-${installId}`;
    if (store.outputs.ReleaseBucketName !== bucket)
      throw new Error("the approved release bucket could not be verified");
    return bucket;
  };

  async function carryRuntimeSource(id: string): Promise<boolean> {
    const stack = g.catalogue.acts.find((act) => act.id === id)?.stack;
    const release = deps.releaseDir?.()?.release;
    if (!stack || !release || !runtimeSourceToCarry(g, sha, id, stack.name)) return true;
    const location = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account).catch(() => null);
    const installId = location === null || "unread" in location ? undefined : location.installId;
    if (!installId || (plan.install_id !== undefined && installId !== plan.install_id)) return true;
    const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn), installId };
    const aws = stack.region === g.session.region ? g.aws : inRegion(g.aws, stack.region);
    const source = await runtimeSource(aws, release, scope, stack.name, stack.region, undefined, g.aws).catch(
      () => null,
    );
    if (source && carriesRuntimeSource(g, sha, id, stack.name, source))
      recordRuntimeSource(deps, g, id, sha, stack.name, source.template, source.parameters, { stack_id: source.id });
    return true;
  }

  async function recordFoundationSource(id: string): Promise<boolean> {
    if (!runtimeApproval) return true;
    if (id !== ACT.bootstrap && id !== ACT.gateLearnsHub) return carryRuntimeSource(id);
    const release = deps.releaseDir?.()?.release;
    const location = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account);
    const installId = "unread" in location ? undefined : location.installId;
    if (!release || !installId) return false;
    const scope = { account: g.account, region: g.session.region, partition: partitionOf(g.arn), installId };
    try {
      if (plan.install_id !== undefined && installId !== plan.install_id)
        throw new Error(`${STACK_NAMES.base}: InstallId does not match the approved install id`);
      const names =
        id === ACT.bootstrap ? [STACK_NAMES.base, SIGN_IN_STACK, RELEASE_STACK, STACK_NAMES.gate] : [STACK_NAMES.gate];
      const sources = new Map<string, RuntimeSource>();
      for (const name of names) sources.set(name, await runtimeSource(g.aws, release, scope, name));
      if (id === ACT.bootstrap) {
        const gate = sources.get(STACK_NAMES.gate);
        for (const { name, stack, output } of A02_GATE_OUTPUTS) {
          const value = sources.get(stack)?.outputs[output] ?? (name === "SbomKeyArn" ? "" : undefined);
          if (value === undefined || gate?.parameters[name] !== value)
            throw new Error(`${STACK_NAMES.gate}: ${name} does not match ${stack} ${output}`);
        }
        const base = sources.get(STACK_NAMES.base);
        const store = sources.get(RELEASE_STACK);
        sources.set(SIGN_IN_STACK, await signInReadback(g.aws, scope, base, sources.get(SIGN_IN_STACK), gate));
        if (
          store?.parameters.InstallId !== base?.outputs.InstallId ||
          store?.parameters.NodeRoleArn !== base?.parameters.NodeRoleArn
        ) {
          const field = store?.parameters.InstallId !== base?.outputs.InstallId ? "InstallId" : "NodeRoleArn";
          throw new Error(`${RELEASE_STACK}: ${field} does not match ${STACK_NAMES.base} ${field}`);
        }
      }
      for (const [name, source] of sources) {
        const existing = g.journal
          .lines()
          .find(
            (row) =>
              row.status === RUNTIME_SOURCE_RECEIPT &&
              row.act_id === id &&
              row.evidence?.some((value) => value.label === "whole approval" && value.value === sha) &&
              row.evidence?.some((value) => value.label === "stack" && value.value === name),
          );
        if (existing && existing.stack_id !== source.id)
          throw new Error(`${name}: the approved stack identity changed`);
        if (name === SIGN_IN_STACK) sameAsRecorded(source.parameters, existing?.parameters);
        if (bindings && id === ACT.bootstrap)
          verifyBindingParameters(bindings, name, source.parameters, existing && (existing.parameters ?? {}));
        if (id === ACT.bootstrap && name === STACK_NAMES.gate) {
          const version = source.parameters.GateZipVersion;
          if (!isPinnedS3Version(version)) throw new Error(`${name}: GateZipVersion could not be verified`);
          if (existing) {
            const want = existing.parameters?.GateZipVersion;
            if (typeof want !== "object" || want.sha256 !== sha256Hex(version))
              throw new Error(`${name}: GateZipVersion differs from the approved archive`);
          } else {
            const digest = release.verified.manifest.files["wardensec-gate.zip"]?.sha256;
            const actor =
              deps.bootstrapSource?.(scope)?.aws ??
              (!scopedInstaller
                ? deps.bootstrap?.({
                    ...scope,
                    credentials: credentialsFor(g.session),
                    journalDir: g.journalDir,
                  })?.aws
                : undefined);
            const held =
              digest &&
              (await actor
                ?.call(
                  "s3",
                  "HeadObject",
                  {
                    Bucket: `wardensec-templates-${scope.account}-${scope.region}-${installId}`,
                    Key: `code/${digest}`,
                    VersionId: version,
                    ChecksumMode: "ENABLED",
                    ExpectedBucketOwner: scope.account,
                  },
                  z.object({ VersionId: z.string(), ChecksumSHA256: z.string() }),
                )
                .catch(() => null));
            if (
              !digest ||
              !held ||
              held.VersionId !== version ||
              held.ChecksumSHA256 !== Buffer.from(digest, "hex").toString("base64")
            )
              throw new Error(`${name}: GateZipVersion does not match the verified A02 deployment archive`);
          }
        }
        if (!existing) {
          if (id === ACT.bootstrap) {
            for (const [binding, value] of Object.entries(planned.get(ACT.bootstrap)?.committed ?? {})) {
              if (!binding.startsWith(`${name} `)) continue;
              const key = binding.slice(name.length + 1);
              if (name === RELEASE_STACK && key === "BootstrapPrincipalArn") {
                if (source.parameters[key] !== "") throw new Error(`${name}: BootstrapPrincipalArn was not sealed`);
                continue;
              }
              if (Object.hasOwn(source.parameters, key) && source.parameters[key] !== value)
                throw new Error(`${name}: the approved ${key} could not be verified`);
            }
          }
          if (id === ACT.gateLearnsHub) {
            const hub = await runtimeSource(g.aws, release, scope, STACK_NAMES.hub);
            requireRuntimeSource(g, sha, STACK_NAMES.hub, hub, undefined, bindings);
            const authority = hub.outputs.AuthorityBucketName;
            if (!authority) throw new Error("the approved AuthorityBucket could not be verified");
            const nodeRole = await approvedGateNodeRole(g, release, scope, sha, bindings);
            requireRuntimeSource(g, sha, name, source, authority, bindings, nodeRole);
          }
          recordRuntimeSource(deps, g, id, sha, name, source.template, source.parameters, { stack_id: source.id });
        }
      }
      return true;
    } catch (error) {
      deps.stderr(`${runtimeInventoryRefusal(error)}\n`);
      return false;
    }
  }

  const close = g.hosting === "ecs" ? ECS_CLOSE : CLOSE;
  let readerPreparationComplete = false;
  const stepTimes = setupTimes(g.catalogue, g.hosting);
  const shared =
    parsed.command === "go" &&
    runtimeApproval &&
    plan.install_id &&
    (!scopedInstaller || (source?.serialWindow && (await readBootstrapGeneration(g, plan.install_id)) === "V2")) &&
    approvesSharedWindow(plan) &&
    wholePlanSha256(plan) === sha
      ? (deps.heldSession ?? new SetupHeldSession(sha, plan.install_id, nowMs, Math.min(approvalEnd, sessionEnd)))
      : undefined;
  if ((deps.heldSession && !shared) || (shared && (shared.plan !== sha || shared.install !== plan.install_id)))
    return refuseGoApproval(deps, parsed, "The approved serial deployment scope changed.");
  if (shared && deps.progress) deps.progress.cancelHeld = () => shared.cancel();
  const workMs = (act: PlanAct) => {
    const fallback = stepTimes.get(act.id) ?? bootstrapCloseBudget(act);
    return shared ? setupWorkMs(g.hosting, plan.watch_scope, act.id, fallback) : fallback;
  };
  function regionalCoverageRecorded(closed: boolean): boolean {
    const audit = plan.regional_audit;
    if (audit?.deployment !== "planned") return true;
    const completed = readCompletedAuditRegions(g.journalDir, deps.files);
    const missing = audit.regions.map(({ region }) => region).filter((region) => !completed.has(region));
    if (!missing.length) return true;
    const next = closed
      ? "Bootstrap access is closed. Setup cannot add forwarding now. Have an administrator verify the regional audit stacks and restore coverage before relying on these Regions."
      : `Run ${resume} to finish regional forwarding before closing bootstrap access.`;
    const message = `Regional forwarding is unconfirmed. Uncovered Regions: ${missing.join(", ")}. ${next}\n`;
    log(message);
    deps.stderr(message);
    return false;
  }
  let auditSubmitted = false;
  async function submitRegionalAudit(): Promise<boolean> {
    if (auditSubmitted) return true;
    auditSubmitted = true;
    const audit = plan.regional_audit;
    if (audit === undefined || audit.template_sha256 === null || !audit.regions.length) return true;
    const gate = deps.gate?.({ region: g.session.region, account: g.account }) ?? null;
    const protectedSetup =
      deps.bootstrapSource !== undefined &&
      deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined;
    const completed = readCompletedAuditRegions(g.journalDir, deps.files);
    const outcomes: readonly RegionalAuditOutcome[] = protectedSetup
      ? await withSetupWindowSession(
          {
            deadline: Math.min(approvalEnd, sessionEnd),
            stepMs: 2 * 60_000,
            ...(closure ? { closure } : {}),
            now: nowMs,
            owed: (message) => log(`Regional window close owed. ${message}\n`),
            settling: settlingProgress,
          },
          () =>
            approvedRegionalAudit(g, { ...deps, heldSession: shared }, audit, {
              installerMfaWindow: windowSeconds,
              bootstrapDeadline: Math.min(approvalEnd, sessionEnd),
              ...(runtimeApproval === undefined ? {} : { runtimeApproval }),
              ...(bindings === undefined ? {} : { bindings }),
            }),
        ).catch((error: unknown) => {
          if (error instanceof SetupWindowSessionEnded || error instanceof WindowCleanupError) throw error;
          return audit.regions.map(({ region }) => ({
            region,
            state: "failed" as const,
            cause: "BOOTSTRAP_AUDIT_REFUSED",
            lines: [regionalError(error)],
          }));
        })
      : gate === null || gate.executor !== "gate"
        ? audit.regions.map(({ region }) => ({ region, state: "not_started", cause: "BOOTSTRAP_SCOPE_UNREAD" }))
        : (
            await executeRegionalAudit(
              gate,
              audit,
              { release: plan.release_sha256, account: g.account, partition: partitionOf(g.arn) },
              { completed, onCompleted: (region) => recordCompletedAuditRegion(g.journalDir, region, deps.files) },
            )
          ).map((r) => ({ region: r.region, state: r.cause === null ? "completed" : "failed", cause: r.cause }));
    for (const line of formatRegionalAuditLines(outcomes, resume)) {
      log(`${line}\n`);
      deps.stdout(`${line}\n`);
    }
    // Only an open bootstrap gate can retry forwarding on the approved plan.
    return outcomes.every((o) => o.state !== "not_started" && o.state !== "failed");
  }
  const approvedPreflight =
    g.approvedPreflight === undefined
      ? () => preflightScreenOf(g, deps, undefined, undefined, { approval: sha })()
      : () => Promise.resolve(screen);
  const reasons = new Map<string, string>();
  let verdicts: ReadonlyMap<string, VerifyVerdict> | undefined;
  const goAlertCache: AlertRouteCache = new Map();
  const goAlert = (step: string, retryCommand: string, deadlineMs?: number) =>
    setupAlertInput(deps, g, step, { release: g.catalogue.release, retryCommand, deadlineMs, cache: goAlertCache });
  const goAlertIn = (step: string) => goAlert(step, resume, Math.min(approvalEnd, sessionEnd));
  const checkpoint = setupCheckpoint({
    launched: stage !== null,
    mfaDeadline: deadline,
    mfaWindowSeconds: windowSeconds,
    sourceExpiry,
    expires,
    closure,
    bound: { account: g.account, partition: partitionOf(g.arn), principal: g.arn, planSha: sha },
    resume,
    columns: setupColumns(deps),
    now: nowMs,
    stop: (lines) => port.fail(lines),
  });
  const receivedMs = (expires ?? Infinity) - nowMs();
  const renewEarly = (neededMs: number): number | null => {
    const wanted = earlyRenewalMs({
      neededMs,
      receivedMs,
      leftMs: (expires ?? Infinity) - nowMs(),
      sourceLeftMs: deadline === null && sourceExpiry !== null ? sourceExpiry - nowMs() : null,
    });
    return wanted !== null && checkpoint.covered(wanted) ? GO_RESUME_EXIT : null;
  };
  const renewSource = async (neededMs: number) => {
    const result = await checkpoint.renew(neededMs);
    if (result === GO_RENEW_EXIT && deadline === null) {
      const principal = g.journal
        .lines()
        .filter((line) => wholeApproval(line) && line.plan_sha256 === sha)
        .at(-1)?.actor;
      if (principal) {
        const mode = classifySource({ arn: principal, expiresAtMs: sourceExpiry, nowMs: nowMs() });
        screenPrint([
          `If automatic session renewal stops, follow these steps. ${freshAwsSession(mode, sourceExpiry, parsed.sourceProfile ?? g.session.profile)}`,
        ]);
      }
    }
    return result;
  };
  let lastDnsHandoff: DnsHandoffState | null = null;
  // One read-only template warm, shared by the address read and the next-step prefetch: a HeadObject whose
  // pinned version bootstrapTemplate then reuses instead of reading again. It submits nothing, so stack
  // writes stay serial; a miss or a refusal leaves the step to read for itself.
  // The security checklist's own rows; prerequisite rows (preflight and the R0 family) are never counted.
  const SECURITY_ROW_IDS: ReadonlySet<string> = new Set(INSTALL_ROWS.map((row) => row.id as string));
  const warmTemplate = async (act: PlanAct): Promise<void> => {
    const installId = releaseAtOf(g)?.installId;
    const template = g.catalogue.templates.get(act.id);
    if (
      !installId ||
      !runtimeApproval ||
      !template ||
      !act.stack ||
      template.sha256 !== act.template_sha256 ||
      act.region !== g.session.region ||
      nowMs() >= Math.min(approvalEnd, sessionEnd)
    )
      return;
    const source = deps.bootstrapSource?.({
      region: g.session.region,
      account: g.account,
      partition: partitionOf(g.arn),
    });
    if (!source) return;
    const { bucket, key } = deploymentTemplateLocation({
      account: g.account,
      installId,
      storeRegion: g.session.region,
      stack: act.stack,
      sha256: template.sha256,
      version: "",
    });
    if (g.preparedAddress?.bucket === bucket && g.preparedAddress.key === key) return;
    const version = await readTemplateVersion(source, g.account, bucket, key, template.sha256);
    if (version) g.preparedAddress = { bucket, key, version };
  };
  const shownNotices = new Set<string>();
  const port: GoPort = {
    heldSession: shared,
    catalogue: g.catalogue,
    reason: (id) => reasons.get(id),
    async controllerDeny() {
      const read = verdicts?.get(ACT.cluster);
      if (read === undefined || read.verdict === "unverifiable" || !controllerDenyOnly(read.result)) return null;
      const edge = await readBootstrapStack(g.aws, STACK_NAMES.edge).catch(() => null);
      const roleArn = edge?.parameters.ControllerRoleArn ?? "";
      const statement = edge?.outputs.ControllerDenyStatement ?? "";
      // The statement R9 read and the stack's own output must agree, or the generic stop names R9's reason instead.
      if (roleArn === "" || statement === "" || statement !== read.result.fix?.copy) return null;
      return { roleArn, statement, resume };
    },
    watcherRepair: async () => (await watcherZoneInventory(g)).missing.length > 0,
    async states() {
      const { walk, survey } = await walkNow({ ...deps, heldSession: shared }, g, approvedPreflight, true);
      verdicts = survey.verdicts;
      const out = new Map<string, "done" | "executed" | "skipped" | "pending">();
      for (const l of walk.lines) {
        reasons.set(l.act.id, l.why);
        out.set(l.act.id, l.state === "done" || l.state === "executed" || l.state === "skipped" ? l.state : "pending");
      }
      const workload = out.get(ACT.ecsDeploy);
      if (runtimeApproval && (workload === "done" || workload === "executed")) {
        const local = deps.releaseDir?.()?.release;
        const installId = releaseAtOf(g)?.installId;
        try {
          if (!local || !installId) throw new Error("the workload release and install could not be verified");
          const scope = { region: g.session.region, account: g.account, partition: partitionOf(g.arn), installId };
          const live = await runtimeSource(g.aws, local, scope, STACK_NAMES.runtime);
          if (live.parameters.Workload === "on")
            requireRuntimeSource(g, sha, STACK_NAMES.runtime, live, undefined, bindings);
        } catch (error) {
          deps.stderr(`${runtimeInventoryRefusal(error)}\n`);
          throw error;
        }
      }
      const pendingChart = pendingChartPlan(g, runtimeApproval?.sha, plan.release_sha256);
      if (pendingChart !== undefined) out.set(ACT.deploy, "pending");
      const closed =
        pendingChart === undefined && A11_DONE(walk) && (await observeWindow())?.parameters.GateBootstrap === "no";
      out.set(close, closed ? "done" : "pending");
      out.delete("A09");
      if (readerPreparationComplete) out.set("A11r", "done");
      return out;
    },
    prepareAddress: (act) => (act.stack === STACK_NAMES.address ? warmTemplate(act) : Promise.resolve()),
    prefetch: warmTemplate,
    earlyFinding(): Promise<EarlyFindingRead> {
      // The count is of findings from the security checklist rows the survey just executed against the
      // account (each row's own AWS reads). Prerequisite rows are never security checks; when no security
      // row was read — the ordinary state this early, before the console endpoint exists — the count is
      // unread, never zero.
      if (verdicts === undefined) return Promise.resolve({ count: null, checked: 0, unstarted: true });
      const read = earlySecurityCount(
        [...verdicts.values()].flatMap((verdict) => ("result" in verdict ? [verdict.result] : [])),
        SECURITY_ROW_IDS,
      );
      // A verdict without a result was still an attempted check: it must not collapse into unstarted
      // just because the projection above cannot count it.
      const attempted = [...verdicts.values()].some((verdict) => !("result" in verdict));
      return Promise.resolve(attempted && read.unstarted ? { count: null, checked: 0 } : read);
    },
    async earlyMail(): Promise<EarlyMailState> {
      try {
        const readback = await alertRoutesReadback(goAlert(ACT.hub, resume));
        return readback.alertsConfirmed
          ? "ready"
          : readback.observations.some((route) => route.state === "read_failed")
            ? "failed"
            : readback.observations.some((route) => route.state === "mismatch")
              ? "not-ready"
              : "pending";
      } catch {
        return "failed";
      }
    },
    async apply(act) {
      shared?.checkRunning();
      expiryStep = act.id;
      let drift: string[] | null = null;
      const notes: string[] = [],
        errors: string[] = [],
        warnings: string[] = [];
      const recordDiagnostic = (text: string, details: string[]) => {
        const safe = scrub(text);
        append(safe);
        collectStepErrors(details, goRuntimeScreenDetail(text, safe));
        const expired = goExpiryDiagnostic(safe);
        if (expired) awsExpired = true;
        return !expired;
      };
      const stepDeps: SetupDeps = {
        ...deps,
        heldSession: act.deploy_window === HELD_PLAN ? shared : undefined,
        heldWorkMs: workMs(act),
        ...(runtimeApproval === undefined ? {} : { walkApproved: true as const }),
        ...(act.id === ACT.bootstrap && runtimeApproval && plan.install_id
          ? {
              foundationWalk: {
                approval: runtimeApproval.sha,
                approvalSha: sha,
                installId: plan.install_id,
                account: plan.account,
                region: plan.region,
                committed: act.committed,
              },
            }
          : {}),
        ...((plan.install_id ?? plan.eksReaderInstallId) === undefined
          ? {}
          : { approvedReaderInstallId: plan.install_id ?? plan.eksReaderInstallId }),
        ...(plan.eksReaderProofSha256 === undefined ? {} : { approvedEksReadersSha256: plan.eksReaderProofSha256 }),
        recordChanges: progress.recordChanges,
        onDnsHandoff: (lines) => {
          log(`${lines.join("\n")}\n`);
          screenPrint(lines);
        },
        refusedChangeRows(changeSetId, rows) {
          for (const row of rows)
            log(`Refused AWS change row for ${changeSetId} ${JSON.stringify(changeRowEvidence(row))}\n`);
        },
        stdout(text) {
          if (!recordDiagnostic(text, notes)) return;
          progress.note(text);
          if (parsed.verbose) deps.stdout(text);
        },
        stderr(text) {
          if (recordDiagnostic(text, errors) && parsed.verbose) warnings.push(scrub(text));
        },
      };
      if (!(await stillApprovedScope(deps, g))) return { code: ExitCode.CONFIG_INVALID };
      const mismatch = await resumeScopeRefusal(g.aws, plan.organization_id);
      if (mismatch !== null) {
        deps.stderr(`${mismatch}\n`);
        return { code: ExitCode.CONFIG_INVALID };
      }
      if (act.id === "A11r") {
        const { eksReaders, eksReaderInstallId } = plan;
        if (plan.eksReaderProofSha256 && eksReaders && eksReaderInstallId) {
          try {
            const location = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account);
            if ("unread" in location || location.installId !== eksReaderInstallId) throw new Error("release store");
            const bytes = Buffer.from(
              JSON.stringify(
                eksReaders.flatMap(({ publicEndpoint, proof }) => (publicEndpoint && proof ? [proof] : [])),
              ),
            );
            if (bytes.length > EKS_READER_PLAN_MAX_BYTES || sha256Hex(bytes) !== plan.eksReaderProofSha256)
              throw new Error("proof digest");
            const key = `sha256/${plan.eksReaderProofSha256}`;
            await putAt(
              { aws: g.aws, account: g.account, bucket: location.bucket },
              key,
              bytes,
              "EKS reader receipts",
              runtimeApproval && {
                operation: "A11r:readers",
                Bucket: await approvedReleaseBucket(eksReaderInstallId),
                Key: key,
                Sha256: plan.eksReaderProofSha256,
              },
            );
            writeGoPlan(g.journalDir, "eks-reader-exit.json", bytes.toString("utf8"), deps.files);
            readerPreparationComplete = true;
            return { code: ExitCode.OK };
          } catch {
            deps.stderr("The approved EKS reader receipts could not be prepared for the scanner.\n");
            return { code: ExitCode.CONFIG_INVALID };
          }
        }
        deps.stderr(`${EKS_READER_WORDS.unavailable}\n`);
        return { code: ExitCode.CONFIG_INVALID };
      }
      if (act.id === ACT.hub && plan.setup_license !== undefined && sealed !== undefined) {
        const at = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account);
        try {
          if ("unread" in at) throw new Error("release bucket unread");
          const installId = at.installId;
          if (runtimeApproval && !installId) throw new Error("the approved release store could not be verified");
          await putAt(
            { aws: g.aws, account: g.account, bucket: at.bucket },
            plan.setup_license.key,
            sealed,
            "setup licence",
            runtimeApproval && installId
              ? {
                  operation: "A06:licence",
                  Bucket: await approvedReleaseBucket(installId),
                  Key: plan.setup_license.key,
                  Sha256: plan.setup_license.sha256,
                }
              : undefined,
          );
        } catch {
          deps.stderr("Setup stopped before creating the hub. The setup licence could not be carried.\n");
          return { code: ExitCode.FAILED };
        }
      }
      let chartTargetGroup: string | undefined;
      let chartNames: ReadonlyMap<string, string> | undefined;
      if (act.chart !== undefined) {
        try {
          const release = deps.releaseDir?.()?.release;
          const installId = runtimeApproval?.installId;
          if (!release || !runtimeApproval || !installId) throw new Error("approval scope");
          const scope = {
            account: g.account,
            region: g.session.region,
            partition: partitionOf(g.arn),
            installId,
          };
          const edge = await runtimeSource(g.aws, release, scope, STACK_NAMES.edge);
          requireRuntimeSource(g, runtimeApproval.sha, STACK_NAMES.edge, edge, undefined, bindings);
          const target = edge.outputs.ConsoleTargetGroupArn;
          if (
            !target?.startsWith(`arn:${scope.partition}:`) ||
            !plan.eks_target_prefix ||
            verifiedConsoleTargetPrefix(target, scope.region, scope.account, installId) !== plan.eks_target_prefix ||
            !approvesTarget(access?.manifest ?? "", plan.eks_target_prefix, target)
          )
            throw new Error("unapproved target");
          chartTargetGroup = target;
          const dir = deps.releaseDir?.();
          if (!dir) throw new Error("A11 could not read the verified release directory.");
          const read = async (name: string) => {
            const source = await runtimeSource(g.aws, release, scope, name);
            requireRuntimeSource(g, runtimeApproval.sha, name, source, undefined, bindings);
            return source;
          };
          const [base, hub, cluster] = await Promise.all([
            read(STACK_NAMES.base),
            read(STACK_NAMES.hub),
            read(STACK_NAMES.cluster),
          ]);
          chartNames = await approvedChartConfigNames({
            aws: g.aws,
            scope,
            dir,
            base,
            hub,
            cluster,
            edge,
          });
        } catch (error) {
          deps.stderr(
            `${error instanceof Error ? safeStackFailureReason(error.message) : "A11 could not verify the approved chart inputs."} Run ${resume} again.\n`,
          );
          return { code: ExitCode.CONFIG_INVALID };
        }
      }
      const outputs = await goOutputs(deps, g, act);
      const go: NonNullable<Parsed["go"]> = {
        resume,
        installerMfaWindow: windowSeconds,
        bootstrapDeadline: Math.min(approvalEnd, sessionEnd),
        ...(bindings === undefined ? {} : { bindings }),
        ...(runtimeApproval === undefined ? {} : { runtimeApproval }),
        check(step, view) {
          if (nowMs() >= approvalEnd) return false;
          const target = planned.get(step);
          if (target === undefined) return true;
          if (target.chart !== undefined) {
            const answer = view.changes as { kube_plan?: HeadKubePlanView } | undefined;
            const cluster = `arn:${partitionOf(g.arn)}:eks:${g.session.region}:${g.account}:cluster/${g.answers.cluster}`;
            const difference =
              answer?.kube_plan?.cluster_arn === cluster
                ? setupChartDifference(target.chart, answer.kube_plan.objects, chartTargetGroup, chartNames)
                : "the Kubernetes cluster differs from the approved plan";
            if (difference !== null) {
              drift = [`  A11  ${difference}`];
              return false;
            }
          }
          const commits = g.hosting === "ecs" && step === ACT.bootstrap ? ecsA02Commits : LIVE_COMMITS[step];
          const template = runtimeApproval === undefined ? undefined : g.catalogue.templates.get(step);
          const effectiveView =
            template && view.parameters
              ? { ...view, parameters: { ...defaultsOf(deps, template), ...view.parameters } }
              : view;
          const lines =
            target.does === "stack"
              ? stackDrift(
                  target.id === ACT.ecsDeploy
                    ? {
                        ...target,
                        committed: Object.fromEntries(
                          Object.entries(target.committed).filter(([name]) => !RUNTIME_PENDING.has(name)),
                        ),
                        derived: [
                          ...target.derived,
                          ...Object.keys(target.committed)
                            .filter((name) => RUNTIME_PENDING.has(name))
                            .map((name) => ({
                              name,
                              rule: "the verified runtime render",
                            })),
                        ],
                      }
                    : target,
                  effectiveView,
                  outputs,
                  (source) => outputOf(source, g.answers, target.creation === undefined ? undefined : g.hosting),
                )
              : performedDrift(target, commits?.(view.changes ?? null) ?? {});
          if (lines.length === 0) return true;
          drift = lines;
          return false;
        },
      };
      const typed = typedFor(g.catalogue, act.id, parsed.parameters);
      if (act.id === ACT.hub && silenceCountsFrom !== undefined) typed[SILENCE_COUNTS_FROM] = silenceCountsFrom;
      if (act.id === ACT.hub && g.hosting === "eks" && act.committed.ReuseEndpointIds !== undefined)
        typed.ReuseEndpointIds = act.committed.ReuseEndpointIds;
      if (act.id === ACT.hub && act.committed.RegionalAuditRegions !== undefined) {
        typed.RegionalAuditRegions = act.committed.RegionalAuditRegions;
        typed.RegionalAuditOptOut = act.committed.RegionalAuditOptOut ?? "";
      }
      if (screen.controller !== undefined && (act.id === "A08" || act.id === "A10")) {
        typed.ControllerServiceAccount = screen.controller.serviceAccount;
        // The running binding was verified before approval. Re-derive its IAM role in the stack plan.
        if (act.id === "A10") delete typed.ControllerRoleArn;
      }
      const approved: Parsed = {
        ...parsed,
        command: "do",
        act: act.id === close ? deployActOf(g) : act.id,
        parameters: typed,
        yes: false,
        go: {
          ...go,
          stackPlan: act,
          stackInputs: typed,
          hasFollowingAct: plan.acts.some((step, index) => step === act && index + 1 < plan.acts.length),
        },
      };
      if (act.id === ECS_CLOSE && !A11_DONE((await walkNow(deps, g, approvedPreflight, true)).walk)) {
        stepDeps.stderr(
          `Warden is not ready yet. Run ${setupHint(deps, "plan", parsed)} to see what is still waiting.\n`,
        );
        if (!parsed.verbose) deps.stderr(errors.join(""));
        return { code: ExitCode.FAILED };
      }
      const deploy = act.id === ECS_CLOSE ? g.catalogue.acts.find((a) => a.id === ACT.ecsDeploy) : undefined;
      const code = await withSetupWindowSession(
        {
          deadline: sessionEnd,
          stepMs: workMs(act),
          ...(closure === undefined ? {} : { closure }),
          now: nowMs,
          owed: (message) => log(`Deploy window close owed. ${message}\n`),
          settling: settlingProgress,
        },
        () =>
          deploy === undefined
            ? doAct(stepDeps, g, approved)
            : doClose(stepDeps, g, approved, deploy, (lines) => stepDeps.stdout(`${lines.join("\n")}\n`)),
      ).catch((error: unknown) => {
        if (!(error instanceof AwsCallError) || error.providerMessage === null || classifyExpiry(error) === "expired")
          throw error;
        const title = g.catalogue.acts.find((row) => row.id === act.id)?.title ?? act.id;
        const lines = awsFailureLines(`${act.id} ${title}`, error, {
          command: "setup",
          resume: `\`${resume}\``,
          principal: g.arn,
        });
        stepDeps.stderr(`${lines.join("\n")}\n`);
        return ExitCode.FAILED;
      });
      if (act.id === ACT.bootstrap && code === ExitCode.OK) await observeWindow();
      if (awsExpired) return { code };
      if (code !== ExitCode.OK && stage !== null && drift === null) {
        try {
          await g.aws.call("sts", "GetCallerIdentity", {}, CallerIdentity);
        } catch (e) {
          awsExpired = classifyExpiry(e) === "expired";
          if (awsExpired) return { code };
        }
      }
      if (drift !== null) return { code, drift };
      if (code === ExitCode.OK && warnings.length > 0) deps.stderr(warnings.join(""));
      const diagnostics = goFailureDiagnostics(notes, errors);
      return code === ExitCode.OK
        ? { code }
        : {
            code: goStepFailureExit(diagnostics, code, stage === null),
            stop: goFailureIssue(diagnostics, resume, goLine(undefined, parsed), code, scrub),
          };
    },
    after: async (act) => {
      shared?.checkRunning();
      if (!(await recordFoundationSource(act.id))) return false;
      // The hub checkpoint runs for both freshly applied and already verified stacks.
      // A resumed walk must still submit forwarding before the bootstrap gate closes.
      if (act.id === ACT.hub && parsed.command === "go" && plan.regional_audit?.regions.length) {
        const bootstrap = (await observeWindow())?.parameters.GateBootstrap;
        if (bootstrap !== "yes" && bootstrap !== "no")
          throw new WindowDiagnostic("Setup could not verify bootstrap access for regional forwarding.");
        if (bootstrap === "yes" ? !(await submitRegionalAudit()) : !regionalCoverageRecorded(true)) return false;
      }
      return observeGoAfterActAlert(act.id, goAlertIn(act.id), log, screenPrint);
    },
    before: (act) =>
      goAlertCheckpoint(
        act.id,
        goAlertIn(act.id),
        alertWindowReader(shared?.readback, door?.window, serialReadback, () => {
          const install = plan.install_id ?? releaseAtOf(g)?.installId;
          return install ? readBootstrapGeneration(g, install) : Promise.resolve(undefined);
        }),
        log,
        screenPrint,
        approvalEnd,
        shared && (() => shared.finish()),
      ),
    dnsHandoff: () => lastDnsHandoff,
    delegate: () =>
      goDelegation(
        deps,
        g,
        (lines) => {
          log(`${lines.join("\n")}\n`);
          if (parsed.verbose || /^(Add these four|The parent DNS provider serves)/.test(lines[0] ?? ""))
            screenPrint(lines);
        },
        Math.min(approvalEnd, sessionEnd),
        resume,
        (state) => {
          lastDnsHandoff = state;
        },
      ),
    notice: deferredNoticeJournal(
      g.journal,
      sha,
      nowMs,
      parsed.verbose
        ? say
        : (lines) => {
            say(lines);
            const fresh = lines.filter((line) => !shownNotices.has(line));
            if (fresh.length) screenPrint(fresh);
            for (const line of fresh) shownNotices.add(line);
          },
    ),
    progress,
    showStepIds: parsed.verbose === true,
    freshLine: async () => goLine(undefined, parsed),
    approvedLine: resume,
    resumed: (inPlace) => {
      if (!continued || boundSession === "bootstrap") return;
      const path = wordsFile();
      screenPrint([
        `${inPlace} of ${plan.acts.length} steps already in place.${path ? ` Your setup words are saved privately at ${path}.` : ""}`,
      ]);
    },
    stop,
    ...(boundSession === undefined ? {} : { boundSession }),
    sessionEnded: async (neededMs = 0) => {
      if (boundSession === "installer" && nowMs() < approvalEnd) {
        if (checkpoint.covered(neededMs)) return GO_RESUME_EXIT;
        // A step can discover a larger budget or an expired token after the
        // walk's preflight. Use the same reconciled checkpoint on that path.
        // A timed-out interactive wait still prints its same-plan resume.
        if (neededMs > 0 || awsExpired) {
          const renewed = await renewSource(neededMs);
          if (typeof renewed === "number") {
            if (renewed !== GO_RENEW_EXIT && renewed !== GO_RESUME_EXIT)
              return stop(goFailureIssue(stopDiagnostics, resume, goLine(undefined, parsed), renewed, scrub));
            return renewed;
          }
        }
      }
      const cause =
        neededMs > 0
          ? `Your sign-in ends in ${Math.max(0, Math.floor((sessionEnd - nowMs()) / 60_000))} min. The next step needs about ${Math.ceil(neededMs / 60_000)} min.`
          : endedWhile();
      return stop(sessionStop(cause));
    },
    ...(boundSession === "installer" ? { renew: renewSource, renewEarly } : {}),
    approvalRefusal: () => (nowMs() >= approvalEnd ? approvalStop() : null),
    remainingMs: () => {
      if (awsExpired) return 0;
      return Number.isFinite(sessionEnd) ? sessionEnd - nowMs() : null;
    },
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
    say,
    announce: parsed.verbose
      ? say
      : (lines) => {
          log(`${lines.join("\n")}\n`);
          screenPrint(lines);
        },
    fail: (lines) => {
      progress.clear();
      stopDiagnostics = lines;
    },
  };
  try {
    const standalone = parsed.command === "do";
    if (
      standalone &&
      (parsed.act !== ACT.ecsDeploy ||
        g.hosting !== "ecs" ||
        !plan.acts.some((act) => act.id === ECS_CLOSE && act.does === "close") ||
        (await port.states()).get(ACT.ecsDeploy) !== "done")
    ) {
      deps.stderr(
        `A11e close requires a verified ECS workload and an approved close step. Nothing was submitted. Review setup with:\n${goLine(undefined, parsed)}\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    if (standalone && !regionalCoverageRecorded((await observeWindow())?.parameters.GateBootstrap === "no"))
      return ExitCode.FAILED;
    const walk = async () => {
      const end = await runGo(
        port,
        standalone ? { ...plan, acts: plan.acts.filter((step) => step.id === ECS_CLOSE) } : plan,
        (act) => actStepBudget(!shared && act.id === ECS_CLOSE ? { id: ECS_CLOSE } : act, workMs(act), shared?.active),
      );
      if (end.state === "resume") {
        // The installer session cannot read the concurrency control. Keep the administrator's proof at handoff.
        if (end.after === ACT.bootstrap && applierZip && applierAtApproval === null && !scopedInstaller) {
          g.release = await readReleaseAt(g.aws, g.catalogue.release, g.session.region, g.account);
          const effect = await readActiveApplier().catch(() => null);
          if (!effect || effect.reserve !== plannedReservation) return unknownReservation();
          if (!validReservation(effect, proofFile(sha)) && (await exactReservation(effect, sha)) === null)
            return ExitCode.CONFIG_INVALID;
        }
        if (stage !== null) {
          if (shared?.active && end.after === ACT.bootstrap && !scopedInstaller && deps.withInstaller) {
            // Keep the administrator's journal writer and recheck the approved plan
            // under the scoped installer, just as at a launcher handoff.
            await shared.park();
            const issuer = deps.bootstrapSource?.(windowScope);
            const receipt = parseGoSessionReceipt(readGoFile(deps, g.journalDir, `go-${stage.run}.sha`));
            if (!issuer || receipt?.sha !== sha || receipt.mfa !== "none")
              return refuseGoApproval(deps, parsed, INVALID_GO_RECEIPT);
            const assume = async () => {
              const issued = await assumeSetupInstaller(issuer, g.arn, g.account, nowMs(), deadline);
              const session = installerSession(g.session, issued.expiresAt, issued.snapshot);
              const reads = observeSourceReads(setupAws(regionAwsOpts(session.region, credentialsFor(session), deps)));
              const who = await reads.aws.call("sts", "GetCallerIdentity", {}, CallerIdentity);
              if (who.Account !== g.account || who.Arn !== issued.expected)
                throw new Error("The scoped installer identity changed.");
              return { issued, session, reads, who };
            };
            const identity = await assume().catch((error: unknown) => {
              const denied = error instanceof AwsCallError && error.code === "AccessDenied";
              const expired = classifyExpiry(error) === "expired" || (issuer.expiresAt ?? 0) <= nowMs();
              const message =
                denied && isIamUser(g.arn) && deadline !== null
                  ? formatSetupRefusal(
                      "INSTALLER_MFA_TRUST",
                      "APPROVED",
                      "AWS refused Wardensec-Installer. Sign in again with a fresh MFA code, then resume setup.",
                    )
                  : formatSetupRefusal(
                      "INSTALLER_ASSUME",
                      "APPROVED",
                      expired
                        ? "The approved source expired. Sign in to AWS again, then resume setup."
                        : "Setup could not verify Wardensec-Installer. Check the approved AWS profile and ask the administrator to confirm the installer role trusts it.",
                    );
              deps.stderr(`${message}\n${resume}\n`);
              return null;
            });
            if (!identity) return ExitCode.CONFIG_INVALID;
            const { issued, session, reads, who } = identity;
            // Reopen the journal with the new actor and expiry and revalidate the recorded
            // plan, source and scope, exactly as at a launcher handoff.
            const opened = ground(deps, parsed, session, who.Arn, who.Account, reads);
            if (!opened.ok) return opened.code;
            return deps.withInstaller(issued.snapshot, () =>
              runGoCommand({ ...deps, heldSession: shared }, opened.ground, parsed, undefined, receipt),
            );
          }
          if (deadline !== null && deadline - nowMs() < 900_000) {
            return stop(sessionStop());
          }
          return GO_RESUME_EXIT;
        }
        say([`Continuing in a fresh AWS session after ${end.after}.`]);
        // Approved at the prompt under the launcher, the hash is already in this run's file for the next session.
        if (
          !(parsed.planSha === undefined && validGoRunId(launcherRun)) &&
          (!validGoRunId(launcherRun) || parsed.verbose)
        ) {
          print([
            ...(parsed.verbose
              ? [
                  `Stopped after ${end.after} to carry on in a fresh session: the rest of this plan runs as the installer the base made.`,
                ]
              : []),
            `To carry on in a fresh session, run: ${goLine(sha, parsed)}`,
          ]);
        }
        return GO_RESUME_EXIT;
      }
      return end;
    };
    const end = shared
      ? await withSetupWindowSession(
          {
            deadline: sessionEnd,
            stepMs: 0,
            now: nowMs,
            settling: settlingProgress,
            owed: (message) => log(`Deploy window close owed. ${message}\n`),
          },
          () => shared.run(walk),
        )
      : await walk();
    if (typeof end === "number") return end;
    if (end.state === "stopped") {
      if (!stopReported && end.code !== GO_RESUME_EXIT && end.code !== GO_RENEW_EXIT)
        await stop(
          nowMs() >= approvalEnd
            ? expiredApproval()
            : goFailureIssue(stopDiagnostics, resume, goLine(undefined, parsed), end.code, scrub),
        );
      return end.code;
    }
    // Only a verified release can reach the completion screen or the signature prompt.
    if (parsed.command === "do") {
      print(["The bootstrap window is closed. The stack reads GateBootstrap=no."]);
      return ExitCode.OK;
    }
    if (g.hosting === "eks" && screen.controller !== undefined) {
      const open = r9OpenLine((await walkNow(deps, g, approvedPreflight)).walk, setupHint(deps, "plan", parsed));
      if (open !== null) {
        progress.clear();
        deps.stderr(open);
        return ExitCode.FAILED;
      }
    }
    const [hub, edge] = await Promise.all([
      hubClosingFacts(g.aws),
      readBootstrapStack(g.aws, STACK_NAMES.edge).catch(() => null),
    ]);
    const signInHost = edge?.outputs.CognitoDomain ?? "";
    const pairing =
      stage !== null &&
      !stage.planning &&
      !!plan.first_signature_actions?.length &&
      (deps.files?.exists(join(g.journalDir, `go-${stage.run}.sha.pair`)) ??
        existsSync(join(g.journalDir, `go-${stage.run}.sha.pair`)));
    const path = wordsFile();
    const card = {
      ...(path ? { wordsFile: path } : {}),
      pairing,
      firstScan: verdicts?.get(ACT.firstRun),
      ...(await alertRoutesReadback(goAlert(ACT.hub, setupHint(deps, "plan", parsed)))),
      consoleHostname: consoleHostnameFor(g.answers.zone),
      ownerEmail: ownerEmailOf(g.answers),
      ...(/^[a-z0-9-]+\.auth\.[a-z0-9-]+\.amazoncognito\.com$/.test(signInHost) ? { signInHost } : {}),
    };
    const done = [
      `${stepsDone(end.done, plan.acts.length)}.`,
      ...goRecordedWork(g.journal.lines(), sha, new Set(planned.keys())),
      ...(g.hosting === "ecs" ? [] : ["Install shows DaemonSet health once the full scan reads Warden’s nodes."]),
    ];
    if (inputs.baseline) {
      try {
        const id = (await describeOneStack(g.aws, STACK_NAMES.hub, true))?.StackId;
        if (
          !id ||
          inputs.baseline.installId !== plan.install_id ||
          plan.baselineSha256 !== baselineSha256(inputs.baseline)
        )
          throw new Error("Invalid shared settings");
        const name = baselineFile(inputs.baseline.installId);
        const saved = readGoFile(deps, g.journalDir, name);
        const receipt = saved
          ? reviewBaseline(saved, inputs.baseline, id)
          : await foundingBaseline(inputs.baseline, id, (target) => sharedReader(deps, g, inputs.access, target));
        if (!saved) writeGoPlan(g.journalDir, name, receipt.text, deps.files);
        deps.stdout(
          "Keep this removal receipt with your setup records. The first approver signs this exact line if Warden is ever removed:\n" +
            receipt.note +
            "\n",
        );
      } catch (error) {
        if (error instanceof SharedSessionUnavailable) {
          deps.stderr(
            "The approved administrator session is unavailable. Setup will finish without a shared settings receipt. Removal cannot restore these settings automatically.\n",
          );
        } else {
          deps.stderr(
            `${sharedReadStop(error, "installed", g.session.profile).join("\n")}\nSetup could not verify the installed shared settings. Keep the approved plan and run setup again before the first signature.\n`,
          );
          return ExitCode.FAILED;
        }
      }
    }
    say(["", ...done, ...finalCard({ ...card, carried: expertChoices(g.answers), ...hub })]);
    if (!parsed.verbose) print([...done, ...closingScreenLines(card)]);
    if (pairing && commitment !== undefined && stage !== null) {
      progress.clear();
      return await finishPairedSignature(deps, g, sealed, stage.run, Math.min(sessionEnd, approvalEnd), commitment);
    }
  } catch (e) {
    if (e instanceof WindowCleanupError || e instanceof WindowDiagnostic) {
      if (e instanceof WindowCleanupError && !stopReported) {
        if (stopDiagnostics.length) deps.stderr(`${scrub(stopDiagnostics.join("\n"))}\n`);
        else if (e.cause instanceof CloudFormationOutcomeUnknown)
          deps.stderr(
            formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", "The outcome is unknown. Nothing is lost.", {
              newline: true,
            }),
          );
        else if (e.cause instanceof Error) deps.stderr(`${safeStackFailureReason(scrub(e.cause.message))}\n`);
      }
      deps.stderr(`${e instanceof WindowCleanupError ? e.cleanup : e.message}\n${resume}\n`);
      return ExitCode.FAILED;
    }
    if (e instanceof SetupWindowSessionEnded) {
      if (e.neededMs > 0) return await (port.sessionEnded?.(e.neededMs) ?? ExitCode.FAILED);
      // A zero budget can also mean an outstanding operation or close. Only
      // the shared session proves its lease released before rethrowing here.
      if (!shared || shared.active || shared.retained) return stop(sessionStop(e.message));
    } else if (classifyExpiry(e) !== "expired") throw e;
    awsExpired = true;
    return await (port.sessionEnded?.() ?? ExitCode.FAILED);
  } finally {
    if (shared && deps.progress) delete deps.progress.cancelHeld;
    progress.clear();
  }
  return ExitCode.OK;
}

async function finishPairedSignature(
  deps: SetupDeps,
  g: Ground,
  sealed: Buffer | undefined,
  run: string,
  deadline: number,
  commitment: string,
): Promise<number> {
  const submit = deps.submitFirstSignature?.(g.session.region);
  const installed = stockedOf(g, deps);
  if (submit === undefined || deps.prompt === undefined || "unread" in installed) return ExitCode.OK;
  if (installed.at.installId === undefined) return ExitCode.OK;
  const now = () => deps.now?.() ?? Date.now();
  const path = join(g.journalDir, `go-${run}.sha.pair`);
  let code: string;
  try {
    code = deps.files?.read(path) ?? readFileSync(path, "utf8");
  } catch {
    return ExitCode.OK;
  }
  if (!SETUP_CODE.test(code)) return ExitCode.OK;
  if (deps.files === undefined) rmSync(path, { force: true });
  const hub = await readBootstrapStack(g.aws, STACK_NAMES.hub).catch(() => null);
  const bucket = hub?.outputs.AuthorityBucketName ?? "";
  const generation = Number(/-g([0-9]{2})$/.exec(bucket)?.[1]);
  if (!Number.isSafeInteger(generation) || generation < 1 || hub?.parameters.GenesisCommitment !== commitment)
    return ExitCode.OK;
  const mailbox = setupPairingMailbox(g.aws, g.account, installed.at.installId, commitment);
  const owner = ownerEmailOf(g.answers);
  const signing = signingHostnameFor(g.answers.zone);
  const kernel = deps.releaseDir?.()?.release.verified.text.files.find((f) => f.name === "authority-kernel.js");
  if (kernel === undefined) return ExitCode.OK;
  const invoke = deps.gateInvoke?.({ region: g.session.region, account: g.account }) ?? null;
  const end = Math.min(deadline, now() + 15 * 60_000);
  const license = sealed === undefined ? null : openSetupLicense(sealed, code, commitment);
  try {
    const atId = installed.at.installId;
    const deployment =
      license === null || invoke === null
        ? null
        : await discoverDeploymentPath(
            g.aws,
            readOnlyAws({
              region: g.session.region,
              credentials: credentialsFor(g.session),
              ...(deps.loader ? { loader: deps.loader } : {}),
            }),
            { partition: partitionOf(g.arn), account: g.account, region: g.session.region },
          )
            .then((path) => readDefendPreview(invoke, atId, targetArns(path)))
            .catch(() => null);
    await mailbox.offer(end, license, deployment);
    const prompt = deps.prompt();
    try {
      const at = {
        instanceId: installed.at.installId,
        account: g.account,
        bucket,
        generation,
        commitment,
        owner,
        consoleOrigin: `https://${consoleHostnameFor(g.answers.zone)}`,
        signingOrigin: `https://${signing}`,
        releaseSha256: installed.release.release_sha256,
        kernelSha256: kernel.sha256,
        deadline: end,
      };
      const local = deps.releaseDir?.()?.release;
      if (!local) return ExitCode.FAILED;
      const snapshot =
        g.hosting === "ecs"
          ? snapshotPin((await readBootstrapStack(g.aws, STACK_NAMES.runtime))?.parameters.InstallParams ?? "")?.sha256
          : await eksFoundingSnapshot(
              local.read("params.json"),
              local.verified.text.files.find((f) => f.name === "params.json")?.sha256,
              readOnlyAws({
                region: g.session.region,
                credentials: credentialsFor(g.session),
                ...(deps.loader ? { loader: deps.loader } : {}),
              }),
            );
      if (!snapshot) throw new Error("unread install parameter snapshot");
      const draft = await issueFoundingDraft(
        at,
        local.verified.text,
        snapshot,
        license,
        deployment,
        mailbox,
        now,
        deps.sleep,
      );
      if (draft === null) throw new Error("no enrolment terms issued");
      const result = await pairFirstSignature(at, code, {
        challenge: draft.challenge,
        now,
        candidate: mailbox.candidate,
        confirm(words, signBy, reading) {
          const signal = AbortSignal.timeout(Math.max(0, signBy - now()));
          return confirmFirstPasskey(prompt, `${reading.join("\n")}\nCheck words: ${words}`, signal);
        },
        submit: (record, body, digest, door) => submit(record, body, owner, digest, door),
        async recordedHash() {
          const actual = await readGenesisSha256(g.aws, bucket, g.account);
          return actual === "absent" ? null : "sha256" in actual ? actual.sha256 : "unread";
        },
        sleep: deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
      });
      if (result === "refused") {
        deps.stderr(
          `The registration did not match the terms issued by this terminal. Nothing was approved.\n${PAIRING_FALLBACK}\n`,
        );
        return ExitCode.FAILED;
      }
      if (result === "occupied" || result === "unread") {
        deps.stderr(
          "Could not verify that the recorded first signature matches this terminal. Check Install › Health.\n",
        );
        return ExitCode.FAILED;
      }
      if (result === "landed") {
        (deps.files ?? nodeJournalIo()).remove?.(join(g.journalDir, "founding-receipt.pending"));
        deps.stdout("First signature recorded.\n");
        if (invoke !== null && deployment !== null) {
          return await finishSignedDefend(deps, g, invoke, installed.at.installId, bucket).catch(() => {
            deps.stderr("The first signature was recorded. Check Install › Health for Defend.\n");
            return ExitCode.FAILED;
          });
        }
        return ExitCode.OK;
      }
    } finally {
      prompt.close();
    }
  } catch {
    // Browser recovery remains available even if the ephemeral handoff is interrupted.
  }
  deps.stdout(`Pairing ended. ${PAIRING_FALLBACK}\n`);
  return ExitCode.OK;
}

async function finishSignedDefend(
  deps: SetupDeps,
  g: Ground,
  invoke: GateInvoke,
  installId: string,
  bucket: string,
): Promise<number> {
  const readOnly = readOnlyAws({
    region: g.session.region,
    credentials: credentialsFor(g.session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  const reads = setupA17Reads({
    aws: g.aws,
    readOnly,
    account: g.account,
    region: g.session.region,
    partition: partitionOf(g.arn),
  });
  const fail = (why: string) => {
    deps.stderr(`Defend deployment stopped. ${why} Check Install › Health.\n`);
    return ExitCode.FAILED;
  };
  const folded = await reads.fold();
  if ("unread" in folded) return fail(folded.unread);
  if (folded.state.genesis?.defend_deployment === undefined) return ExitCode.OK;
  if (deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined) {
    deps.stdout(stagedDefendNextStep(deps, g));
    return ExitCode.OK;
  }
  const genesis = await readGenesisSha256(g.aws, bucket, g.account);
  if (typeof genesis !== "object" || !("sha256" in genesis)) return fail("The first signature could not be read back.");
  deps.stdout("Deploying the Defend settings you approved.\n");
  for (const id of ["A17", "A17b"] as const) {
    const why = await bellSign(deps, g, readOnly, id);
    if (why !== null) return fail(why);
  }
  const refused = await acceptSignedDefend(invoke, installId, genesis.sha256);
  if (refused !== null) return fail(refused);
  const ready = await bellReady(deps, g);
  if (!ready.ok) return fail(ready.why);
  const result = await deployDefendStacks(ready.facts, {
    ring: () => ready.gate.port.reconcile(),
    stack: (name, region) => readBellStack(readOnly, name, region),
    ...(deps.sleep === undefined ? {} : { clock: { now: deps.now ?? Date.now, sleep: deps.sleep } }),
  });
  if (!result.ok) return fail(result.why);
  deps.stdout(`Defend is deployed. ${CONFIRM_ALERTS}\n`);
  return ExitCode.OK;
}

// setupDispatchSteps checks activation before requesting a session or opening a prompt.
async function embersCommand(deps: SetupDeps, region: string): Promise<number> {
  const prompt = deps.prompt?.();
  if (prompt === undefined) {
    deps.stderr(`${ADMIN_TREE_WORDS.embersNeedsTerminal}\n`);
    return ExitCode.FAILED;
  }
  try {
    const outcome = await embersEntry({
      aws: embersAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
      region,
      hubInstallId: async () => {
        const reads = readOnlyAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) });
        let hub: Awaited<ReturnType<typeof readStack>>;
        try {
          hub = await readStack(reads, STACK_NAMES.hub);
        } catch (e) {
          return {
            unread: e instanceof AwsCallError ? `${e.service}:${e.action} answered ${e.code}` : "the read failed",
          };
        }
        if (hub === null) return null;
        const id = hub.parameters.InstallId ?? "";
        return INSTALL_ID_PATTERN.test(id) ? { installId: id } : { unread: "its InstallId is not an install id" };
      },
      ask: (question) => prompt.ask(question),
      out: (lines) => deps.stdout(`${lines.join("\n")}\n`),
    });
    (outcome.ok ? deps.stdout : deps.stderr)(`${outcome.lines.join("\n")}\n`);
    return outcome.ok ? ExitCode.OK : ExitCode.FAILED;
  } finally {
    prompt.close();
  }
}

function savedNodeEntry(deps: SetupDeps, dir: string, digest: string) {
  const file = `eks-node-${digest}.json`;
  if (!(deps.files ?? nodeJournalIo()).exists(join(dir, file))) return null;
  const saved = z
    .object({ clusterArn: z.string(), entryArn: z.string() })
    .parse(JSON.parse(readGoFile(deps, dir, file)));
  return nodeEntryPlan(saved.clusterArn, digest, saved.entryArn);
}

function removalNodeClient(deps: SetupDeps, session: SetupSession) {
  const credentials = credentialsFor(session);
  if (!credentials) throw new Error("The administrator session is unavailable.");
  return nodeAccessClient({ region: session.region, transport: deps.awsTransport, credentials: () => credentials });
}

async function planNodeRemoval(
  deps: SetupDeps,
  dir: string,
  session: SetupSession,
  account: string,
  partition: string,
  aws: SetupAws,
  digest: string,
) {
  const install = keptInstallId(dir, deps.files);
  if (!install) return null;
  const saved = savedNodeEntry(deps, dir, digest);
  const stack = await readStack(aws, STACK_NAMES.cluster, session.region, { conclusive: true });
  if (!stack) return saved;
  const name = stack.parameters.ClusterName;
  if (!name || stack.parameters.InstallId !== install || stack.parameters.NodeRoleArn !== "") return null;
  const clusterArn = `arn:${partition}:eks:${session.region}:${account}:cluster/${name}`;
  if (!accessReceipts(dir, clusterArn, digest, deps.files).offered()) return null;
  const plan = await captureNodeEntry(stack, install, clusterArn, digest, removalNodeClient(deps, session));
  if (saved && plan && saved.sha256 !== plan.sha256) throw new Error("The node access entry changed.");
  if (plan && !saved)
    writeGoPlan(dir, `eks-node-${digest}.json`, JSON.stringify({ clusterArn, entryArn: plan.entryArn }), deps.files);
  return plan ?? saved;
}

function removalBaseline(deps: SetupDeps, dir: string, account: string, region: string) {
  try {
    const journal = readGoJournal(deps, dir);
    if (!journal.ok) return;
    const row = journal.lines
      .filter((line) => wholeApproval(line) && line.evidence?.some((e) => e.label === "shared baseline"))
      .at(-1);
    if (!row?.plan_sha256) return;
    const inputs = readApprovedGoInputs<ApprovedGoInputs>(deps, dir, row, row.plan_sha256);
    const install = inputs?.plan.install_id;
    if (!install) return;
    const baseline = approvedBaseline(
      readGoFile(deps, dir, `go-${row.plan_sha256}.baseline`),
      install,
      inputs.plan.baselineSha256,
    );
    if (baseline && baseline.account === account && baseline.region === region && baseline.hosting === inputs.hosting)
      return { install, sha256: baselineSha256(baseline) };
  } catch {
    /* A local observation is optional evidence, never authority for removal. */
  }
  return undefined;
}

/** Only the session whose snapshot matches the launcher's evidence can use its issue time. */
function removalSessionTimes(deps: SetupDeps, session: SetupSession, account: string, partition: string) {
  const credentials = credentialsFor(session);
  const source = credentials?.sessionToken
    ? deps.bootstrapSource?.({ region: session.region, account, partition })
    : undefined;
  const issued =
    credentials?.sessionToken &&
    source?.credentialDigest === closeCredentialDigest(credentials.accessKeyId, credentials.sessionToken)
      ? source.issuedAt
      : undefined;
  return { sessionEnds: session.expiresAt, ...(issued === undefined ? {} : { serialSessionIssued: issued }) };
}

async function uninstallSetupCommand(
  deps: SetupDeps,
  aws: SetupAws,
  region: string,
  identity: { Account: string; Arn: string },
  parsed: Parsed,
  session: SetupSession,
): Promise<number> {
  const prompt = deps.isTTY ? deps.prompt?.() : undefined;
  try {
    const dir = parsed.stopped ? (deps.releaseDir?.() ?? null) : null;
    // Read before a finished uninstall removes the installed release: the cleanup commands are pinned to its root.
    const release = releaseOf(deps, parsed);
    const account = identity.Account;
    const partition = partitionOf(identity.Arn);
    const clock = () => deps.now?.() ?? Date.now();
    const credentials = credentialsFor(session);
    const seed = reviewedAccess(journalDirOf(parsed, deps.env), deps.files)?.manifest ?? null;
    const network = savedAdministratorNetwork(deps, journalDirOf(parsed, deps.env), identity, session);
    let customerRules: string[] = [];
    let networkGone = false;
    if (network && credentials) {
      try {
        const live = await readAdministratorNetwork(network.admin, network.reviewed, network.stack, true);
        networkGone = live.state === "absent";
        if (live.state === "created") {
          const held = await administratorNetworkSurvivors(
            credentials,
            region,
            network.reviewed.scope.vpcId,
            account,
            network.reviewed.scope.installId,
            live.groups,
            deps.awsTransport,
          );
          customerRules = customerReferenceLines(held.references);
          for (const line of customerRules) deps.stdout(`${line}\n`);
        }
      } catch {
        deps.stdout(
          "Administrator network references could not be verified. Use the administrator cleanup command to check them.\n",
        );
      }
    }
    const journalDir = journalDirOf(parsed, deps.env);
    let node = null;
    if (seed !== null && !parsed.previewUninstall) {
      try {
        node = await planNodeRemoval(deps, journalDir, session, account, partition, aws, eksAccessSha256(seed));
        if (node) deps.stdout(`After uninstall, the cluster administrator can run the access cleanup. ${node.line}\n`);
      } catch {
        deps.stderr(
          "The node access entry could not be verified. Check access to the original cluster and run warden uninstall again.\n",
        );
        return ExitCode.CONFIG_INVALID;
      }
    }
    const r = await uninstallEntry({
      ...uninstallOptions(parsed, dir, deps.env),
      stoppedBaseline: removalBaseline(deps, journalDir, account, region),
      aws,
      credentials,
      ...removalSessionTimes(deps, session, account, partition),
      readOnly: readOnlyAws({ region, credentials, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
      ...(deps.loader === undefined ? {} : { loader: deps.loader }),
      ...(deps.awsTransport === undefined ? {} : { transport: deps.awsTransport }),
      region,
      account,
      partition,
      caller: identity.Arn,
      ...(() => {
        const invoke = deps.gateInvoke?.({ region, account: identity.Account }) ?? null;
        return invoke === null ? {} : { gateStatus: () => readGateStatus(invoke) };
      })(),
      journalDir: journalDirOf(parsed, deps.env),
      administratorGroups: administratorGroupsOf(deps, journalDir, identity, session, release),
      ...(() => {
        // The status `warden refresh` records the adoption from.
        const gate = deps.refreshGate?.({ region, account: identity.Account }) ?? null;
        return gate === null ? {} : { adoptionStatus: () => gate.port.status() };
      })(),
      ask: (q) => prompt?.ask(q) ?? Promise.resolve(""),
      print: (lines) => deps.stdout(`${lines.join("\n")}\n`),
      now: clock,
      sleep: deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
    });
    if (parsed.previewUninstall || r.approvalExplained) return r.exit;
    if (r.exit === 0) rmSync(join(journalDirOf(parsed, deps.env), "installer-release"), { force: true });
    // The administrator can remove the network before the final search: a stack read absent needs no second command.
    const standing = networkGone ? null : network;
    if (r.exit === 0 && (seed || standing)) {
      const lines = eksRemovalLines({
        release,
        access: seed ? { digest: node?.sha256 ?? eksAccessSha256(seed), node: !!node } : undefined,
        network: standing ? { digest: standing.reviewed.sha256, rules: customerRules } : undefined,
      });
      deps.stdout(`${lines.join("\n")}\n`);
    }
    if (r.exit === 0) {
      const journal = journalDirOf(parsed, deps.env);
      const io = deps.files ?? nodeJournalIo();
      const path = join(journal, "eks-reader-exit.json");
      const install = keptInstallId(journal, deps.files);
      if (install !== undefined && io.exists(path)) {
        try {
          const receipts = EksReaderProofs.parse(JSON.parse(io.read(path)));
          for (const receipt of receipts) {
            const target = clusterOfArn(receipt.arn);
            if (
              receipt.installId === install &&
              target.account === identity.Account &&
              target.partition === partition
            ) {
              deps.stdout(
                `Cluster administrator: remove Warden’s reader binding for ${receipt.arn} with ${readerRemovalCommand(receipt.arn, receipt.accessPlan, release)}.\n`,
              );
            }
          }
        } catch {
          deps.stderr(
            "The recorded EKS reader exit commands could not be verified. Review the reader grants with the cluster administrator.\n",
          );
        }
      }
    }
    if (r.exit === 1 && r.code !== null && isStopCode(r.code))
      return reportOperationStop(
        "uninstall",
        {
          code: r.code,
          cause:
            r.code === "UNINSTALL_NOT_SIGNED"
              ? "Nothing was removed. Removal needs one approval first."
              : "Removal stopped before it finished. What was removed stays removed.",
          ...(r.code === "UNINSTALL_SESSION_EXPIRED"
            ? { next: withSourceProfile(shortCommand("uninstall"), parsed.sourceProfile), origin: "aws" }
            : {}),
        },
        aws,
        operationStopOutput(deps, parsed, region, account),
      );
    return r.exit;
  } finally {
    prompt?.close();
  }
}

async function applyEcsApplierMigration(
  deps: SetupDeps,
  port: BootstrapPort,
  scope: { account: string; partition: string },
  show: (lines: readonly string[]) => void,
  confirm: BaseUpdateDeps["confirm"],
): Promise<boolean> {
  const result = await runBaseUpdate(
    {
      ...port,
      estate: { ...scope, hosting: "ecs" },
      now: deps.now ?? Date.now,
      sleep: deps.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms))),
      confirm: async (change) => {
        show([
          "Update wardensec-applier for ECS before bootstrap closure.",
          ...baseChangeLines(change.rows, change.stack),
        ]);
        return await confirm(change);
      },
    },
    {
      release: port.release.verified,
      read: (name) => port.release.read(name),
      apply: true,
      migrateApplier: true,
    },
  );
  if (result.state === "done") return true;
  show(baseUpdateLines(result, port.release.verified.text.release));
  return false;
}

// `warden base-update`: base and deploy policies to the mounted release (src/setup/bootstrap/base-update.ts), under
// the administrator's session. At a terminal each change list applies on the typed word; else only the hashed plan.
async function baseUpdateSetupCommand(
  deps: SetupDeps,
  aws: SetupAws,
  parsed: Parsed,
  session: SetupSession,
  identity: { Account: string; Arn: string },
): Promise<number> {
  const { region } = session;
  const partition = partitionOf(identity.Arn);
  const credentials = credentialsFor(session);
  const port =
    deps.bootstrap?.({
      region,
      account: identity.Account,
      partition,
      credentials,
      journalDir: journalDirOf(parsed, deps.env),
    }) ?? null;
  if (port === null || port.region !== region) {
    deps.stderr(
      "warden base-update: the release directory did not verify, so there is no template to update to. Nothing was read.\n",
    );
    return ExitCode.FAILED;
  }
  let addDefend = false;
  if (parsed.license !== undefined) {
    const token = readLicenseFile(parsed.license);
    const checked = token && checkSetupLicenseText(token, deps.now?.() ?? Date.now());
    if (
      !checked ||
      checked.kind !== "checked" ||
      !["valid", "expiring"].includes(checked.status.state) ||
      !checked.status.features?.includes("defend") ||
      (checked.bound_to !== null && checked.bound_to !== identity.Account)
    ) {
      deps.stderr("The administrator update requires a valid Defend licence for this account.\n");
      return ExitCode.CONFIG_INVALID;
    }
    addDefend = true;
  }
  const terminal = !parsed.planOnly && parsed.planSha === undefined && deps.isTTY ? deps.prompt?.() : undefined;
  if (!parsed.planOnly && parsed.planSha === undefined && terminal === undefined) {
    deps.stderr(
      `${releaseCommand("base-update", undefined, [], releaseOf(deps, parsed))} asks you to type the plan ID before each stack changes, so without a terminal it runs as \`--plan\`, or applies the plan \`--plan-sha <hash>\` names. Nothing was read.\n`,
    );
    return ExitCode.FAILED;
  }
  try {
    const out = await runBaseUpdate(
      {
        aws: port.aws,
        networkReader: aws,
        window: port.window,
        ...(session.expiresAt ? { sessionExpires: session.expiresAt.getTime() } : {}),
        async verifySession() {
          const current = await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity);
          return current.Account === identity.Account && current.Arn === identity.Arn;
        },
        region,
        estate: {
          account: identity.Account,
          partition,
          ...(parsed.hosting === "ecs" || parsed.hosting === "eks" ? { hosting: parsed.hosting } : {}),
        },
        showTarget: (target) => deps.stdout(`${target}\n`),
        recordIntent: (request) => port.receipts?.recordIntent?.(request),
        sleep: deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
        now: () => deps.now?.() ?? Date.now(),
        trust: releaseTrustOfDeps(deps),
        gateStatus: (() => {
          const invoke = deps.gateInvoke?.({ region, account: identity.Account, credentials }) ?? null;
          return invoke === null ? undefined : () => readGateStatus(invoke);
        })(),
        confirm: async (c) => {
          deps.stdout(`${[`AWS's change list for ${c.stack}:`, ...baseChangeLines(c.rows, c.stack)].join("\n")}\n`);
          return terminal !== undefined && (await confirmPlanId(terminal, c.planSha256.slice(0, 8)));
        },
      },
      {
        release: port.release.verified,
        read: (name) => port.release.read(name),
        addDefend,
        apply: !parsed.planOnly,
        ...(parsed.planSha === undefined ? {} : { planSha256: parsed.planSha }),
      },
    );
    const ok = out.state === "done" || out.state === "planned";
    (ok ? deps.stdout : deps.stderr)(`${baseUpdateLines(out, releaseOf(deps, parsed)).join("\n")}\n`);
    return ok ? ExitCode.OK : ExitCode.FAILED;
  } finally {
    terminal?.close();
  }
}

// The release this image carries, read from its own step catalog as the install walk reads it. The journal line is
// a diary entry, so a catalog that cannot be read is written as that and stops nothing.
function imageRelease(deps: SetupDeps, account: string, region: string): string {
  const loaded = loadCatalogue(deps.env.WARDEN_ACTS_FILE ?? defaultCataloguePath(), { account, region });
  return loaded.ok ? loaded.catalogue.release : "unread";
}

async function edgeSetupCommand(
  deps: SetupDeps,
  verb: EdgeVerb | undefined,
  duringUpgrade: boolean,
  dir: string,
  aws: SetupAws,
  session: SetupSession,
  identity: { Account: string; Arn: string },
): Promise<number> {
  if (verb === undefined) {
    deps.stderr(
      "warden edge: the forms are `edge stop`, `edge stop --during-upgrade`, `edge start`, `edge remove` and `edge remove --address`.\n",
    );
    return ExitCode.USAGE;
  }
  const loader = deps.loader === undefined ? {} : { loader: deps.loader };
  const region = session.region;
  const credentials = credentialsFor(session);
  const partition = partitionOf(identity.Arn);
  const readOnly = readOnlyAws({ region, credentials, ...loader });
  const release = deps.releaseDir?.()?.release;
  if (
    (verb === "stop" || verb === "start") &&
    release?.verified.manifest.files["wardensec-applier.zip"] !== undefined
  ) {
    const account = identity.Account;
    const reads = setupA17Reads({ aws, readOnly, account, region, partition });
    const gate = () => deps.refreshGate?.({ region, account })?.port;
    const result = await signedEdgeSwitch(
      {
        account,
        region,
        release,
        now: new Date(deps.now?.() ?? Date.now()),
        live: () => describeOneStack(aws, STACK_NAMES.edge, true).catch(() => null),
        ledger: reads.snapshot,
        reconcile: async () =>
          (
            await gate()
              ?.reconcile?.()
              .catch(() => null)
          )?.ok === true,
        // The ECS stack names its release. For the console in a cluster the install service reads the workload.
        async consoleRelease() {
          const runtime = await describeOneStack(aws, STACK_NAMES.runtime, true);
          if (runtime !== null)
            return /^(?:CREATE|UPDATE|UPDATE_ROLLBACK)_COMPLETE$/.test(runtime.StackStatus ?? "")
              ? (runtime.Parameters?.find((row) => row.ParameterKey === "ReleaseSha256")?.ParameterValue ?? null)
              : null;
          const answer = await gate()?.runtimeStatus?.();
          return answer?.running?.find((row) => row.component === "console")?.release.release_sha256 ?? null;
        },
        async liveTemplate(stackId) {
          const { TemplateBody } = await aws.call(
            "cloudformation",
            "GetTemplate",
            { StackName: stackId, TemplateStage: "Original" },
            z.object({ TemplateBody: z.string() }),
          );
          return sha256Hex(canonTemplate(Buffer.from(TemplateBody)));
        },
      },
      verb === "stop" ? "no" : "yes",
      duringUpgrade,
    );
    (result.ok ? deps.stdout : deps.stderr)(`${result.lines.join("\n")}\n`);
    return result.ok ? ExitCode.OK : ExitCode.FAILED;
  }
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const prompt = verb === "start" && deps.isTTY ? deps.prompt?.() : undefined;
  const uninstall: UninstallEntryDeps = {
    aws,
    credentials,
    ...(verb === "remove" || verb === "remove-address"
      ? removalSessionTimes(deps, session, identity.Account, partition)
      : {}),
    readOnly,
    ...loader,
    ...(deps.awsTransport === undefined ? {} : { transport: deps.awsTransport }),
    region,
    account: identity.Account,
    partition,
    caller: identity.Arn,
    ask: () => Promise.resolve(""),
    print: (lines) => deps.stdout(`${lines.join("\n")}\n`),
    now: () => deps.now?.() ?? Date.now(),
    sleep,
  };
  const dns = deps.dns ?? publicDns();
  try {
    const r = await edgeCommand(
      {
        ...edgeDoorAws({ ...uninstall, credentials, ...loader }),
        read: aws,
        region,
        confirm: async (q) => (prompt === undefined ? false : (await prompt.ask(q)).trim() === "start"),
        nonce: () => randomBytes(4).toString("hex"),
        sleep,
        now: () => new Date(deps.now?.() ?? Date.now()),
        zoneJournal: () => {
          const opened = openJournal(
            dir,
            {
              install_id: ulid(deps.now?.() ?? Date.now()),
              actor: identity.Arn,
              account: identity.Account,
              sessionExpires: session.expiresAt?.toISOString() ?? null,
              release: imageRelease(deps, identity.Account, region),
              capabilitiesSha256: null,
              actsSha256: null,
            },
            deps.files ?? nodeJournalIo(),
          );
          if (!opened.ok) throw new JournalRefusal(journalBrokenLines(dir, opened.reason, opened.fork));
          return opened.journal;
        },
        keptLogBucket: async () => (await installedRecords("inventory", uninstall)).edgeLogBucket,
        removal: frontDoorRemoval({ ...uninstall, journalDir: dir }),
        nameServers: async (name) => {
          const answers = await Promise.all(PUBLIC_RESOLVERS.map((server) => dns.query(name, "NS", server)));
          const read = answers.filter((a) => a.rcode === "NOERROR" || a.rcode === "NXDOMAIN");
          return read.length === 0 ? null : read.flatMap((a) => a.values);
        },
      },
      verb,
    );
    (r.ok ? deps.stdout : deps.stderr)(`${r.lines.join("\n")}\n`);
    return r.ok ? ExitCode.OK : ExitCode.FAILED;
  } finally {
    prompt?.close();
  }
}

// A non-interactive launcher can already have printed the full terminal command, including early approval.
function initialAnswerLines(deps: SetupDeps, parsed: Parsed): string[] {
  const lines = missingAnswerLinesFor(deps, parsed);
  const next = lines.lastIndexOf("Next:");
  return deps.env.WARDEN_SETUP_TERMINAL_HINT === "1" && next >= 0 ? lines.slice(0, next) : lines;
}

function sourceProfileOf(deps: SetupDeps): string | undefined {
  const profile = deps.env[SOURCE_PROFILE_ENV];
  return profile && /^[^\p{Cc}]+$/u.test(profile) ? profile : undefined;
}

function installedCommand(parsed: Parsed): boolean {
  return (
    ["upgrade", "base-update", "rollback", "refresh"].includes(parsed.command) ||
    (parsed.command === "defend" && parsed.defend?.verb === "on") ||
    (parsed.command === "edge" && (parsed.edge === "start" || parsed.edge === "stop"))
  );
}

function refuseRetiredSetup(deps: SetupDeps, parsed: Parsed): boolean {
  if (!PLANNING_COMMANDS.has(parsed.command)) return false;
  const dir = journalDirOf(parsed, deps.env);
  const files = deps.files ?? nodeJournalIo();
  try {
    if (files.exists(join(dir, "removal-started")) || !removedInstall(dir, files)) return false;
    deps.stderr(REMOVED_INSTALL + "\n");
  } catch {
    deps.stderr(
      "The previous removal record could not be verified. Check the installation data directory before starting setup again.\n",
    );
  }
  return true;
}

/** The hosting a command runs on: its own flag, then the saved choice, then the planning default. Or why it is refused. */
function chosenHosting(
  deps: SetupDeps,
  parsed: Parsed,
  held: ReturnType<typeof heldHosting>,
): { readonly hosting: HostingKind | undefined } | { readonly refusal: string } {
  const planning = PLANNING_COMMANDS.has(parsed.command);
  const chosen = Hosting.optional().safeParse(
    parsed.hosting ?? held.hosting ?? (planning && parsed.command !== "code" ? DEFAULT_HOSTING : undefined),
  );
  if (!chosen.success) return { refusal: "Hosting must be eks or ecs. Nothing was changed." };
  const hosting = chosen.data;
  if (parsed.hosting !== undefined && held.hosting !== undefined && parsed.hosting !== held.hosting)
    return {
      refusal:
        "Changing hosting on an existing answer file is a migration, which this build cannot perform. Start a fresh local plan in a separate Warden data directory. Nothing was changed.",
    };
  if (
    planning &&
    hosting === "eks" &&
    (parsed.hosting === "eks" || deps.launcherTrust !== undefined) &&
    !releaseOffersEks(deps.releaseDir?.()?.release)
  )
    return {
      refusal: `This release does not offer EKS hosting. Run ${setupHint(deps, undefined, parsed)} to start a Fargate install.`,
    };
  // A journal an ECS walk opened is its own; one found when ECS is first chosen is another install's.
  const io = deps.files ?? nodeJournalIo();
  const dir = journalDirOf(parsed, deps.env);
  if (
    hosting === "ecs" &&
    held.hosting === undefined &&
    !installedCommand(parsed) &&
    ["installer-release", JOURNAL_NDJSON].some((file) => io.exists(join(dir, file)))
  )
    return {
      refusal:
        "This data directory contains an existing installer session or setup journal. ECS requires a fresh local plan. Nothing was changed.",
    };
  return { hosting };
}

function edgeParameterRefusal(
  parsed: Parsed,
  hosting: HostingKind | undefined,
  raw: Readonly<Record<string, unknown>> | undefined,
): string | null {
  return edgeOverrideRefusal(
    parsed.parameters,
    hosting === "ecs" ? "ecs" : "eks",
    typeof raw?.zone === "string" ? raw.zone : undefined,
  );
}

/**
 * Whether `setup answers` refuses this command on the hosting it runs on, before a session or a lookup. A question still
 * unanswered is not a refusal here, except where an EKS --set has no complete answer file to edit.
 */
function answersRefused(deps: SetupDeps, parsed: Parsed): boolean {
  const dir = journalDirOf(parsed, deps.env);
  const held = heldHosting(dir, deps.files, replacementZone(parsed));
  if (held.invalid) return true;
  const chosen = chosenHosting(deps, parsed, held);
  if ("refusal" in chosen || edgeParameterRefusal(parsed, chosen.hosting, held.raw) !== null) return true;
  if (!answersTyped(parsed)) return false;
  if (chosen.hosting !== "ecs") {
    if (eksTypedAnswersRefused(parsed.answers, parsed.set, parsed.expert)) return true;
    // Without an answer flag, --set only edits a complete saved answer file.
    return (
      Object.values(parsed.answers).every((v) => v === undefined) &&
      !readAnswers(dir, deps.files ?? nodeJournalIo(), undefined, replacementZone(parsed)).ok
    );
  }
  const draft = parseEcsAnswersDraft(held.raw, parsed.answers, parsed.set, parsed.expert);
  const kept = draft.ok ? draft.data : draft.incomplete;
  if (kept === undefined) return true;
  const scope = WatchScope.safeParse(kept.watchScope);
  return scope.success && scopeHostingRefusal("ecs", scope.data) !== null;
}

function answersTyped(parsed: Parsed): boolean {
  return Object.values(parsed.answers).some((v) => v !== undefined) || parsed.set.length > 0;
}

/** Records the release named with --to, unless setup refuses the answers typed beside it. */
function recordChosenRelease(deps: SetupDeps, parsed: Parsed): void {
  if (parsed.to === undefined || !PLANNING_COMMANDS.has(parsed.command)) return;
  if (parsed.command === "answers" && answersRefused(deps, parsed)) return;
  recordPlanningRelease(deps, deps.files ?? nodeJournalIo(), journalDirOf(parsed, deps.env));
}

/** The released CLI admits network-writing commands before opening a session or a release bundle. */
export function releaseSetupCommand(argv: readonly string[], deps: SetupDeps): Promise<number> {
  const parsed = parseArgs(argv);
  if (!("error" in parsed)) {
    if (parsed.hosting !== undefined && !Hosting.safeParse(parsed.hosting).success) {
      deps.stderr("--hosting needs eks or ecs.\n");
      return Promise.resolve(ExitCode.USAGE);
    }
    if (["show", "do", "skip", "unskip"].includes(parsed.command) && !parsed.act) {
      deps.stderr(`setup ${parsed.command} needs --step.\n`);
      return Promise.resolve(ExitCode.USAGE);
    }
  }
  if (!("error" in parsed) && refuseRetiredSetup(deps, parsed)) return Promise.resolve(ExitCode.CONFIG_INVALID);
  if (!("error" in parsed)) recordChosenRelease(deps, parsed);
  if (!("error" in parsed) && (PLACEMENT_COMMANDS.has(parsed.command) || installedCommand(parsed))) {
    const dir = journalDirOf(parsed, deps.env);
    const saved = heldHosting(dir, deps.files);
    if (saved.invalid) {
      deps.stderr(
        `${saved.issue ?? "The saved hosting or answer file is unreadable or unrecognized"}. Nothing was changed.\n`,
      );
      return Promise.resolve(ExitCode.CONFIG_INVALID);
    }
    const mode =
      parsed.hosting ??
      saved.hosting ??
      (parsed.command === "plan" || parsed.command === "walk" || parsed.fromWalk ? DEFAULT_HOSTING : undefined);
    // A second administrator may have only a Region. Leave installed commands unpinned so their
    // live stack reads decide hosting. Setup code still needs the saved owner and Watch scope.
    if (mode === undefined && installedCommand(parsed)) return setupDispatch(argv, deps);
    if (mode === undefined && ["go", "show", "do", "skip", "unskip", "code"].includes(parsed.command)) {
      deps.stderr("No setup choices are saved here. Save your answers before continuing.\n");
      const first = ecsAnswersFirst(
        releaseOf(deps, parsed),
        regionFrom(deps.env, parsed.region) ?? undefined,
        sourceProfileOf(deps),
      );
      deps.stdout(`${answerRecoveryLines(first, parsed, setupColumns(deps))}\n`);
      return Promise.resolve(ExitCode.CONFIG_INVALID);
    }
    if (
      (saved.hosting === "eks" || mode !== "ecs") &&
      !(mode === "eks" && releaseOffersEks(deps.releaseDir?.()?.release))
    ) {
      deps.stderr(`${EMBEDDING_HOLD}\n`);
      return Promise.resolve(ExitCode.CONFIG_INVALID);
    }
    // Keep the admitted hosting through subsequent reads, including a concurrent change of local answers.
    if (parsed.hosting === undefined) return setupDispatch([...argv, "--hosting", saved.hosting ?? "ecs"], deps);
  }
  return setupDispatch(argv, deps);
}

/** Executes an admitted command. Released entry points call releaseSetupCommand. */
export async function setupDispatch(argv: readonly string[], deps: SetupDeps): Promise<number> {
  try {
    return await setupDispatchSteps(argv, deps);
  } catch (e) {
    // The journal could not take a line (another command held it, or its chain broke under this one): a refusal in
    // words, not a crash.
    if (e instanceof JournalRefusal) {
      deps.stderr(`${e.lines.join("\n")}\n`);
      return ExitCode.FAILED;
    }
    return reportCrash(e, argv, deps);
  }
}

// Flow G step 1: drawn on the operator's machine once, bound to the saved owner and checked Watch scope.
async function setupCodeCommand(deps: SetupDeps, parsed: Parsed): Promise<number> {
  const dir = journalDirOf(parsed, deps.env);
  const held = heldHosting(dir, deps.files);
  const owner =
    held.hosting === "ecs"
      ? ecsWalkAnswers(held.raw, releaseOf(deps, parsed))
      : readAnswers(dir, deps.files ?? nodeJournalIo());
  if (!owner.ok) {
    deps.stderr(`${(owner.reason === "absent" ? missingAnswerLinesFor(deps, parsed) : [owner.message]).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const window = await codeWindowOf(deps, parsed, owner.answers.watchScope);
  if (window !== null && "refusal" in window) {
    deps.stderr(`${window.refusal.join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (window !== null && "state" in window && window.state === "shut") {
    deps.stderr(`${setupCodeShutLines(window.detail).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const drawn = drawSetupCode(deps.drawBytes, ownerEmailOf(owner.answers));
  return withSetupWordsRefusal(
    () => {
      const name = commitSetupWords({
        dir,
        key: drawn.commitment,
        lines: setupCodeLines(drawn),
        files: deps.files,
        explicitPath: parsed.setupWordsFile,
      });
      deps.stdout(
        `${[...setupWordsSavedLines(deps.env[JOURNAL_HOST_VAR] || dir, name), `commitment: ${drawn.commitment}`].join("\n")}\n`,
      );
      if (window !== null && "unread" in window)
        deps.stdout(
          `Whether the hub can still take new words was not read (${printable(window.unread, 200)}). Once A11 has closed the bootstrap window and before the first signature, ${ACT.newCode} refuses them.\n`,
        );
      return ExitCode.OK;
    },
    deps.stderr,
    "warden setup code",
  );
}

/** Only single-account answers can draw offline. This check never prompts for credentials. */
async function codeWindowOf(
  deps: SetupDeps,
  parsed: Parsed,
  scope: WatchScope,
): Promise<CodeWindow | { refusal: readonly string[] } | null> {
  const noSession =
    "Use an AWS session in the hub account to check organization placement, then run warden setup code again.";
  const outcome = await resolveSetupCredentials({
    env: deps.env,
    isTTY: false,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    ...(parsed.region === undefined ? {} : { region: parsed.region }),
    ...(deps.timeoutMs === undefined ? {} : { timeoutMs: deps.timeoutMs }),
  });
  if (!outcome.ok) return scope === "this-account" ? null : { refusal: [noSession] };
  const aws = setupAws({
    region: outcome.session.region,
    credentials: credentialsFor(outcome.session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
  });
  let account: string;
  try {
    account = (await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity)).Account;
  } catch {
    return scope === "this-account" ? { unread: "the caller identity was not read" } : { refusal: [noSession] };
  }
  if (scope === "organization") {
    const placement = await setupHubPlacement(aws, account, scope);
    if (!placement.ok) return { refusal: placement.lines };
  }
  try {
    return await setupCodeWindow(aws, account, deps.now?.() ?? Date.now());
  } catch {
    return { unread: "the install service's window was not read" };
  }
}

const EKS_SETUP_PREFLIGHT = 76;
const ECS_STOCK_PREFLIGHT = 77;
const ECS_BOOTSTRAP_PREFLIGHT = 78; // launcher/warden permits this retry on a verified planning reference.

/** Why ECS setup may not use this release directory: none verified, or the signed index does not admit it. */
function ecsReleaseRefusal(dir: ReleaseDirPort | null): string | null {
  if (dir === null || dir.bytes.indexes.length === 0)
    return formatSetupRefusal(
      "BOOTSTRAP_RELEASE_UNVERIFIED",
      "APPROVED",
      "no signed release and matching signed index were verified",
    );
  if (dir.bytes.bootstrapEligible !== true)
    return formatSetupRefusal(
      "BOOTSTRAP_RELEASE_INELIGIBLE",
      "APPROVED",
      "the signed index has revoked, withdrawn or superseded the release",
    );
  return null;
}

function checkEcsWalkRelease(deps: SetupDeps): boolean {
  const dir = deps.releaseDir?.() ?? null;
  const refused = ecsReleaseRefusal(dir);
  if (refused !== null || dir === null) {
    deps.stderr(`ECS setup refused (${refused ?? ""}). Nothing was changed.\n`);
    return false;
  }
  if (!hasEcsImage(dir.release.verified.text)) {
    deps.stderr(`${ECS_IMAGE_REQUIRED}\n`);
    return false;
  }
  return true;
}

function hostingBoundary(
  deps: SetupDeps,
  parsed: Parsed,
  dnsVerified = false,
  callerArn?: string,
  onAnswersWritten?: () => void,
): number | { dir: ReleaseDirPort; region: string; answers: EcsA02Answers & Pick<Answers, "watchScope"> } | null {
  const io = deps.files ?? nodeJournalIo();
  const dir = journalDirOf(parsed, deps.env);
  const held = heldHosting(dir, deps.files, replacementZone(parsed));
  if (parsed.command === "receipt") {
    if (typeof held.raw?.region === "string") parsed.region = held.raw.region;
    return null;
  }
  if (held.invalid) {
    deps.stderr(
      `${held.issue ?? "The saved hosting or answer file is unreadable or unrecognized"}. Nothing was changed.\n`,
    );
    return ExitCode.CONFIG_INVALID;
  }
  // The deploy window, its status, its recovery and its stale tag are the same on both hostings: an A02 stop prints
  // recover --window on ECS and on EKS alike. The EKS cluster step's own marker recovery stays EKS-only inside
  // recoverInstallerWindow, which admits only that stack's marker.
  if ((parsed.command === "recover" && parsed.recoverWindow) || windowCommand(parsed)) {
    if (typeof held.raw?.region === "string") parsed.region = held.raw.region;
    return null;
  }
  const first = () =>
    ecsAnswersFirst(releaseOf(deps, parsed), Region.safeParse(parsed.region).data, parsed.sourceProfile);
  let shown = held.raw;
  let wrote = false;
  const choice = chosenHosting(deps, parsed, held);
  if ("refusal" in choice) {
    deps.stderr(`${choice.refusal}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const chosen = choice.hosting;
  if (held.raw === undefined && installedCommand(parsed)) {
    if (chosen !== undefined) parsed.hosting = chosen;
    return null;
  }
  if (
    parsed.command === "walk" ||
    parsed.command === "go" ||
    parsed.act?.toUpperCase() === ACT.frontDoor ||
    parsed.command === "answers"
  ) {
    const issue = edgeParameterRefusal(parsed, chosen, held.raw);
    if (issue !== null) {
      deps.stderr(`${issue}\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  if (chosen !== undefined) parsed.hosting = chosen;
  if (chosen !== "ecs") return null;
  // Installed-estate commands use the saved Region and share their handlers with EKS.
  if (ECS_REGION_COMMANDS.has(parsed.command)) {
    const region = held.raw?.region;
    if (typeof region !== "string" || !Region.safeParse(region).success) {
      deps.stderr(
        `The ECS install's Region is missing or invalid in the saved answers. Nothing was changed. Rerun this command from the original installation data directory.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    if (parsed.region !== undefined && parsed.region !== region) {
      deps.stderr(
        `ECS ${parsed.command} uses the Region in your saved answers. Nothing was changed. Rerun without --region.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    // The install is where its answers put it, whatever Region the session would default to.
    parsed.region = region;
    return null;
  }
  if (parsed.command === "answers" && answersTyped(parsed)) {
    const validated = parseEcsAnswersDraft(held.raw, parsed.answers, parsed.set, parsed.expert);
    if (!validated.ok) {
      if (validated.lines.some((line) => line.startsWith("Missing ")))
        deps.stderr("Review the six ECS choices — Region, domain, DNS, email, retention and watch scope.\n");
      deps.stderr(`${validated.lines.join("\n")}\n`);
      return validated.usage ? ExitCode.USAGE : ExitCode.CONFIG_INVALID;
    }

    const refusal = scopeHostingRefusal(chosen, validated.data.watchScope);
    if (refusal !== null) {
      deps.stderr(`${refusal} Nothing was changed.\n`);
      return ExitCode.CONFIG_INVALID;
    }
    if (!dnsVerified && hasDnsAnswerChange(held.raw, validated.data)) {
      if (typeof held.raw?.region === "string" && parsed.region === undefined) parsed.region = held.raw.region;
      return null;
    }
    shown = validated.data;
    io.mkdir(dir);
    io.write(hostingPath(dir), `${JSON.stringify({ v: 1, hosting: "ecs" })}\n`);
    writeAnswers(dir, validated.data, io);
    recordPlanningRelease(deps, io, dir);
    wrote = true;
  } else if (held.missingAnswers !== undefined) {
    deps.stdout(`${answerRecoveryLines([held.missingAnswers], parsed, setupColumns(deps))}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const saved = shown === undefined ? undefined : HostingAnswers.parse(shown);
  if (parsed.command === "alerts" && saved === undefined) return null;
  if (parsed.command === "answers") {
    deps.stdout(
      `${answerRecoveryLines(saved === undefined ? first() : ecsAnswerReadback(saved, hostAnswerPath(dir, deps.env[JOURNAL_HOST_VAR]), releaseOf(deps, parsed), parsed.sourceProfile, setupColumns(deps)), parsed, setupColumns(deps))}\n`,
    );
    if (wrote && saved !== undefined) noticeOperatorSets(deps, parsed, saved, callerArn);
    if (wrote) onAnswersWritten?.();
    return ExitCode.OK;
  }
  if (
    saved?.hosting === "ecs" &&
    saved.footprintSize !== undefined &&
    (["go", "walk", "plan"].includes(parsed.command) || ["A05e", "A11e"].includes(ecsActId(parsed.act ?? "")))
  ) {
    const supplied = parsed.parameters.FootprintSize;
    if (supplied !== undefined && supplied !== saved.footprintSize) {
      deps.stderr(
        "FootprintSize differs from saved ECS capacity. Change footprintSize in setup answers first. Nothing was changed.\n",
      );
      return ExitCode.CONFIG_INVALID;
    }
    parsed.parameters.FootprintSize = saved.footprintSize;
  }
  if (saved !== undefined && PLACEMENT_COMMANDS.has(parsed.command)) {
    const refusal = scopeHostingRefusal(chosen, saved.watchScope);
    if (refusal !== null) {
      deps.stderr(`${refusal} Nothing was changed.\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  if (saved === undefined && canAskSetupAnswers(deps, parsed.command)) return null;
  if (saved === undefined) {
    const lines =
      parsed.command === "walk" || parsed.command === "plan"
        ? [...first().slice(0, 1), ...initialAnswerLines(deps, parsed), ECS_WATCH_SCOPE, ...first().slice(1)]
        : [ECS_WATCH_SCOPE, ...first()];
    deps.stdout(`${answerRecoveryLines(lines, parsed, setupColumns(deps))}\n`);
    return !deploymentSetup(parsed) && (parsed.command === "walk" || parsed.fromWalk)
      ? ExitCode.OK
      : ExitCode.CONFIG_INVALID;
  }
  const defend = parsed.command === "defend" ? parsed.defend : undefined;
  const ecsDefend =
    defend?.verb === "readback" ||
    defend?.verb === "on" ||
    defend?.verb === "confirm" ||
    (defend?.verb === "undo" && defend.print && defend.act12 !== undefined);
  const alerts = parsed.command === "alerts";
  if (ecsDefend || alerts) {
    if (parsed.region !== undefined && parsed.region !== saved.region) {
      deps.stderr(`ECS ${ecsDefend ? "Defend" : parsed.command} uses the Region in your saved answers.\n`);
      return ExitCode.CONFIG_INVALID;
    }
    // The install is where its answers put it, whatever Region the session would default to.
    parsed.region = saved.region;
    return null;
  }
  if (!ECS_WALK_COMMANDS.has(parsed.command)) {
    deps.stdout(`${ecsNotHereLines(parsed.command).join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  // A step EKS walks and ECS does not is named before any credential, with the step that stands in for it.
  const named = parsed.act?.trim();
  if (named !== undefined && named !== "") {
    const id = ecsActId(named);
    const entry = recordEntry(id);
    if (entry === undefined || entry.status === "reserved") {
      deps.stderr(
        `There is no step ${printable(named, 8)} in this release. Nothing was read and nothing was changed.\n`,
      );
      return ExitCode.CONFIG_INVALID;
    }
    if (!offeredOn("ecs", id)) {
      deps.stderr(`${ecsNotOfferedLine(id)}\n`);
      return ExitCode.CONFIG_INVALID;
    }
  }
  const bootstrapStep = parsed.act === ACT.bootstrap && (parsed.command === "show" || parsed.command === "do");
  const stockStep = parsed.act === ACT.stock && (parsed.command === "show" || parsed.command === "do");
  const what = stockStep ? "ECS A03" : bootstrapStep ? "ECS A02" : "ECS setup";
  if (parsed.region !== undefined && parsed.region !== saved.region) {
    deps.stderr(`${what} uses the Region in your saved answers.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  const releaseDir = deps.releaseDir?.() ?? null;
  const unready = ecsReleaseRefusal(releaseDir);
  if (unready !== null || releaseDir === null) {
    deps.stderr(`${what} refused (${unready ?? ""}). Nothing was changed.\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if ((stockStep || parsed.command === "go") && !hasEcsImage(releaseDir.release.verified.text)) {
    deps.stderr(`${ECS_IMAGE_REQUIRED}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (parsed.localOnly && parsed.command === "go") return GO_PLAN_SESSION_EXIT;
  if (!bootstrapStep && !stockStep) {
    // The walk uses the ordinary installer path: caller before A02 seals, Installer afterwards.
    // Only explicit A02 show/do requests the caller unconditionally.
    if (parsed.localOnly && parsed.command === "walk") return ECS_BOOTSTRAP_PREFLIGHT;
    // Every other step of the ECS walk goes through setup's own path, as on EKS, with the ECS catalogue.
    if (!parsed.localOnly && parsed.command === "walk") deps.stdout(`${ECS_STEP_WARNING}\n`);
    return null;
  }
  const step = stockStep ? "A03" : "A02";
  if (Object.keys(parsed.parameters).length > 0) {
    deps.stderr(
      `ECS ${step} takes its values from the saved answers, the verified release and the installation's stacks.\n`,
    );
    return ExitCode.USAGE;
  }
  if (parsed.command === "do" && (!parsed.yes || !/^[0-9a-f]{64}$/.test(parsed.planSha ?? ""))) {
    deps.stderr(
      `ECS ${step} requires --plan-sha from ${releaseCommand("setup", "show", ["--step", step], releaseOf(deps, parsed))} and --yes.\n`,
    );
    return ExitCode.USAGE;
  }
  if (parsed.localOnly) return stockStep ? ECS_STOCK_PREFLIGHT : ECS_BOOTSTRAP_PREFLIGHT;
  deps.stdout(`${ECS_STEP_WARNING}\n`);
  return { dir: releaseDir, region: saved.region, answers: saved };
}

/** `setup window-status` and `setup recover --clear-stale-window`: the deploy window read back, on either hosting. */
function windowCommand(parsed: Parsed): boolean {
  return parsed.command === "window-status" || (parsed.command === "recover" && parsed.clearStaleWindow === true);
}

/**
 * Reads the deploy-window record, role Wardensec-Deploy and Warden's stacks with the administrator's own session,
 * and says what is pending. With --clear-stale-window it then removes a stale deploy-window tag, only when nothing
 * is pending and the role is this installation's. OK when clear or cleared, REFUSED_UNCHANGED when held, PARTIAL
 * when something could not be read or a sent removal could not be read back.
 */
async function windowStatusCommand(
  deps: SetupDeps,
  parsed: Parsed,
  sdk: { region: string; credentials: ReturnType<typeof credentialsFor>; loader?: SdkLoader },
  identity: z.infer<typeof CallerIdentity>,
  io: JournalIo,
  dir: string,
): Promise<number> {
  const clear = parsed.command === "recover";
  const aws = runtimeAwsCaller({
    ...sdk,
    ...(deps.sleep ? { sleep: deps.sleep } : {}),
    allow: [
      ...WINDOW_STATUS_ACTIONS,
      ...(clear
        ? ([
            ["s3", "PutObject"],
            ["iam", "UntagRole"],
          ] as const)
        : []),
    ],
  });
  let base: Awaited<ReturnType<typeof readStack>> = null;
  try {
    base = await readStack(aws, STACK_NAMES.base, sdk.region, { conclusive: true });
  } catch {
    base = null;
  }
  const install = base?.parameters.InstallId;
  const baseHosting = base?.parameters.Hosting;
  if (!base || !install || !/^[a-z2-7]{8}$/.test(install)) {
    deps.stderr(
      `Warden could not read this installation's id from ${STACK_NAMES.base} in ${sdk.region}. Nothing was changed. Run this command in the account and Region of the installation.\n`,
    );
    return ExitCode.FAILED;
  }
  let door: Awaited<ReturnType<typeof windowCommandDoor>>;
  try {
    door = await windowCommandDoor({
      aws,
      account: identity.Account,
      partition: partitionOf(identity.Arn),
      region: sdk.region,
      base,
      ...(deps.now ? { now: deps.now } : {}),
      ...(deps.sleep ? { sleep: deps.sleep } : {}),
    });
  } catch (error) {
    deps.stderr(
      `Warden could not verify this installation's deploy role from ${STACK_NAMES.base} in ${sdk.region} (${error instanceof Error ? error.message : "unreadable"}). Nothing was changed.\n`,
    );
    return ExitCode.FAILED;
  }
  const { raw, journal } = door;
  const ecs = heldHosting(dir, deps.files).hosting === "ecs" || baseHosting === "ecs";
  const scope = { install, region: sdk.region, hosting: ecs ? ("ecs" as const) : ("eks" as const) };
  const outcome = clear
    ? await clearStaleWindow(raw, journal, scope, aws)
    : await judgeWindow(raw, journal, scope, aws);
  const lines = [...outcome.lines];
  if (!clear && outcome.verdict.kind === "stale")
    lines.push(
      `A stale deploy-window tag remains on role ${windowDeployRoleName(raw)}. To remove it, run ${shortCommand("setup", "recover", ["--clear-stale-window"])}.`,
    );
  if (clear) {
    io.mkdir(dir);
    io.append(
      join(dir, "deploy-window-recovery.jsonl"),
      `${JSON.stringify({ account: identity.Account, install, clearStaleWindow: true, lines })}\n`,
    );
  }
  deps.stdout(`${lines.join("\n")}\n`);
  const { kind } = outcome.verdict;
  return kind === "held"
    ? ExitCode.REFUSED_UNCHANGED
    : kind === "unread" || kind === "unknown"
      ? ExitCode.PARTIAL
      : ExitCode.OK;
}

/** Commands shared with EKS that need only the saved install's Region. */
const ECS_REGION_COMMANDS: ReadonlySet<string> = new Set([
  "base-update",
  "upgrade",
  "rollback",
  "refresh",
  "uninstall",
  "embers",
  "footprint",
  "edge",
  "door",
  "reader",
  "whoami",
  "eks-access",
  "eks-access-remove",
]);

/** The setup commands an ECS install runs: the walk, the whole plan and individual steps. */
const ECS_WALK_COMMANDS: ReadonlySet<string> = new Set(["walk", "go", "plan", "show", "do", "skip", "unskip", "code"]);

/** A typed step id as the catalogue spells it: A06B is A06b, A05E is A05e. */
function ecsActId(typed: string): string {
  const m = /^([Aa][0-9]{2})([A-Za-z]?)$/.exec(typed);
  return m === null ? typed : `${(m[1] as string).toUpperCase()}${(m[2] as string).toLowerCase()}`;
}

// Only the commands printed by a stopped removal. The launcher first probes each with an empty session.
// A bare reader could prepare any deployed command, so verification names the Defend reader explicitly.
function removalRecovery(argv: readonly string[], parsed: Parsed): boolean {
  const args = argv.slice(1);
  if (args.at(-1) === "--launcher-local-only") args.pop();
  if (args.at(-2) === "--journal") args.splice(-2);
  if (args.length === 2 && args[0] === parsed.command) {
    return (
      (parsed.command === "recover" && args[1] === "--window" && parsed.recoverWindow === true) ||
      (parsed.command === "reader" && args[1] === "--defend" && parsed.defendReader === true)
    );
  }
  return (
    parsed.command === "defend" &&
    parsed.defend?.verb === "undo" &&
    parsed.defend.print &&
    args.length === 4 &&
    args[0] === "defend" &&
    args[1] === "undo" &&
    args[2] === "--print" &&
    parsed.defend.act12 !== undefined &&
    args[3] === parsed.defend.act12
  );
}

async function setupDispatchSteps(argv: readonly string[], deps: SetupDeps): Promise<number> {
  const refused = refuseDebugVariables(deps.env, deps.stderr);
  if (refused !== null) return refused;
  const now = deps.now ?? (() => Date.now());
  const parsed = parseArgs(argv);
  if ("error" in parsed) {
    return writeStop(deps.stderr, {
      code: raiseSetupRefusal("USAGE", "LOCAL"),
      cause: parsed.error,
      next: shortCommand("help", helpCommandOf(argv)),
    });
  }
  const readLicense = () =>
    bootLicense("setup", {
      stderr: deps.stderr,
      now,
      ...(parsed.license === undefined ? {} : { file: parsed.license }),
    });
  if (parsed.command === "help") {
    await readLicense();
    deps.stdout(
      parsed.help?.length
        ? `${parsed.help.join("\n")}\n`
        : `${SETUP_USAGE}\nSee https://wardensec.ai/install for the signed launcher and first-run command.\n`,
    );
    return ExitCode.OK;
  }
  // The launcher checks locally before it opens a session. A disabled command must stop on that first pass.
  if (parsed.command === "embers") {
    if (!parsed.create) {
      deps.stderr(`${ADMIN_TREE_WORDS.embersUsage}\n`);
      return ExitCode.USAGE;
    }
    const refusal = embersActivationRefusal();
    if (refusal !== null) {
      deps.stderr(`${refusal.lines.join("\n")}\n`);
      return ExitCode.FAILED;
    }
    if (!deps.isTTY || deps.prompt === undefined) {
      deps.stderr(`${ADMIN_TREE_WORDS.embersNeedsTerminal}\n`);
      return ExitCode.FAILED;
    }
  }
  if (
    parsed.command !== "uninstall" &&
    parsed.command !== "eks-access-remove" &&
    !(parsed.command === "footprint" && parsed.footprint === "after_uninstall")
  ) {
    const io = deps.files ?? nodeJournalIo();
    const marker = join(journalDirOf(parsed, deps.env), "removal-started");
    if (io.exists(marker) && !removalRecovery(argv, parsed)) {
      let at = "an unrecorded date";
      try {
        const recorded = io.read(marker);
        if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(recorded)) at = recorded;
      } catch {
        // A disappearing or unread removal record cannot authorize installation changes.
      }
      deps.stderr(`${UNINSTALL_WORDS.removal_in_progress(at)}\n`);
      return ExitCode.FAILED;
    }
  }
  if (refuseRetiredSetup(deps, parsed)) return ExitCode.CONFIG_INVALID;
  recordChosenRelease(deps, parsed);
  parsed.hintRelease = () => releaseOf(deps, parsed);
  parsed.shortCommands = deps.launcherTrust?.kind === "verified";
  const profile = sourceProfileOf(deps);
  if (profile) parsed.sourceProfile = profile;
  const license =
    parsed.localOnly || deploymentSetup(parsed) || parsed.command === "reader" ? null : await readLicense();
  const persistAnswersLicense = async (accountId?: string): Promise<number> => {
    if (parsed.license === undefined || deploymentSetup(parsed)) return ExitCode.OK;
    const checked = license ?? (await readLicense());
    if (
      checked.boot.kind !== "checked" ||
      (checked.boot.status.state !== "valid" && checked.boot.status.state !== "expiring")
    ) {
      return ExitCode.OK;
    }
    if (accountId !== undefined && checked.boot.bound_to !== null && checked.boot.bound_to !== accountId) {
      return ExitCode.OK;
    }
    const answerDir = journalDirOf(parsed, deps.env);
    const answerIo = deps.files ?? nodeJournalIo();
    const heldAnswers = heldHosting(answerDir, deps.files);
    const validAnswers =
      parsed.hosting === "ecs"
        ? ecsWalkAnswers(heldAnswers.raw, releaseOf(deps, parsed)).ok
        : readAnswers(answerDir, answerIo, releaseOf(deps, parsed)).ok;
    if (!validAnswers) return ExitCode.OK;
    try {
      const savedLicense = recordSavedLicensePath(answerIo, answerDir, parsed.license, now(), accountId);
      if (savedLicense === "unreadable") {
        deps.stderr(
          "Answers were saved, but the licence file could not be read again to save in the install directory. Supply --license <file> on the next setup command or run setup answers again.\n",
        );
        return ExitCode.PARTIAL;
      }
      return ExitCode.OK;
    } catch {
      deps.stderr(
        "Answers were saved, but the licence could not be saved in the install directory. Supply --license <file> on the next setup command or run setup answers again.\n",
      );
      return ExitCode.PARTIAL;
    }
  };
  // Trust mounted but not what the launcher verified stops here, before any credential.
  if (deps.launcherTrust?.kind === "refused") {
    return writeStop(deps.stderr, {
      code: deps.launcherTrust.code,
      cause: deps.launcherTrust.why,
      next: shortCommand("version", undefined, ["--trust"]),
    });
  }
  // Before anything: is this an operator's machine at all?
  const refusal = refuseInCluster(deps.env, { exists: deps.exists });
  if (refusal !== null) {
    deps.stderr(`${refusal.message}\n`);
    return ExitCode.USAGE;
  }
  if (parsed.localOnly && parsed.command === "go" && parsed.planSha !== undefined) {
    const stop = localGoApprovalStop(deps, parsed, journalDirOf(parsed, deps.env), now());
    if (stop !== null) return stop;
  }
  // DNS elsewhere: the parent's name servers must answer on port 53 before any prerequisite is applied for this zone.
  if (parsed.command === "answers") {
    const proposed = extractProposedDnsAnswers(parsed.answers, parsed.set);
    const issue = zoneLengthIssue(proposed.zone);
    if (issue) {
      deps.stderr(`${issue}. Nothing was written.\n`);
      return ExitCode.CONFIG_INVALID;
    }
    const raw = deps.delegationDns
      ? heldHosting(journalDirOf(parsed, deps.env), deps.files, proposed.zone).raw
      : undefined;
    const where = proposed.whereDnsLives ?? raw?.whereDnsLives;
    const zone = proposed.zone ?? raw?.zone;
    if (
      deps.delegationDns &&
      (proposed.zone !== undefined || proposed.whereDnsLives !== undefined) &&
      where === "elsewhere"
    ) {
      const stop = typeof zone === "string" ? await answersDelegationStop(zone, deps.delegationDns) : null;
      if (stop !== null) {
        deps.stderr(`${stop.join("\n")}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    }
  }
  // After placement the launcher exchanges the deployment code and runs setup with the resulting licence.
  if (parsed.localOnly && parsed.placementOnly && parsed.command === "walk") parsed.command = "go";
  let earlyEcsAnswersWritten = false;
  const hostingStop = hostingBoundary(deps, parsed, false, undefined, () => {
    earlyEcsAnswersWritten = true;
  });
  if (typeof hostingStop === "number") {
    if (parsed.command === "answers" && hostingStop === ExitCode.OK && earlyEcsAnswersWritten) {
      return await persistAnswersLicense();
    }
    return hostingStop;
  }
  if (parsed.command === "answers" && parsed.hosting !== "ecs") {
    let earlyEksAnswersWritten = false;
    const answered = answersCommand(deps, parsed, undefined, undefined, undefined, () => {
      earlyEksAnswersWritten = true;
    });
    if (answered !== NEEDS_SESSION) {
      if (answered === ExitCode.OK && earlyEksAnswersWritten) return await persistAnswersLicense();
      return answered;
    }
  }
  const dir = journalDirOf(parsed, deps.env);
  const io = deps.files ?? nodeJournalIo();
  const held = heldHosting(dir, deps.files, replacementZone(parsed));
  if ((parsed.command === "base-update" || parsed.command === "upgrade") && held.raw?.watchScope === "organization") {
    const code = parsed.command === "base-update" ? "BASE_UPDATE_ORG_SCOPE" : "UPGRADE_ORG_SCOPE";
    deps.stderr(formatSetupRefusal(code, "PREFLIGHT", `${ORG_UPGRADE_REFUSAL}`, { newline: true }));
    return ExitCode.FAILED;
  }
  const hosting: HostingKind = parsed.hosting === "ecs" ? "ecs" : "eks";
  const setup = PLACEMENT_COMMANDS.has(parsed.command);
  const saved =
    setup && parsed.command !== "code" && hostingStop === null
      ? hosting === "ecs"
        ? ecsWalkAnswers(held.raw, releaseOf(deps, parsed))
        : readAnswers(dir, io)
      : undefined;
  const canAsk = canAskSetupAnswers(deps, parsed.command);
  if (saved !== undefined && !saved.ok && (!canAsk || (saved.reason !== "absent" && saved.partial === undefined))) {
    deps.stdout(
      `${answerRecoveryLines(saved.reason === "absent" ? initialAnswerLines(deps, parsed) : [saved.message], parsed, setupColumns(deps))}\n`,
    );
    return saved.reason === "absent" && (parsed.command === "walk" || parsed.fromWalk) && !deploymentSetup(parsed)
      ? ExitCode.OK
      : ExitCode.CONFIG_INVALID;
  }
  if (parsed.localOnly) {
    if (parsed.command === "go" || (parsed.command === "walk" && !saved?.ok && canAsk)) return GO_PLAN_SESSION_EXIT;
    if (hosting === "ecs" && canAsk) return ECS_BOOTSTRAP_PREFLIGHT;
    return hosting === "eks" && (saved?.ok || canAsk) ? EKS_SETUP_PREFLIGHT : 79;
  }
  // An explicitly loaded licence file is remembered in this install's journal, so the later `setup go`
  // the printed Next line names (without `--license`) carries it instead of reporting "unlicensed".
  if (
    saved?.ok === true &&
    license !== null &&
    parsed.license !== undefined &&
    !deploymentSetup(parsed) &&
    (parsed.command === "walk" || parsed.command === "go" || parsed.fromWalk)
  ) {
    try {
      recordSavedLicensePath(io, dir, parsed.license, now());
    } catch {
      // A journal that cannot remember the path leaves this command's explicit `--license` to carry itself.
    }
  }

  const approvalStage =
    parsed.command === "go" || parsed.command === "walk" ? goSessionStage(deps.env[GO_RUN_ENV]) : null;
  if (approvalStage && parsed.planSha !== undefined) parsed.planSha = parsed.planSha.trim().toLowerCase();
  let approvedReceipt: GoReceipt = null;
  if (approvalStage?.planning === false) {
    // Reject the handoff before opening a credential or contacting AWS.
    approvedReceipt = parseGoSessionReceipt(readGoFile(deps, dir, `go-${approvalStage.run}.sha`));
    if (!approvedReceipt || approvedReceipt.sha !== parsed.planSha || approvedReceipt.mfa !== "none")
      return refuseGoApproval(deps, parsed, INVALID_GO_RECEIPT);
  }

  if (parsed.command === "alerts" && !parsed.alertsConfirm) {
    return writeStop(deps.stderr, {
      code: raiseSetupRefusal("USAGE", "LOCAL"),
      cause: "Alerts needs the confirm subcommand.",
      next: shortCommand("alerts", "confirm"),
    });
  }
  if (
    (parsed.command === "alerts" && deps.readAlertLinks === undefined && parsed.alertsUrlFile === undefined) ||
    (parsed.command === "defend" && parsed.defend?.verb === "on" && (!deps.isTTY || deps.prompt === undefined))
  ) {
    // The command is well formed but needs a person at the terminal.
    return writeStop(deps.stderr, {
      code: raiseSetupRefusal("TERMINAL_REQUIRED", "LOCAL"),
      cause: "This command needs a terminal for your input.",
      next: parsed.command === "alerts" ? shortCommand("alerts", "confirm") : shortCommand("defend", "on"),
    });
  }
  if (
    (parsed.command === "alerts" ||
      (parsed.command === "defend" && (parsed.defend?.verb === "on" || parsed.defend?.verb === "readback"))) &&
    parsed.region === undefined
  ) {
    const answers = readAnswers(dir, io, releaseOf(deps, parsed));
    if (answers.ok) parsed.region = answers.answers.region;
  }

  if (parsed.command === "code") return setupCodeCommand(deps, parsed);
  const orgTargets = parsed.command === "org" ? orgArgs(parsed.orgTargets) : null;
  if (orgTargets !== null && "error" in orgTargets) {
    deps.stderr(
      `warden org: ${orgTargets.error}. The forms are \`${releaseCommand("org", undefined, ["<hub account id>", "[<ou id> ...]"], releaseOf(deps))}\` and \`${releaseCommand("org", undefined, ["--admin-door"], releaseOf(deps))}\`. Nothing was read.\n`,
    );
    return ExitCode.USAGE;
  }
  if (parsed.command === "handoff" && !parsed.handoffOrg) {
    deps.stderr("warden handoff: the one form is `warden handoff org`. Nothing was read.\n");
    return ExitCode.USAGE;
  }
  // The legacy administrator switch needs a terminal. Protected releases sign either direction on the signing page.
  if (parsed.command === "edge" && parsed.edge === undefined) {
    deps.stderr(`warden edge: ${EDGE_USAGE}. Nothing was read.\n`);
    return ExitCode.USAGE;
  }
  if (
    parsed.command === "edge" &&
    parsed.edge === "start" &&
    (!deps.isTTY || deps.prompt === undefined) &&
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] === undefined
  ) {
    deps.stderr(
      "`warden edge start` asks you to type start before the console endpoint opens again, so it runs only at a terminal. Nothing was read and nothing was changed.\n",
    );
    return ExitCode.FAILED;
  }
  if (
    parsed.command === "uninstall" &&
    !parsed.previewUninstall &&
    parsed.confirmInstall === undefined &&
    (!deps.isTTY || deps.prompt === undefined)
  ) {
    deps.stderr(`${ADMIN_TREE_WORDS.uninstallNeedsTerminal}\n`);
    return ExitCode.USAGE;
  }
  if (
    parsed.act?.toUpperCase() === "A18" &&
    deps.releaseDir?.()?.release.verified.manifest.files["wardensec-applier.zip"] !== undefined
  ) {
    deps.stderr(`SETUP_APPLIER_APPROVAL_REQUIRED ${SETUP_KEYS_LOST}\n`);
    return ExitCode.CONFIG_INVALID;
  }
  if (parsed.command === "recover" && !parsed.recoverWindow && !parsed.clearStaleWindow) {
    deps.stderr(`SETUP_APPLIER_APPROVAL_REQUIRED ${recoverLines().join("\n")}\n`);
    return ExitCode.CONFIG_INVALID;
  }

  const region = hostingStop?.region ?? parsed.region;
  const outcome = await resolveSetupCredentials({
    env: deps.env,
    isTTY: deps.isTTY,
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    ...(region === undefined ? {} : { region }),
    ...(deps.timeoutMs === undefined ? {} : { timeoutMs: deps.timeoutMs }),
  });
  if (!outcome.ok) {
    deps.stderr(`${outcome.failure.message}\n`);
    return ExitCode.USAGE;
  }
  const session = outcome.session;

  const sdk = {
    region: session.region,
    credentials: credentialsFor(session),
    ...(deps.loader === undefined ? {} : { loader: deps.loader }),
    ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
    ...(deps.now === undefined ? {} : { now: deps.now }),
  };
  const source = observeSourceReads(setupAws(sdk));
  const aws = source.aws;
  let identity: z.infer<typeof CallerIdentity>;
  try {
    identity = await aws.call("sts", "GetCallerIdentity", {}, CallerIdentity);
  } catch (e) {
    const verdict = classifyExpiry(e);
    if (verdict === "expired") {
      if (parsed.planSha !== undefined && (parsed.command === "go" || parsed.command === "walk")) {
        const mfa = goSessionStage(deps.env[GO_RUN_ENV])?.deadlineMs != null;
        const journal = readGoJournal(deps, journalDirOf(parsed, deps.env));
        const deadlines = goRecordedDeadlines(journal.ok ? journal.lines : [], parsed.planSha, now());
        const stop = goSessionStop(goLine(parsed.planSha, parsed), mfa, setupColumns(deps), undefined, deadlines);
        deps.stderr(`${stop.lines.join("\n")}\n`);
        return stop.exit;
      }
      return writeStop(deps.stderr, {
        code: raiseSetupRefusal("SESSION_EXPIRED", "PREFLIGHT"),
        cause: "The AWS session expired before it could identify the caller. Nothing was changed.",
        detail: [`To continue, ${refreshCommand(session.profile)}.`],
        next: shortCommand("help", helpCommandOf(argv)),
      });
    }
    if (approvedReceipt !== null) {
      deps.stderr(
        formatSetupRefusal(
          "GO_EXECUTION_IDENTITY_UNREAD",
          "APPROVED",
          `AWS did not confirm the executing identity. Setup retries transient identity reads up to ${AWS_RETRY.maxAttempts} attempts within a ${AWS_RETRY.budgetMs / 1000}-second retry window. Nothing was changed by this attempt. Resume the approved plan with:\n${goLine(approvedReceipt.sha, parsed)}`,
          { newline: true },
        ),
      );
      return ExitCode.FAILED;
    }
    if (verdict === "denied") {
      deps.stderr(
        "Your session may not `sts:GetCallerIdentity`, which every AWS caller may do by default. That usually means " +
          "an SCP or a session policy is denying it. Nothing has been read and nothing has been changed.\n",
      );
      return ExitCode.USAGE;
    }
    // The error's own closed code (AwsCallError keeps only a name-shaped one) says which "other" it was.
    const code = verdict === "other" && e instanceof AwsCallError ? `: ${e.code}` : "";
    deps.stderr(`Warden could not reach AWS to ask who you are (${verdict}${code}). Nothing has been changed.\n`);
    return ExitCode.FAILED;
  }
  if (parsed.recoverWindow && parsed.command === "recover") {
    try {
      const admin = runtimeAwsCaller({
        ...sdk,
        // The change set shows whether a request recorded before the process stopped was ever executed.
        allow: [...RECOVER_WINDOW_ACTIONS, ["cloudformation", "DescribeChangeSet"]],
      });
      const base = await readStack(admin, STACK_NAMES.base, session.region, { conclusive: true });
      const install = base?.parameters.InstallId;
      if (!base || !install || !/^[a-z2-7]{8}$/.test(install))
        throw new Error("The base install identity is unreadable.");
      // Wardensec-DeployV2 and its protocol-3 journal on a fresh serial install, Wardensec-Deploy on a legacy one.
      const { raw, journal } = await windowCommandDoor({
        aws: admin,
        account: identity.Account,
        partition: partitionOf(identity.Arn),
        region: session.region,
        base,
        ...(deps.now ? { now: deps.now } : {}),
        ...(deps.sleep ? { sleep: deps.sleep } : {}),
      });
      const recovered = await recoverInstallerWindow(
        { ...raw, settling: (until) => deps.stdout(`${windowSettlingLines(until).join("\n")}\n`) },
        journal,
        identity.Arn,
        (lines) => {
          io.mkdir(dir);
          io.append(
            join(dir, "deploy-window-recovery.jsonl"),
            JSON.stringify({ account: identity.Account, install, lines }) + "\n",
          );
          deps.stdout(lines.join("\n") + "\n");
        },
        deps.isTTY && deps.prompt
          ? async (message) => {
              const prompt = deps.prompt?.();
              if (!prompt) return false;
              try {
                deps.stdout(message + "\n");
                return (
                  (await prompt.ask("Type ENDED to confirm the originating process has ended: ")).trim() === "ENDED"
                );
              } finally {
                prompt.close();
              }
            }
          : undefined,
        (lines) => deps.stdout(`${lines.join("\n")}\n`),
      );
      deps.stdout(recovered ? "Deploy window recovered.\n" : "No installer window to recover.\n");
      return ExitCode.OK;
    } catch (error) {
      deps.stderr(
        `Deploy window recovery stopped: ${error instanceof Error ? error.message : "unreadable evidence"}\n`,
      );
      return ExitCode.FAILED;
    }
  }
  if (windowCommand(parsed)) return windowStatusCommand(deps, parsed, sdk, identity, io, dir);
  const pending = join(dir, "founding-receipt.pending");
  if ((parsed.command === "receipt" || (parsed.command === "go" && deps.isTTY)) && io.exists(pending)) {
    const commitment = io.read(pending);
    if (!/^[0-9a-f]{64}$/.test(commitment)) return ExitCode.CONFIG_INVALID;
    const folded = await setupA17Reads({
      aws,
      readOnly: readOnlyAws(sdk),
      account: identity.Account,
      region: session.region,
      partition: partitionOf(identity.Arn),
    }).fold();
    if ("state" in folded && folded.state.genesis?.commitment === commitment) {
      const bytes = await readGenesisBytes(aws, folded.state.genesis.authority_bucket, identity.Account);
      if (
        bytes instanceof Uint8Array &&
        showFoundingReceipt(
          folded.state,
          commitment,
          bytes,
          deps.stdout,
          () => io.claim?.(join(dir, `founding-receipt-${commitment}.shown`), "") ?? true,
        )
      )
        io.remove?.(pending);
    }
  }
  if (parsed.command === "receipt") return ExitCode.OK;
  // Redeem while the one-time code is fresh. The launcher keeps the exchange under its lock.
  if (
    (parsed.command === "go" || parsed.command === "walk") &&
    approvalStage &&
    (!approvalStage.planning || parsed.planSha !== undefined)
  ) {
    const opened = ground(deps, parsed, session, identity.Arn, identity.Account, source);
    if (!opened.ok) return opened.code;
    const approved = opened.ground.journal
      .lines()
      .some((line) => wholeApproval(line) && line.plan_sha256 === parsed.planSha);
    if (!approvalStage.planning || approved)
      return runGoCommand(deps, opened.ground, parsed, undefined, approvedReceipt);
  }

  if (parsed.deploymentOrigin !== undefined && parsed.license !== undefined) {
    io.mkdir(dir);
    const code = await redeemDeployment([parsed.deploymentOrigin, join(dir, DEPLOYMENT_LICENCE_FILE)], {
      stdin: createReadStream(parsed.license),
      dataDir: dir,
      legacyDataDir: "/license",
      stdout: deps.stdout,
      stderr: deps.stderr,
      now,
    });
    if (code !== ExitCode.OK) return code;
    parsed.license = join(dir, DEPLOYMENT_LICENCE_FILE);
    if (parsed.placementOnly === true) return ExitCode.OK;
  }

  const stopForPrerequisites = () =>
    stopForDeniedSourceReads(deps, parsed, source.reads(), session, identity.Arn, true);
  const checkPeopleRoles = async (
    answers: Pick<Answers, "operatorRoles" | "operatorPermissionSets" | "policyCheckRepository">,
  ) => {
    if (
      !isIamUser(identity.Arn) ||
      (parsed.command !== "walk" &&
        parsed.command !== "go" &&
        !((parsed.command === "show" || parsed.command === "do") && parsed.act === ACT.bootstrap))
    )
      return true;
    const roles = await resolveOperatorRoles(aws, answers, identity.Arn);
    const problem = iamUserPeopleRoleProblem(identity.Arn, roles);
    const planning = parsed.command === "go" && goSessionStage(deps.env[GO_RUN_ENV])?.planning === true;
    const entry = iamUserEntryRefusals({
      arn: identity.Arn,
      session,
      env: deps.env,
      peopleRoleProblem: problem,
      planning,
    });
    if (entry.length === 0) return true;
    deps.stderr(formatEntryRefusals(entry, parsed.command === "go" ? setupHint(deps, "go", parsed) : undefined));
    return false;
  };
  const configuredRoles = hostingStop?.answers ?? (saved?.ok ? saved.answers : undefined);
  if (configuredRoles && !(await checkPeopleRoles(configuredRoles))) {
    return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
  }

  const check = async (scope: WatchScope) => {
    const placement = await setupHubPlacement(aws, identity.Account, scope);
    if (!placement.ok) deps.stderr(`${placement.lines.join("\n")}\n`);
    return placement;
  };
  let goPlacement: GoPlacement = { lines: [] };
  let firstPlan = false;
  const showScope = (scope: WatchScope, placement: Extract<SetupPlacement, { ok: true }>) => {
    const lines = [`Watch scope: ${WATCH_SCOPE_CHOICES[scope]}.`, ...placement.lines, ""];
    if (parsed.command === "go" || firstPlan) {
      goPlacement = {
        lines: placement.lines,
        ...(placement.management === undefined ? {} : { management: placement.management }),
      };
    } else deps.stdout(lines.join("\n"));
  };
  const reconcileScope = async (orgId: string) => {
    const mismatch = await resumeScopeRefusal(aws, orgId);
    if (mismatch !== null) deps.stderr(`${mismatch}\n`);
    return mismatch === null;
  };
  let forwardingOrgId = "";
  if (hostingStop !== null) {
    const scope = hostingStop.answers.watchScope;
    const placement = await check(scope);
    if (!placement.ok) return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    if (!(await reconcileScope(placement.orgId))) return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    forwardingOrgId = placement.orgId;
    showScope(scope, placement);
  }
  let checked: CheckedAnswers | undefined;
  if (saved !== undefined) {
    const asked = saved.ok ? null : await askSetupAnswers(deps, parsed, saved, aws, session.region, check);
    const ready = saved.ok ? { answers: saved.answers, placement: await check(saved.answers.watchScope) } : asked;
    if (ready === null || !ready.placement.ok) {
      if (ready === null && parsed.placementOnly === true) deps.stderr(`${DEPLOYMENT_ANSWERS_NEXT}\n`);
      return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    }
    const { answers, placement } = ready;
    if (!configuredRoles && !(await checkPeopleRoles(answers)))
      return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    if (answers.region !== session.region) {
      deps.stderr(
        `Your answers say this install is in ${answers.region} and this session is in ${session.region}. Warden will not act in one region and describe another. Set AWS_REGION=${answers.region} and repeat the same command. Nothing was changed.\n`,
      );
      return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    }
    if (
      (parsed.command === "walk" || parsed.command === "go" || parsed.act === ACT.bootstrap) &&
      !(await reconcileScope(placement.orgId))
    ) {
      return stopForPrerequisites() ?? ExitCode.CONFIG_INVALID;
    }
    if (asked?.ecs !== undefined) {
      writeAnswers(dir, asked.ecs, io);
      io.write(hostingPath(dir), `${JSON.stringify({ v: 1, hosting: "ecs" })}\n`);
      noticeOperatorSets(deps, parsed, asked.ecs, identity.Arn);
    } else if (asked !== null) {
      writeAnswers(dir, answers, io);
      noticeOperatorSets(deps, parsed, answers, identity.Arn);
    }
    if (
      asked !== null &&
      license !== null &&
      parsed.license !== undefined &&
      !deploymentSetup(parsed) &&
      (parsed.command === "walk" || parsed.command === "go" || parsed.fromWalk)
    ) {
      try {
        recordSavedLicensePath(io, dir, parsed.license, now());
      } catch {
        // A journal that cannot remember the path leaves this command's explicit `--license` to carry itself.
      }
    }
    if (parsed.placementOnly === true) return ExitCode.OK;
    firstPlan =
      parsed.command === "walk" &&
      wordsAtTerminal(deps) &&
      (asked?.ecs !== undefined || goSessionStage(deps.env[GO_RUN_ENV])?.planning === true);
    const { orgId, identityOrgId } = placement;
    checked = { answers, hosting: asked?.hosting ?? hosting, orgId, identityOrgId };
    showScope(answers.watchScope, placement);
    if (parsed.command === "walk") recordPlanningRelease(deps, io, dir);
  }
  const mismatch = licenseAccountLine(license ?? (await readLicense()), identity.Account);
  if (mismatch !== null) deps.stderr(`${mismatch}\n`);

  const checkEarlyPager = (answers: SetupAlertAnswers, step: string) =>
    observeEarlyRegionalPager({
      answers,
      at: { partition: partitionOf(identity.Arn), region: session.region, account: identity.Account },
      aws,
      release: releaseOf(deps, parsed),
      retryCommand: releaseCommand("setup", "show", ["--step", step], releaseOf(deps, parsed)),
      now: deps.now,
      sleep: deps.sleep,
      stderr: deps.stderr,
    });
  if (hostingStop !== null && parsed.act === ACT.stock) {
    try {
      const { dir, region } = hostingStop;
      const plan = await ecsStockPlan(aws, dir, identity.Account, region, identity.Arn);
      if (!plan.ok) {
        deps.stderr(`ECS A03 stopped: ${plan.detail}\n`);
        return ExitCode.CONFIG_INVALID;
      }
      deps.stdout(`${plan.lines.join("\n")}\nPlan SHA-256 ${plan.sha}\n`);
      if (parsed.command === "show") {
        deps.stdout(`${performedDoLine("A03", plan.sha, releaseOf(deps, parsed))}\n`);
        return ExitCode.OK;
      }
      const approval = checkApprovalFlags({ id: ACT.stock, title: "Load the signed release" }, plan.sha, parsed);
      if (!approval.approved) {
        deps.stderr(`${approval.lines.join("\n")}\n`);
        return approval.exitCode ?? ExitCode.USAGE;
      }
      const pagerLines = await checkEarlyPager(hostingStop.answers, "A03");
      if (pagerLines === null) return ExitCode.CONFIG_INVALID;
      const result = await walkA03({
        aws,
        dir,
        account: identity.Account,
        bucket: plan.bucket,
        installId: plan.installId,
        stored: plan.stored,
        verifyStock: true,
        ask: async () => "A03",
        say: (lines) => deps.stdout(`${lines.join("\n")}\n`),
      });
      if (!result?.ok) return ExitCode.FAILED;
      deps.stdout("Release and image stock verified.\n");
      if (pagerLines.length > 0) deps.stdout(`${pagerLines.join("\n")}\n`);
      return ExitCode.OK;
    } catch (error) {
      if (!(error instanceof AwsCallError)) throw error;
      deps.stderr(
        `ECS A03 stopped: ${error.service}:${error.action} answered ${error.code}. Rerun setup show --step A03 to inspect the current installation.\n`,
      );
      return ExitCode.FAILED;
    }
  }
  if (hostingStop !== null) {
    if (
      !/^[0-9]{12}$/.test(identity.Account) ||
      !new RegExp(`^arn:aws:(iam|sts)::${identity.Account}:(user|assumed-role)/`).test(identity.Arn)
    ) {
      deps.stderr(
        "ECS A02 requires an IAM user or assumed role in the commercial AWS partition. Nothing was changed.\n",
      );
      return ExitCode.CONFIG_INVALID;
    }
    const port =
      deps.bootstrap?.({
        region: session.region,
        account: identity.Account,
        partition: "aws",
        journalDir: journalDirOf(parsed, deps.env),
        credentials: credentialsFor(session),
      }) ?? null;
    if (
      port === null ||
      port.region !== session.region ||
      port.release.verified.release_sha256 !== hostingStop.dir.release.verified.release_sha256
    ) {
      deps.stderr("ECS A02 could not open the administrator bootstrap port for this Region and release.\n");
      return ExitCode.CONFIG_INVALID;
    }
    const screen = preflightScreen(
      await readPreflight(aws, {
        region: session.region,
        cluster: "",
        ...(hostingStop.answers.zone ? { zone: hostingStop.answers.zone } : {}),
        hosting: "ecs",
        peopleRoles: hostingStop.answers,
        additionalStacks: [STACK_NAMES.gate],
        creationReceipts: () => bootstrapCreationReceipts(dir) ?? null,
      }),
    );
    // The named step remains the diagnostic and recovery entry. Its own exact receipt checks still govern A02.
    for (const row of screen.rows) {
      if (row.id !== "REVIEW_IN_PROGRESS") continue;
      deps.stdout(`${row.sentence}\n`);
      if (row.command !== undefined) deps.stdout(`${row.command}\n`);
    }
    const say = (lines: readonly string[]) => deps.stdout(`${lines.join("\n")}\n`);
    const prompt = parsed.command === "walk" && deps.isTTY ? deps.prompt?.() : undefined;
    const ecs = {
      port,
      read: aws,
      answers: hostingStop.answers,
      forwardingOrgId,
      account: identity.Account,
      callerArn: identity.Arn,
      ...(session.auth === undefined ? {} : { sessionAuth: session.auth }),
    };
    try {
      const ready = await ecsA02Ready(ecs);
      if (!ready.ok) {
        deps.stderr(`${ready.lines.join("\n")}\n`);
        return ExitCode.CONFIG_INVALID;
      }
      say(ready.lines);
      const line = performedDoLine(ACT.bootstrap, ready.sha, releaseOf(deps, parsed));
      if (parsed.command === "show" || (parsed.command === "walk" && prompt === undefined)) {
        say(["", `Plan SHA-256 ${ready.sha}`, line]);
        return ExitCode.OK;
      }
      let ask: (question: string) => Promise<string>;
      if (parsed.command === "do") {
        const approval = checkApprovalFlags({ id: ACT.bootstrap, title: "Bootstrap" }, ready.sha, parsed);
        if (!approval.approved) {
          deps.stderr(`${approval.lines.join("\n")}\n`);
          return approval.exitCode ?? ExitCode.USAGE;
        }
        ask = () => Promise.resolve(ACT.bootstrap);
      } else if (prompt !== undefined) ask = (question) => prompt.ask(question);
      else return ExitCode.FAILED;
      const out = await runEcsA02(ecs, ready, {
        dnsChanges: dnsChangeJournal(journalDirOf(parsed, deps.env)),
        ...bootstrapIdInput(journalDirOf(parsed, deps.env), deps.files),
        ask,
        say,
        drawBytes: deps.drawBytes ?? ((n) => new Uint8Array(randomBytes(n))),
        sleep: deps.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms))),
      });
      if (out.state === "done") {
        recordInstallerRelease(deps, journalDirOf(parsed, deps.env), port.release.verified.text.release, out);
        const pagerLines = await checkEarlyPager(hostingStop.answers, "A02");
        if (pagerLines === null) return ExitCode.CONFIG_INVALID;
        if (pagerLines.length > 0) say(pagerLines);
        say([releaseCommand("setup", "show", ["--step", "A03"], releaseOf(deps, parsed))]);
      }
      return out.state === "done" ? ExitCode.OK : ExitCode.FAILED;
    } catch (e) {
      if (!(e instanceof AwsCallError)) throw e;
      deps.stderr(
        `ECS A02 stopped. ${e.deniedAction ?? `${e.service}:${e.action}`} answered ${e.code}. Run ${releaseCommand("setup", "show", ["--step", "A02"], releaseOf(deps, parsed))} to read the current state.\n`,
      );
      return ExitCode.FAILED;
    } finally {
      prompt?.close();
    }
  }

  if (parsed.command === "answers") {
    const current = readAnswers(dir, io, releaseOf(deps, parsed), replacementZone(parsed));
    const existingRaw =
      parsed.hosting === "ecs" || (current.ok && current.replacingZone)
        ? held.raw
        : current.ok
          ? current.answers
          : undefined;
    if (
      !(await verifyAnswersDnsBeforeWrite(readOnlyAws(sdk), {
        sessionRegion: session.region,
        current: existingRaw,
        proposed: extractProposedDnsAnswers(parsed.answers, parsed.set),
        stderr: deps.stderr,
      }))
    )
      return ExitCode.CONFIG_INVALID;
    if (parsed.hosting === "ecs") {
      let ecsAnswersWritten = false;
      const savedEcs = hostingBoundary(deps, parsed, true, identity.Arn, () => {
        ecsAnswersWritten = true;
      });
      const exit = typeof savedEcs === "number" ? savedEcs : ExitCode.OK;
      if (exit === ExitCode.OK && ecsAnswersWritten) return await persistAnswersLicense(identity.Account);
      return exit;
    }
    // The scope the merged flags and --set entries give (a key given both ways with two values was refused already).
    const scope = WatchScope.safeParse(
      parsed.answers.watchScope ??
        parsed.set.filter(({ key }) => key === "watchScope").at(-1)?.value ??
        (current.ok ? current.answers.watchScope : undefined),
    );
    if (scope.success && scope.data === "organization") {
      const placement = await setupHubPlacement(aws, identity.Account, scope.data);
      if (!placement.ok) {
        deps.stderr(`${placement.lines.join("\n")}\n`);
        return ExitCode.CONFIG_INVALID;
      }
    }
    let eksAnswersWritten = false;
    const answered = answersCommand(deps, parsed, scope.success ? scope.data : undefined, true, identity.Arn, () => {
      eksAnswersWritten = true;
    });
    if (answered !== NEEDS_SESSION) {
      if (answered === ExitCode.OK && eksAnswersWritten) return await persistAnswersLicense(identity.Account);
      return answered;
    }
    const answers = await discoverSetupAnswers(deps, parsed, aws, session.region);
    if (answers === null) return ExitCode.CONFIG_INVALID;
    if (
      !(await verifyAnswersDnsBeforeWrite(readOnlyAws(sdk), {
        sessionRegion: session.region,
        current: existingRaw,
        proposed: answers.answers,
        stderr: deps.stderr,
      }))
    )
      return ExitCode.CONFIG_INVALID;
    if (answers.answers.watchScope === "organization" && (!scope.success || scope.data !== "organization")) {
      deps.stderr(
        "The Watch scope changed while setup was reading your answers. Run setup answers again. Nothing was written.\n",
      );
      return ExitCode.CONFIG_INVALID;
    }
    saveDiscoveredAnswers(deps, parsed, dir, io, answers, identity.Arn);
    return await persistAnswersLicense(identity.Account);
  }

  if (parsed.command === "uninstall")
    return uninstallSetupCommand(deps, aws, session.region, identity, parsed, session);

  if (parsed.command === "base-update") return baseUpdateSetupCommand(deps, aws, parsed, session, identity);

  if (parsed.command === "edge")
    return edgeSetupCommand(deps, parsed.edge, parsed.edgeDuringUpgrade === true, dir, aws, session, identity);

  // `setup reader`: the entry's config on this machine from base and hub outputs; writes nothing to AWS.
  if (parsed.command === "reader") {
    const r = await writeReaderConfig({
      readOnly: readOnlyAws(sdk),
      account: identity.Account,
      caller: printable(identity.Arn),
      region: session.region,
      dir: journalDirOf(parsed, deps.env),
      write: (path, text) =>
        (deps.writeBytes ?? ((f, b) => writeFileSync(f, b, { mode: 0o600 })))(path, Buffer.from(text, "utf8")),
      rename: deps.rename ?? ((from, to) => renameSync(from, to)),
    });
    if (r.lines.length > 0) (r.ok ? deps.stdout : deps.stderr)(`${r.lines.join("\n")}\n`);
    return r.ok ? ExitCode.OK : ExitCode.FAILED;
  }

  const records = (operation: Parameters<typeof installedRecords>[0]) =>
    installedRecords(operation, {
      aws,
      readOnly: readOnlyAws({
        region: session.region,
        credentials: credentialsFor(session),
        ...(deps.loader ? { loader: deps.loader } : {}),
      }),
      account: identity.Account,
      caller: identity.Arn,
      region: session.region,
      partition: partitionOf(identity.Arn),
      now,
      credentials: credentialsFor(session),
      ...(deps.loader ? { loader: deps.loader } : {}),
      ...(deps.awsTransport ? { transport: deps.awsTransport } : {}),
    });
  const ownSessionMfaHint = () => {
    if (session.auth === "iam-access-key" && isIamUser(identity.Arn)) deps.stderr(`${OWN_SESSION_MFA_HINT}\n`);
  };
  // From setup's own reads; writes nothing to AWS.
  if (parsed.command === "handoff") {
    const r = await handoffEntry({
      aws,
      ledger: async () => (await records("handoff")).authority().sources.hub,
      readOnly: readOnlyAws({ region: session.region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
      releaseDir: deps.releaseDir?.() ?? null,
      trust: deps.trustFiles ?? { read: () => null, list: () => [] },
      trustDir: "/trust",
      outDir: journalDirOf(parsed, deps.env),
      writeBytes: deps.writeBytes ?? ((path, bytes) => writeFileSync(path, bytes, { mode: 0o600 })),
    });
    (r.ok ? deps.stdout : deps.stderr)(`${r.lines.join("\n")}\n`);
    if (!r.ok) ownSessionMfaHint();
    return r.ok ? ExitCode.OK : ExitCode.FAILED;
  }

  // The org tree's one write, through its own door, on the typed confirm.
  if (orgTargets !== null && "adminDoor" in orgTargets) {
    const prompt = deps.isTTY ? deps.prompt?.() : undefined;
    try {
      const r = await adminDoor({
        aws: orgAws({ region: session.region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
        account: identity.Account,
        now,
        sleep: deps.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms))),
        nonce: () => randomBytes(4).toString("hex"),
        confirm: async (q) => (prompt === undefined ? false : (await prompt.ask(q)).trim() === "open"),
      });
      (r.ok ? deps.stdout : deps.stderr)(`${r.lines.join("\n")}\n`);
      return r.ok ? ExitCode.OK : ExitCode.FAILED;
    } finally {
      prompt?.close();
    }
  }

  // Read only, in the management account, through the org tree's read door.
  if (orgTargets !== null && !("error" in orgTargets)) {
    const r = await orgEntry({
      aws: orgReadAws({ region: session.region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
      arn: identity.Arn,
      account: identity.Account,
      hub: orgTargets.hub,
      ous: orgTargets.ous,
    });
    (r.ok ? deps.stdout : deps.stderr)(`${r.lines.join("\n")}\n`);
    return r.ok ? ExitCode.OK : ExitCode.FAILED;
  }

  if (parsed.command === "whoami") {
    const lines = whoamiSession({
      columns: setupColumns(deps),
      session,
      arn: identity.Arn,
      account: identity.Account,
      now: now(),
      callerVerified: true,
      env: deps.env,
    });
    const io = deps.files ?? nodeJournalIo();
    const answers = readWhoamiAnswers(journalDirOf(parsed, deps.env), io, releaseOf(deps, parsed));
    const { read } = answers;
    const upfront = iamUserEntryRefusals({
      arn: identity.Arn,
      session,
      env: deps.env,
      peopleRoleProblem: null,
      advisory: true,
    });
    if (upfront.length > 0) {
      const roles = await resolveOperatorRoles(aws, read.ok ? read.answers : {}, identity.Arn).catch(() => null);
      const status = roles?.ok ? (roles.roles === "create" ? "to be created" : "existing") : "unverified";
      lines.push(
        `Operator roles ${status}. ${upfront.map((r) => `${r.code} — ${printable(r.sentence, 512)}`).join(" ")}`,
      );
    }
    if (isIamUser(identity.Arn)) lines.push(ADMIN_MFA_PATH);
    const standing = await standingShellLines(aws, recordedBootstrapCreates(answers.dir));
    const summary = read.ok
      ? "Your answers are on file."
      : read.reason === "absent"
        ? "Nothing has been answered yet."
        : `Saved answers could not be read (${printable(read.message ?? "unread")}).`;
    lines.push([...standing, summary].join(" ").replace(/\s+/g, " "));
    const next = upfront.length
      ? "go"
      : read.ok
        ? "plan"
        : read.reason === "absent" && answers.hosting === "ecs"
          ? "go"
          : "answers";
    lines.push(setupHint(deps, next, parsed));
    deps.stdout(`${lines.join("\n")}\n`);
    return ExitCode.OK;
  }

  if (parsed.command === "walk" && !firstPlan) {
    deps.stdout(
      sessionCard({
        columns: setupColumns(deps),
        session,
        arn: identity.Arn,
        account: identity.Account,
        now: now(),
        env: deps.env,
      }),
    );
  }

  // No catalogue or answers: the edge stack names the pool and account.
  if (parsed.command === "door") {
    if (!parsed.reissue) {
      const state = await readDoor(aws);
      deps.stdout(`${doorLines(state).join("\n")}\n`);
      return state.kind === "unread" ? ExitCode.FAILED : ExitCode.OK;
    }
    if (parsed.address === undefined) {
      deps.stderr(`${DOOR_WORDS.usage}\n`);
      return ExitCode.USAGE;
    }
    const outcome = await reissueDoor(
      aws,
      parsed.address,
      async () => doorRoster(await (await records("snapshot")).snapshot(), now),
      parsed.resetUsed === true,
    );
    (outcome.ok ? deps.stdout : deps.stderr)(`${outcome.lines.join("\n")}\n`);
    if (!outcome.ok) ownSessionMfaHint();
    return outcome.ok ? ExitCode.OK : ExitCode.FAILED;
  }

  // The launcher's `own` trees, caller's session; no answers or catalogue.
  if (parsed.command === "alerts") {
    const confirmGate = deps.refreshGate?.({ region: session.region, account: identity.Account }) ?? null;
    return setupAlertsConfirm({
      links: { file: parsed.alertsUrlFile, deps },
      held: held.raw,
      inRegion: (region) => setupAws({ ...sdk, region }),
      at: { partition: partitionOf(identity.Arn), region: session.region, account: identity.Account },
      dir,
      io,
      now: () => new Date(now()),
      stdout: deps.stdout,
      stderr: deps.stderr,
      ...(confirmGate === null ? {} : { ring: () => confirmGate.port.reconcile() }),
      ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
    });
  }
  if (parsed.command === "defend" && parsed.defend?.verb === "readback") {
    const failedRead = (what: string) => {
      deps.stderr(
        `Defend deployment access could not be read. ${what} Check the selected profile, account and Region against the wardensec-hub stack and its InstallId.\n`,
      );
      return ExitCode.FAILED;
    };
    const hub = await readBootstrapStack(aws, STACK_NAMES.hub).catch(() => null);
    const id = hub?.parameters.InstallId;
    if (!id || !INSTALL_ID_PATTERN.test(id)) return failedRead("The hub stack did not return a valid install ID.");
    const invoke = deps.gateInvoke?.({ region: session.region, account: identity.Account });
    if (!invoke) return failedRead("The install service is unavailable.");
    const path = await discoverDeploymentPath(aws, readOnlyAws(sdk), {
      partition: partitionOf(identity.Arn),
      account: identity.Account,
      region: session.region,
    }).catch(() => null);
    if (!path) return failedRead("The deployment roles and boundary key could not be verified.");
    const current = await readDefendPreview(invoke, id, targetArns(path)).catch(() => null);
    if (!current) return failedRead("The install service did not confirm the deployment access preview.");
    deps.stdout(
      [
        "The account root user can always change Defend.",
        ...current.facts.deploy_assumers.map((role) => `Deployment role access: ${role.arn} (${role.unique_id})`),
        ...current.facts.path_targets.map((arn) => `Measured target: ${arn}`),
        ...current.facts.path_access,
        `Deployment facts (hash): ${current.sha256}`,
        "",
      ].join("\n"),
    );
    return ExitCode.OK;
  }
  if (parsed.command === "footprint" || (parsed.command === "defend" && parsed.defend?.verb !== "on")) {
    if (parsed.command === "footprint") {
      if (parsed.footprint === "after_uninstall")
        return setupAfterUninstall({
          account: identity.Account,
          caller: identity.Arn,
          region: session.region,
          partition: partitionOf(identity.Arn),
          credentials: credentialsFor(session),
          now,
          journalDir: journalDirOf(parsed, deps.env),
          administratorGroups: administratorGroupsOf(
            deps,
            journalDirOf(parsed, deps.env),
            identity,
            session,
            releaseOf(deps, parsed),
          ),
          stdout: deps.stdout,
          stderr: deps.stderr,
          ...(deps.stdoutIsTTY === true ? { columns: setupColumns(deps) } : {}),
          ...(deps.loader === undefined ? {} : { loader: deps.loader }),
          ...(deps.awsTransport === undefined ? {} : { transport: deps.awsTransport }),
        });
      const planning = parsed.footprint === "uninstall_plan";
      const textInventory = parsed.footprint === undefined || parsed.footprint === "table";
      let egressCidr: string | undefined;
      if (parsed.hosting === "ecs" && textInventory) egressCidr = await liveEcsEgressCidr(aws).catch(() => undefined);
      let reader: ReturnType<typeof records> | undefined;
      const open = () => (reader ??= records(planning ? "plan" : "inventory"));
      return setupFootprint({
        read: async () => {
          const inventory = await (await open()).inventory();
          return inventory === null || egressCidr === undefined
            ? inventory
            : { ...inventory, ecs_egress_cidr: egressCidr };
        },
        caller: identity.Arn,
        uninstallPlan: async (inv) => (await open()).plan(inv),
        view: parsed.footprint ?? "table",
        columns: setupColumns(deps),
        stdout: deps.stdout,
        stderr: deps.stderr,
      });
    }
    const d = parsed.defend;
    if (d?.verb === "undo" && d.print && d.act12 !== undefined) {
      const exit = await setupDefendUndo({
        records: () => records("undo"),
        act12: d.act12,
        stdout: deps.stdout,
        stderr: deps.stderr,
      });
      if (exit !== ExitCode.OK) ownSessionMfaHint();
      return exit;
    }
    if (d?.verb === "confirm" && d.token !== undefined) {
      const confirmGate = deps.refreshGate?.({ region: session.region, account: identity.Account }) ?? null;
      return setupDefendConfirm({
        aws,
        at: { partition: partitionOf(identity.Arn), region: session.region, account: identity.Account },
        token: d.token,
        dir: journalDirOf(parsed, deps.env),
        io: deps.files ?? nodeJournalIo(),
        now: () => new Date(deps.now?.() ?? Date.now()),
        stdout: deps.stdout,
        stderr: deps.stderr,
        ...(confirmGate === null ? {} : { ring: () => confirmGate.port.reconcile() }),
        ...(deps.sleep === undefined ? {} : { sleep: deps.sleep }),
      });
    }
    deps.stderr(
      `warden setup defend takes: warden defend on [--full], warden defend readback, ${DEFEND_UNDO_COMMAND}, or ${DEFEND_CONFIRM_COMMAND}.\n`,
    );
    return ExitCode.USAGE;
  }

  if (parsed.command === "embers") return embersCommand(deps, session.region);

  // The gate's reconcile, then the console-health rollback.
  if (parsed.command === "refresh") return runRefreshCommand(deps, parsed, session.region, identity.Account);

  // The gate plans and applies.
  if (parsed.command === "upgrade" || parsed.command === "rollback") {
    if (license?.boot.kind === "checked" && mismatch === null && entitlementsOf(license.boot.status).defend) {
      const base = await describeOneStack(aws, STACK_NAMES.base, true).catch(() => null);
      if (base?.Parameters?.some((p) => p.ParameterKey === "DefendProduct" && p.ParameterValue === "watch")) {
        const scope = upgradeScope(base.Parameters);
        const next =
          scope === true
            ? "For an organization-scoped install, use the Defend licence during a new setup. Coordinate removal and management-account cleanup with your AWS Organizations administrator."
            : "Add the licence in the console under Settings › License." +
              (scope === false
                ? ` Run \`${latestBaseUpdateCommand()}\` to prepare the confirmation key before signing activation.`
                : "");
        deps.stderr(
          `This licence includes Defend and this installation was set up for Watch. --license only checks the file. ${next}\n`,
        );
      }
    }
    return moveCommand(deps, parsed, identity, session);
  }

  const g = ground(deps, parsed, session, identity.Arn, identity.Account, source, checked);
  if (!g.ok) return g.code;
  if (parsed.command === "walk" || parsed.command === "go" || parsed.command === "do" || parsed.defend?.verb === "on") {
    const scope = { region: session.region, account: identity.Account, partition: partitionOf(identity.Arn) };
    const bootstrap =
      deps.bootstrap?.({
        ...scope,
        journalDir: g.ground.journalDir,
        credentials: credentialsFor(session),
      }) ?? null;
    if (parsed.command === "go" && bootstrap !== null) {
      try {
        if (
          await recoverBootstrapWindow(
            bootstrap.window,
            bootstrap.aws,
            scope,
            session.expiresAt?.getTime() ?? Infinity,
            aws,
          )
        )
          deps.stdout("Recovered and verified the previous setup deploy window.\n");
      } catch (error) {
        if (error instanceof SetupWindowSessionEnded || classifyExpiry(error) === "expired") {
          const cause = error instanceof SetupWindowSessionEnded ? error.message : undefined;
          const stop = goSessionStop(
            goLine(parsed.planSha, parsed),
            session.auth === "launcher-mfa",
            setupColumns(deps),
            cause,
            goRecordedDeadlines(g.ground.journal.lines(), parsed.planSha, now()),
          );
          deps.stderr(`${stop.lines.join("\n")}\n`);
          return stop.exit;
        }
        const blocked = await a02PendingClosure(bootstrap);
        const proof =
          error instanceof WindowDiagnostic ? error.message : "the role or IAM audit evidence could not be read";
        deps.stderr(`Setup could not recover the prior deploy window: ${proof}.\n${blocked?.join("\n") ?? ""}\n`);
        return ExitCode.FAILED;
      }
    }
    const blocked = await a02PendingClosure(bootstrap);
    if (blocked !== null) {
      deps.stderr(`${blocked.join("\n")}\n`);
      return ExitCode.FAILED;
    }
  }
  g.ground.release = await readReleaseAt(aws, g.ground.catalogue.release, session.region, identity.Account);
  if (parsed.command === "defend" && parsed.defend?.verb === "on") {
    return runDefendOn(deps, g.ground, parsed.full === true);
  }

  if (["walk", "go", "plan", "show", "do"].includes(parsed.command)) {
    const alpha2 = await alpha2Stop(aws, aws, releaseAtOf(g.ground));
    if (alpha2 !== null) {
      const refusal = stopForPrerequisites();
      if (refusal !== null) return refusal;
      deps.stderr(`${alpha2}\n`);
      return ExitCode.FAILED;
    }
    // The install walk can otherwise stock A03 and then send keepers to Releases on an already-founded hub: a newer
    // release reaches a founded install through `warden upgrade`, which moves the installation service with it.
    const targetRelease = deps.releaseDir?.()?.release.verified;
    if (targetRelease !== undefined) {
      let gate: Awaited<ReturnType<typeof readStack>>;
      let hub: Awaited<ReturnType<typeof readStack>>;
      try {
        gate = await readStack(aws, STACK_NAMES.gate);
        hub = gate === null ? null : await readStack(aws, STACK_NAMES.hub);
      } catch (e) {
        const refusal = stopForPrerequisites();
        if (refusal !== null) return refusal;
        deps.stderr(`${installUnread(e)}\n`);
        return ExitCode.FAILED;
      }
      const targetZip = targetRelease.text.files.find((line) => line.name === "wardensec-gate.zip")?.sha256;
      if (
        gate !== null &&
        /^[0-9a-f]{64}$/.test(hub?.parameters.ReleaseSha256 ?? "") &&
        hub?.parameters.ReleaseSha256 !== targetRelease.release_sha256 &&
        (targetZip === undefined ||
          gate.parameters.GateZipKey !== "stock" ||
          gate.parameters.GateZipSha256 !== targetZip) &&
        (await genesisLanded(g.ground)) !== false
      ) {
        deps.stderr(
          `This install is past its first signature and runs another release's installation service. Move it to ${printable(targetRelease.text.release, 64)} with \`${releaseCommand("upgrade", undefined, [], targetRelease.text.release)}\`. Nothing was changed.\n`,
        );
        return ExitCode.FAILED;
      }
    }
  }

  switch (parsed.command) {
    case "eks-access-remove":
    case "eks-access": {
      if (g.ground.hosting === "ecs") return administratorReaderAccess(deps, g.ground, parsed);
      if (parsed.command === "eks-access" && parsed.to !== undefined) {
        return (await reviewedUpgradeAccess(deps, parsed, identity, session)) ? ExitCode.OK : ExitCode.CONFIG_INVALID;
      }
      if (parsed.command === "eks-access") {
        const defend = await addDefendAccess(deps, g.ground, parsed.planSha);
        if (defend !== null) return defend;
        const release = deps.releaseDir?.()?.release.verified;
        if (release && hasStockedChart(release)) {
          if (!releaseOffersEks(deps.releaseDir?.()?.release)) {
            deps.stderr(`${EMBEDDING_HOLD} Nothing was submitted.\n`);
            return ExitCode.CONFIG_INVALID;
          }
          const result = await administratorNetworkStep(deps, g.ground, parsed.planSha);
          if (result !== null) return result;
          // Only go makes the first access manifest: it renders the grant for the load balancer controller it
          // observes, and a manifest saved here without that grant would stop every later go.
          if (parsed.planSha === undefined && savedEksAccess(g.ground.journalDir, deps.files) === null) {
            networkVerified(deps, g.ground.journalDir);
            return ExitCode.OK;
          }
        }
      }
      if (parsed.command === "eks-access-remove") {
        const network = await removeEmbeddedNetwork(deps, g.ground.journalDir, identity, session, parsed.planSha);
        if (network !== null) return network;
        const review = reviewedAccess(g.ground.journalDir, deps.files);
        const manifest = review?.manifest;
        const cluster = g.ground.hosting === "eks" ? await clusterOf(g.ground) : null;
        if (!review || !manifest || cluster === null) {
          deps.stderr("The original access manifest or cluster identity could not be verified.\n");
          return ExitCode.CONFIG_INVALID;
        }
        const digest = eksAccessSha256(manifest);
        const admin = deps.eksAccessRemoval?.(cluster);
        const node = savedNodeEntry(deps, g.ground.journalDir, digest);
        if (admin === undefined || (node && node.clusterArn !== cluster.arn)) {
          deps.stderr("Cluster access removal is unavailable for this cluster or recorded node entry.\n");
          return ExitCode.CONFIG_INVALID;
        }
        const expectedSha = node?.sha256 ?? digest;
        if (parsed.planSha !== expectedSha) {
          deps.stderr(
            `${node ? `${node.line}\n` : ""}${administratorRemovalLine(expectedSha, releaseOf(deps, parsed))}\n`,
          );
          return ExitCode.CONFIG_INVALID;
        }
        const reads = readOnlyAws({
          region: session.region,
          credentials: credentialsFor(session),
          ...(deps.loader === undefined ? {} : { loader: deps.loader }),
        });
        for (const name of [STACK_NAMES.hub, STACK_NAMES.gate, STACK_NAMES.base, STACK_NAMES.cluster]) {
          if (await readStack(reads, name, session.region, { conclusive: true })) {
            deps.stderr("Finish warden uninstall before removing cluster access objects.\n");
            return ExitCode.CONFIG_INVALID;
          }
        }
        const receipts = review.receipts(cluster.arn);
        try {
          if (node) deps.stdout(node.line + "\n");
          const removed = await removeEksAccess(manifest, digest, receipts, admin);
          if (node) {
            const result = await removeNodeEntry(
              node,
              removalNodeClient(deps, session),
              async () => {
                try {
                  await reads.call("iam", "GetRole", { RoleName: "wardensec-node" }, z.object({ Role: z.object({}) }));
                  return false;
                } catch (error) {
                  if (isIamEntityAbsent(error)) return true;
                  throw error;
                }
              },
              () => deps.sleep?.(1000) ?? new Promise<void>((resolve) => setTimeout(resolve, 1000)),
            ).catch(() => {
              throw new NamespaceCleanupStopped(
                `Could not verify removal of ${node.entryArn}. Check that the node role is gone and the original access entry has not been replaced. Rerun the same cleanup command.`,
              );
            });
            deps.stdout(`Verified ${node.principal} access entry ${result}.\n`);
          }
          deps.stdout(`Verified removal of ${removed.length} objects: ${removed.join(", ")}.\n`);
        } catch (error) {
          if (!(error instanceof NamespaceCleanupStopped)) throw error;
          deps.stderr(error.message + "\n");
          return ExitCode.CONFIG_INVALID;
        }
        return ExitCode.OK;
      }
      const access = await eksAccessOf(deps, g.ground);
      if (access === null) {
        deps.stderr("The cluster access manifest could not be made from this release and cluster.\n");
        return ExitCode.FAILED;
      }
      if (parsed.planSha !== undefined) {
        const admin = deps.eksAccessAdmin?.(access.cluster);
        if (admin === undefined) return ExitCode.CONFIG_INVALID;
        const receipts = accessReceipts(g.ground.journalDir, access.cluster.arn, access.sha256, deps.files);
        if (!receipts.offered()) {
          deps.stderr(`Read the setup plan with ${setupHint(deps, "go")} before creating cluster access objects.\n`);
          return ExitCode.CONFIG_INVALID;
        }
        const install = keptInstallId(g.ground.journalDir, deps.files);
        if (!install || !(await freshAccessBucketAvailable(deps, g.ground, install))) return ExitCode.CONFIG_INVALID;
        const previous = previousAccessReview(g.ground.journalDir, access.cluster.arn, access.sha256, deps.files);
        const problem = await createEksAccess(access.manifest, parsed.planSha, receipts, admin, previous);
        if (problem !== null) {
          deps.stderr(`${problem}\n`);
          return ExitCode.CONFIG_INVALID;
        }
        deps.stdout(
          `Reviewed access objects verified. At removal, warden uninstall prints the exact cluster cleanup commands.\nIf you used a different profile for cluster access, return to the installer's original command. Otherwise continue with:\n  ${goLine(undefined, parsed)}\n`,
        );
        return ExitCode.OK;
      }
      if (!accessReceipts(g.ground.journalDir, access.cluster.arn, access.sha256, deps.files).offered()) {
        // The manifest can be applied only after go offers it, and go prints the apply command then.
        deps.stdout(
          `Cluster access manifest saved to ${access.path} (sha256 ${access.sha256}).\nRun ${setupHint(deps, "go")} to review the cluster access plan.\n`,
        );
        return ExitCode.OK;
      }
      deps.stdout(
        `${[
          `Cluster access manifest saved to ${access.path} (sha256 ${access.sha256}).`,
          `Have a cluster administrator use their EKS session for ${printable(g.ground.answers.cluster)}, review it and apply it:`,
          `  ${eksAccessCommand(access.sha256, releaseOf(deps, parsed))}`,
          `Then run ${setupHint(deps, "go")}.`,
        ].join("\n")}\n`,
      );
      return ExitCode.OK;
    }
    case "plan": {
      const { walk, unavailable } = await walkNow(deps, g.ground);
      const marker = await closeDue(deps, g.ground, walk);
      const due = marker ? closeDueLines(g.ground.hosting, releaseOf(deps), setupBootstrapState(marker, now())) : [];
      const subnetProblem = walk.cursor === ACT.defend ? await defendHostingProblem(g.ground) : null;
      const columns = setupColumns(deps);
      const lines =
        subnetProblem === null
          ? planLines(walk, g.ground.catalogue, unavailable, due, { columns })
          : planLines({ ...walk, cursor: null }, g.ground.catalogue, unavailable, [...due, subnetProblem], { columns });
      deps.stdout(
        `${sessionCard({ columns: setupColumns(deps), session, arn: identity.Arn, account: identity.Account, now: now(), env: deps.env })}${wrapLines(lines, setupColumns(deps)).join("\n")}\n`,
      );
      return ExitCode.OK;
    }
    case "show":
      return showAct(deps, g.ground, parsed);
    case "do":
      return doStandaloneAct(deps, g.ground, parsed);
    case "skip":
      return skipAct(deps, g.ground, parsed, false);
    case "unskip":
      return skipAct(deps, g.ground, parsed, true);
    case "walk":
    case "go": {
      if (parsed.command === "walk" && !firstPlan) return runWalk(deps, g.ground, parsed);
      const code = await runGoCommand(deps, g.ground, parsed, goPlacement);
      // Some planning failures return before a complete plan can be built.
      return code === ExitCode.CONFIG_INVALID &&
        !g.ground.sourceDenialReported &&
        goSessionStage(deps.env[GO_RUN_ENV])?.planning
        ? (stopForPrerequisites() ?? code)
        : code;
    }
    default:
      deps.stderr(SETUP_USAGE);
      return ExitCode.USAGE;
  }
}

async function offerFreshIndex(
  aws: SetupAws,
  dir: ReleaseDirPort,
  bucket: string,
  account: string,
): Promise<string | null> {
  const index = dir.bytes.indexes.at(-1);
  if (index === undefined) return "The verified installer directory carries no signed index.";
  const found = await readStoredIndex(aws, bucket, account);
  if (!found.ok) return found.unread;
  if (found.stored !== null && index.serial <= found.stored.serial) {
    return index.serial === found.stored.serial &&
      found.stored.sha256 !== null &&
      createHash("sha256").update(index.bytes).digest("hex") !== found.stored.sha256
      ? "The verified local index conflicts with the index already stored by the install service."
      : null;
  }
  const gap = a03Gap(dir, found.stored);
  if (gap !== null) return gap;
  try {
    await stockIndexOffer(
      { aws, bucket, account },
      { ...a03Indexes(dir, found.stored?.serial ?? null), releaseJson: dir.bytes.json },
    );
    return null;
  } catch {
    return "The signed release index could not be offered to the installation service.";
  }
}

async function offerMountedIndex(deps: SetupDeps, region: string, account: string): Promise<string | null> {
  const dir = deps.releaseDir?.();
  if (dir == null || !usesInstallImage(dir.release.verified.text)) return null;
  const aws = setupAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) });
  const at = await readReleaseAt(aws, dir.release.verified.text.release, region, account);
  return "unread" in at ? at.unread : offerFreshIndex(aws, dir, at.bucket, account);
}

/**
 * The first install-image release can be stocked by the new launcher while the old gate is still live.
 * The current gate plans against the effectively adopted release. Its own code moves after the hub verifies.
 */
export async function moveInstallImageGate(
  aws: SetupAws,
  reads: ReadOnlyAws,
  verifyLive: (sha: string, hosting: string) => Promise<AdoptionProof>,
  dir: ReleaseDirPort,
  at: ReleaseLocation & { installId: string },
  gate: UpgradeGate,
  io: MoveIo,
  planOnly: boolean,
  pinInstaller: () => void,
  protectedRelease?: ProtectedUpgrade,
): Promise<number> {
  const release = dir.release.verified;
  const stop = (line: string) => {
    io.out([line]);
    return ExitCode.FAILED;
  };
  const { owner: account } = at;
  const version = release.text.release;
  const upgradeCmd = releaseCommand("upgrade", undefined, [], version);
  const readGateStack = async () => {
    const { stack, timedOut, failure } = await waitForUpgradeStack(
      () => readStack(reads, STACK_NAMES.gate),
      STACK_NAMES.gate,
      io,
      upgradeCmd,
    );
    return {
      timedOut,
      failure,
      stack:
        stack !== null &&
        stack.name === STACK_NAMES.gate &&
        settledTransitionStack(stack.status) &&
        stack.parameters.InstallId === at.installId &&
        stack.parameters.ReleaseBucket === at.bucket
          ? stack
          : null,
    };
  };
  const zip = release.text.files.find((f) => f.name === "wardensec-gate.zip");
  const template = release.text.files.find((f) => f.name === "wardensec-gate.yaml");
  const hubTemplate = release.text.files.find((f) => f.name === "wardensec-hub.yaml");
  const hubCanon = release.text.canon.find((f) => f.name === "wardensec-hub.yaml");
  const unreadGate = formatSetupRefusal(
    "GATE_OP_UNAVAILABLE",
    "APPROVED",
    "The installation service stack or release inputs are unavailable. Check wardensec-gate in CloudFormation and verify the selected release in Install › Version.",
  );
  // Every move below is checked by reading the install service's live aliases as this installer. A base older than
  // this release may not grant that read: the administrator's base update does, and it comes before any write or
  // signature here, so nothing waits on a step that cannot finish.
  const aliasStop = (proof: AdoptionProof, which: string): number => stop(aliasStopLine(proof, which, version));
  let management: Parameters<ProtectedUpgrade["present"]>[0];
  const current = await readGateStack();
  if (current.failure !== null) return stop(formatGateWaitStop(current.failure));
  const liveZip = current.stack?.parameters.GateZipSha256;
  const liveHosting = current.stack?.parameters.Hosting;
  if (liveZip !== undefined && /^[0-9a-f]{64}$/.test(liveZip) && (liveHosting === "eks" || liveHosting === "ecs")) {
    const probed = await observeAliasProof(() => verifyLive(liveZip, liveHosting), io, upgradeCmd);
    if (probed.ok && (probed.proof.kind === "mismatch" || (probed.proof.kind === "unread" && probed.proof.refused)))
      return aliasStop(probed.proof, "live ZIP");
  }
  const gateMoves = zip !== undefined && liveZip !== zip.sha256;
  const moves = (imported: boolean, adopted: boolean): string[] => [
    `Upgrading to ${version} moves, in order:`,
    ...(imported
      ? []
      : [
          protectedRelease === undefined
            ? "  A03             imports the release image into this account; you type the plan ID"
            : "  A03             imports the release and its deployment artifacts into this account; you type the plan ID",
        ]),
    ...(adopted ? [] : ["  release.adopt   approvers sign it on your console's Install › Version page"]),
    ...(hubTemplate === undefined
      ? []
      : ["  wardensec-hub   carries the signed silence alarm update in the stack review"]),
    ...(gateMoves && zip !== undefined
      ? [`  wardensec-gate  to the release's install service, ZIP ${zip.sha256.slice(0, 12)}; you type the plan ID`]
      : []),
    "  workloads       the install service moves them once the steps above hold",
  ];
  const showWaits = (status?: UpgradeStatus | null) => {
    if (planOnly)
      io.out(
        upgradeWaitLines(
          release.release_sha256,
          dir.bytes.publishedAt,
          status?.adoptions ?? [],
          io.now(),
          status?.adopted,
        ),
      );
  };
  if (protectedRelease !== undefined) {
    const statusRead = await observeGateStatus(() => gate.port.status(), io, upgradeCmd);
    const status = statusRead.ok ? statusRead.value : (statusRead.value ?? null);
    const held = statusHold(status, at.installId, version, io.out, statusRead.ok ? undefined : statusRead);
    if (held !== null) return held;
    showWaits(status);
    // Once approvers have signed, only a new review asks again (verifySignedDeployment): a stop here would leave the
    // upgrade half done.
    const signed = status?.adopted?.release_sha256 === release.release_sha256;
    const addressStop = signed ? null : ((await protectedRelease.addressStop?.()) ?? null);
    if (addressStop !== null) {
      if (!planOnly) return stop(addressStop);
      io.out([addressStop]);
    }
    if ((liveHosting === "ecs" || liveHosting === "eks") && protectedRelease.migrateApplier) {
      const releases = [...(status?.adoptions ?? []), ...(status?.adopted ? [status.adopted] : [])];
      const hashes = releases.map(({ release_sha256 }) => release_sha256);
      const ready = await protectedRelease.migrateApplier(planOnly, signed, liveHosting, hashes);
      if (typeof ready === "string") return stop(ready);
      if (!ready)
        return stop(
          planOnly || liveHosting === "eks"
            ? "Could not verify wardensec-applier for the upgrade plan."
            : "Could not complete the ECS applier migration in the approved administrator session.",
        );
    }
    const billing = await upgradeBillingScope(aws, account, dir.release);
    if ("unread" in billing) return stop(`Setup could not determine the hub billing scope: ${billing.unread}`);
    management = billing.value;
    if (signed)
      return verifySignedDeployment({
        held: protectedRelease,
        offerReleaseIndex: () => offerFreshIndex(aws, dir, at.bucket, account),
        management,
        gate,
        io,
        planOnly,
        reads,
        at,
        pinInstaller,
      });
  }
  const stocked = await readStockRow(
    aws,
    {
      bucket: at.bucket,
      account,
      releaseSha256: release.release_sha256,
      image: { installId: at.installId, signed: release.text.image },
    },
    new Date(io.now()),
  );
  let stockedVersion: string | undefined;
  // Staging precedes the gate plan. Its own approval covers only this release and destination.
  const stockId = sha256Hex(
    canonicalJson({
      action: "stage",
      release: release.release_sha256,
      account,
      install: at.installId,
      bucket: at.bucket,
      region: at.region,
      protected: protectedRelease !== undefined,
    }),
  ).slice(0, 8);
  let approvedStock = false;
  if (stocked.status === "waiting") return stop(stocked.summary);
  if (stocked.status !== "done") {
    if (planOnly) {
      if (!protectedRelease) showWaits();
      io.out([...moves(false, false), `Run \`${upgradeCmd}\` to make them.`]);
      return ExitCode.OK;
    }
    const stored = await readStoredIndex(aws, at.bucket, account);
    if (!stored.ok) return stop(`A03 cannot start: ${stored.unread}.`);
    // Use A03's existing typed approval. No stack plan is made until the import has been read back.
    const imported = await walkA03({
      aws,
      dir,
      stored: stored.stored,
      bucket: at.bucket,
      account,
      installId: at.installId,
      checkGateZipVersion: (version) => {
        stockedVersion = version;
        return null;
      },
      ask: async () => {
        approvedStock = await io.approve(
          protectedRelease === undefined
            ? []
            : ["A03 will stock the verified deployment artifacts in the protected store."],
          stockId,
        );
        return approvedStock ? "A03" : "";
      },
      say: io.out,
    });
    if (imported === null) return ExitCode.FAILED;
    if (!imported.ok) return imported.exit;
  }
  const present = protectedRelease === undefined ? true : await protectedRelease.present(management);
  if (present === null) {
    io.out([`Could not verify the deployment review now. Run ${upgradeCmd} again.`]);
    return ExitCode.PARTIAL;
  }
  if (protectedRelease !== undefined && !present) {
    if (planOnly) {
      io.out([...moves(false, false), `Run \`${upgradeCmd}\` from the administrator setup session.`]);
      return ExitCode.OK;
    }
    if (
      !approvedStock &&
      !(await io.approve(["A03 will stock the verified deployment artifacts in the protected store."], stockId))
    )
      return ExitCode.FAILED;
    const stocked = await protectedRelease.publish();
    if (!stocked.ok)
      return stop(
        `A03 could not stock verified deployment artifacts with the approved administrator session: ${stocked.cause}.`,
      );
  }
  // The import above stocks the index. A release stocked earlier may name one that has expired since.
  const offerIndex = () =>
    stocked.status === "done" && !planOnly ? offerFreshIndex(aws, dir, at.bucket, account) : Promise.resolve(null);
  if (protectedRelease !== undefined) {
    // Publishing offers the index to the deployment store. A review staged earlier is not published again.
    const issue = (await offerIndex()) ?? (present && !planOnly ? await offerDeploymentIndex(protectedRelease) : null);
    if (issue !== null) return stop(issue);
    io.out([reviewLine(planOnly), io.consoleLink(gate.target)]);
    return ExitCode.OK;
  }
  const { stack, failure: stackFailure } = await readGateStack();
  if (stackFailure !== null) return stop(formatGateWaitStop(stackFailure));
  if (
    stack === null ||
    zip === undefined ||
    template === undefined ||
    hubTemplate === undefined ||
    hubCanon === undefined
  )
    return stop(unreadGate);
  const hosting = stack.parameters.Hosting;
  if (hosting !== "eks" && hosting !== "ecs") return stop(unreadGate);
  const installed = stack.parameters.GateZipKey === "stock" && stack.parameters.GateZipSha256 === zip.sha256;
  const installedVersion = stack.parameters.GateZipVersion;
  if (installed && !installedVersion)
    return stop(
      formatSetupRefusal(
        "GATE_CODE_MISMATCH",
        "APPROVED",
        "The installed ZIP has no recorded object version. Verify the GateZipVersion parameter on wardensec-gate in CloudFormation before retrying.",
      ),
    );
  const pin = await readGateZipPin(aws, at.bucket, account, zip, installed ? installedVersion : stockedVersion);
  if (pin === null)
    return stop(
      formatSetupRefusal(
        "GATE_CODE_MISMATCH",
        "APPROVED",
        "the stored ZIP bytes and their exact object version could not be verified. " +
          "If a newer version hides the approved one, keep the running release serving and contact support.",
      ),
    );
  const issue = await offerIndex();
  if (issue !== null) return stop(issue);
  const statusRead = await observeGateStatus(() => gate.port.status(), io, upgradeCmd);
  const status = statusRead.ok ? statusRead.value : (statusRead.value ?? null);
  const held = statusHold(status, at.installId, version, io.out, statusRead.ok ? undefined : statusRead);
  if (held !== null) return held;
  showWaits(status);
  if (status?.adopted?.release_sha256 !== release.release_sha256) {
    io.out([...moves(true, false), io.consoleLink(gate.target)]);
    return stop(
      formatSetupRefusal(
        "GATE_NEEDS_ADOPTION",
        "APPROVED",
        `approvers have not adopted ${version} yet. When the approval is in effect, run \`${upgradeCmd}\` again.`,
      ),
    );
  }
  return moveGateStack({
    reads,
    verifyLive,
    gate,
    io,
    planOnly,
    release,
    bucket: at.bucket,
    hosting,
    stack,
    pin,
    zip,
    template,
    hub: { aws, installId: at.installId, file: hubTemplate, canon: hubCanon },
    pinInstaller,
  });
}

/**
 * From the verified ZIP pin to the moved gate: the stack's plan card, the typed word, the apply, and the proof that
 * the live aliases run the new ZIP after it.
 */
export async function moveGateStack(m: {
  readonly reads: ReadOnlyAws;
  readonly verifyLive: (sha: string, hosting: string) => Promise<AdoptionProof>;
  readonly gate: UpgradeGate;
  readonly io: MoveIo;
  readonly planOnly: boolean;
  readonly release: ReleaseDirPort["release"]["verified"];
  readonly bucket: string;
  readonly hosting: "eks" | "ecs";
  readonly stack: { readonly parameters: Readonly<Record<string, string>> };
  readonly pin: Readonly<Record<string, string>>;
  readonly zip: { readonly sha256: string };
  readonly template: { readonly sha256: string };
  readonly hub?: UpgradeHub;
  /** Records the moved release as this machine's installed one. */
  readonly pinInstaller?: () => void;
}): Promise<number> {
  const { reads, verifyLive, gate, io, planOnly, release, hosting, stack, pin, zip, template } = m;
  const version = release.text.release;
  const upgradeCmd = releaseCommand("upgrade", undefined, [], version);
  const stop = (line: string) => {
    io.out([line]);
    return ExitCode.FAILED;
  };
  const aliasStop = (proof: AdoptionProof, which: string): number => stop(aliasStopLine(proof, which, version));
  const aliasFailStop = (failure: Parameters<typeof formatAliasObserveStop>[0]): number =>
    stop(formatAliasObserveStop(failure));
  const matches = (params: Readonly<Record<string, string>>) =>
    Object.entries(pin).every(([name, value]) => params[name] === value);
  const work: { act: string; duration_ms: number }[] = [];
  const verified = async (): Promise<number> => {
    const start = io.now();
    let confirmed = false;
    const code = await confirmGateRollout({
      readback: async () => {
        confirmed = await gate.port.readback(release.release_sha256);
        return confirmed;
      },
      reconcile: gate.port.reconcile,
      version,
      upgradeCmd,
      planOnly,
      pinInstaller: m.pinInstaller,
      io,
    });
    if (!planOnly && code === ExitCode.OK && confirmed) {
      work.push({ act: "Workload readback", duration_ms: Math.max(0, io.now() - start) });
      if (work.some((step) => step.duration_ms > 0)) io.out(recordedWorkLines(work));
    }
    return code;
  };
  if (matches(stack.parameters)) {
    const live = await observeAliasProof(() => verifyLive(zip.sha256, hosting), io, upgradeCmd);
    if (!live.ok) return aliasFailStop(live);
    if (live.proof.kind !== "proven") return aliasStop(live.proof, "stored ZIP");
    const hub = await planUpgradeHub(m);
    if (hub === null) return ExitCode.FAILED;
    if (hub.card.length > 0) {
      if (planOnly) {
        io.out(hub.card);
        return ExitCode.OK;
      }
      if (!hub.planSha256 || !(await io.approve(hub.card, hub.planSha256.slice(0, 8)))) {
        await hub.discard();
        return ExitCode.OK;
      }
      const start = io.now();
      if (!(await hub.apply())) return ExitCode.FAILED;
      work.push({ act: STACK_NAMES.hub, duration_ms: Math.max(0, io.now() - start) });
    }
    return verified();
  }
  const planned = await gate.port.planStack("gate", release.release_sha256, planOnly);
  if (!planned.ok) {
    io.out(moveRefusalLines("upgrade", version, planned.refusals, "plan", io.sourceProfile));
    return ExitCode.FAILED;
  }
  const binding = planned.plan.stackBinding;
  const refusePlan = (reason: string) => {
    if (planned.plan.blockers.length)
      io.out(moveRefusalLines("upgrade", version, planned.plan.blockers, "plan", io.sourceProfile));
    return stop(`${reason} Confirm the release adoption is effective in Version, then rerun.`);
  };
  if (binding?.release !== release.release_sha256)
    return refusePlan("The gate plan does not identify the requested release.");
  if (binding.template !== template.sha256) return refusePlan("The gate template differs from the verified release.");
  if (
    !Object.entries(pin).every(
      ([name, value]) => binding.parameters[name] === createHash("sha256").update(value).digest("hex"),
    )
  )
    return refusePlan("The gate plan parameters do not match the verified ZIP.");
  if (!planned.plan.executable) return refusePlan("The gate plan is not executable.");
  if (!planned.plan.changed) return refusePlan("The gate plan contains no change.");
  const hub = await planUpgradeHub(m);
  const discardGate = () => gate.port.discardStack?.(planned.plan.plan_sha256).catch(() => null);
  if (hub === null) {
    if (!planOnly) await discardGate();
    return ExitCode.FAILED;
  }
  const card = [
    ...hub.card,
    `wardensec-gate -> ${release.text.release} (${release.release_sha256.slice(0, 12)})`,
    `${m.bucket}/sha256/${pin.GateZipSha256}, version ${pin.GateZipVersion}`,
    ...(binding.changes ?? []).map((line) => printable(line)),
    ...planned.plan.card.map((line) => printable(line)),
    ...(hosting === "ecs"
      ? []
      : [
          "GitOps: keep the current workloads until warden refresh confirms admission. The install service stages and verifies its read grants first.",
        ]),
  ];
  if (planOnly) {
    io.out(card);
    return ExitCode.OK;
  }
  const previousObs = await observeAliasProof(
    () => verifyLive(stack.parameters.GateZipSha256 ?? "", hosting),
    io,
    upgradeCmd,
  );
  if (
    !previousObs.ok ||
    previousObs.proof.kind !== "proven" ||
    !(await io.approve(card, planned.plan.plan_sha256.slice(0, 8)))
  ) {
    await hub.discard();
    await discardGate();
    return !previousObs.ok
      ? aliasFailStop(previousObs)
      : previousObs.proof.kind === "proven"
        ? ExitCode.OK
        : aliasStop(previousObs.proof, "previous ZIP");
  }
  if (binding.changesDigest) {
    const planCmd = `${upgradeCmd} --plan`;
    const fresh = await observeValue(
      "changeset_status",
      "wardensec-gate change set",
      () => gate.port.planStack("gate", release.release_sha256, true),
      io,
      planCmd,
    );
    if (!fresh.ok) {
      await hub.discard();
      await discardGate();
      return stop(`wardensec-gate: ${formatObserveFailure(fresh)}`);
    }
    const differences = upgradeStackDrift(planned.plan, fresh.value);
    if (differences.length > 0) {
      await hub.discard();
      await discardGate();
      return stop(`wardensec-gate: ${differences.join(", ")} changed. Run ${planCmd} and approve again.`);
    }
  }
  const hubStart = io.now();
  if (!(await hub.apply())) {
    await discardGate();
    return ExitCode.FAILED;
  }
  const gateStart = io.now();
  if (hub.card.length) work.push({ act: STACK_NAMES.hub, duration_ms: Math.max(0, gateStart - hubStart) });
  const applied = await gate.port.applyStack(planned.plan.plan_sha256);
  if (!applied.ok) {
    io.out(moveRefusalLines("upgrade", version, applied.refusals, "apply", io.sourceProfile));
    return ExitCode.FAILED;
  }
  const { stack: after, failure: afterFailure } = await waitForUpgradeStack(
    () => readStack(reads, STACK_NAMES.gate),
    STACK_NAMES.gate,
    io,
    upgradeCmd,
  );
  if (afterFailure !== null) return stop(formatGateWaitStop(afterFailure));
  const mismatch = formatSetupRefusal(
    "GATE_CODE_MISMATCH",
    "APPROVED",
    "the stack and live Lambda aliases have not verified at the new ZIP. " +
      "Check the CloudFormation stack events, then rerun the same upgrade command.",
  );
  if (
    after?.name !== STACK_NAMES.gate ||
    after.status !== "UPDATE_COMPLETE" ||
    after.parameters.Hosting !== hosting ||
    !matches(after.parameters)
  )
    return stop(mismatch);
  const moved = await observeAliasProof(() => verifyLive(zip.sha256, hosting), io, upgradeCmd);
  if (!moved.ok) return aliasFailStop(moved);
  if (moved.proof.kind === "mismatch") return stop(mismatch);
  if (moved.proof.kind !== "proven") return aliasStop(moved.proof, "new ZIP");
  work.push({ act: STACK_NAMES.gate, duration_ms: Math.max(0, io.now() - gateStart) });
  return verified();
}

async function signUpgradeArchives(
  deps: SetupDeps,
  source: SigningCustody,
  reads: ReadOnlyAws,
  at: ReleaseLocation,
  release: StockedRelease,
  io: MoveIo,
): Promise<{ readonly evidence: Readonly<Record<string, SigningEvidence>> } | { readonly cause: string }> {
  const hub = await readStack(reads, STACK_NAMES.hub);
  const profileName = hub?.outputs.CodeSigningProfileName ?? "";
  const profileVersion = hub?.outputs.CodeSigningProfileVersionArn?.match(/\/([A-Za-z0-9]{10})$/)?.[1];
  const signedBucket = hub?.outputs.SignedCodeBucketName;
  if (!profileName || !profileVersion || signedBucket !== `wardensec-signed-${source.account}-${source.installId}`)
    return { cause: `${STACK_NAMES.hub} names no code-signing profile or signed-code bucket of this install` };
  const trust = releaseTrustOfDeps(deps);
  const outputs: Record<string, SigningEvidence> = {};
  for (const file of SIGNED_FILES) {
    const input = await readReleaseFileSha256(source.aws, at, release, file);
    if ("unread" in input) return { cause: input.unread };
    const result = await signReleaseZip(
      { aws: source.aws, custody: source, owner: source.account, trust, sleep: io.sleep },
      {
        releaseTextSha256: release.release_sha256,
        file,
        releaseBucket: at.bucket,
        release: at.release,
        sourceVersion: input.versionId,
        releaseSha256: input.sha256,
        profileName,
        profileVersion,
        signedBucket,
      },
    );
    if (!result.ok) return { cause: `signing ${file} stopped: ${result.why}` };
    if (result.protected === undefined) return { cause: `signing ${file} kept no protected evidence` };
    outputs[file] = result.protected.evidence;
  }
  return { evidence: outputs };
}

async function retainUpgradeArtifacts(
  deps: SetupDeps,
  aws: SetupAws,
  custody: SigningCustody,
  incoming: VerifiedRelease,
  observed: readonly HeldDeployment[],
  regions: readonly string[],
  members: MemberDeploymentInventory | null,
): Promise<number | null> {
  const hub = observed.find(({ target }) => target.name === STACK_NAMES.hub)?.before;
  const currentSha = hub?.stack_id ? (hub.parameters.ReleaseSha256 ?? "") : "";
  const trust = releaseTrustOfDeps(deps);
  if (!/^[0-9a-f]{64}$/.test(currentSha) || trust === null || currentSha === incoming.release_sha256) return null;
  const { account, region, installId } = custody;
  const current = await verifyStocked(
    stockedReader({ aws: custody.aws, owner: account }, deploymentArtifacts(custody)),
    currentSha,
    trust.builtInRoot,
    trust.allowTestRoots === true,
  );
  if (!current.ok || current.release.text.seq >= incoming.text.seq) return null;
  const app = await describeOneStack(custody.aws, APPLIER_STACK, true);
  if (
    !app?.StackId?.startsWith(`arn:aws:cloudformation:${region}:${account}:stack/${APPLIER_STACK}/`) ||
    app.RoleARN !== undefined ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(app.StackStatus ?? "") ||
    !app.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === installId,
    )
  )
    return null;
  const applier = app.Parameters.find(({ ParameterKey }) => ParameterKey === "ApplierZipSha256")?.ParameterValue ?? "";
  const readCurrent = async () => {
    const readOnly = readOnlyAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) });
    const fold = await setupA17Reads({ aws, readOnly, account, region, partition: "aws" }).fold();
    if (
      !("state" in fold) ||
      fold.state.degraded !== null ||
      fold.state.trust.adopted?.release_sha256 !== currentSha ||
      fold.state.decisions.some(
        ({ kind, status }) => kind === "release.adopt" && (status === "locked" || status === "pending"),
      )
    )
      return null;
    return fold.state;
  };
  const active = await readCurrent();
  if (active === null) return null;
  const earlier = new Set(
    active.install_records.adoptions
      .filter(({ lane }) => lane === "effective")
      .map(({ release_sha256 }) => release_sha256),
  );
  earlier.delete(currentSha);
  earlier.delete(incoming.release_sha256);
  if (earlier.size > 256) return null;
  const retired: VerifiedRelease[] = [];
  for (const digest of earlier) {
    const prior = await verifyStocked(
      stockedReader({ aws: custody.aws, owner: account }, deploymentArtifacts(custody)),
      digest,
      trust.builtInRoot,
      trust.allowTestRoots === true,
    );
    if (!prior.ok) return null;
    if (prior.release.text.seq < current.release.text.seq) retired.push(prior.release);
  }
  const retained = retainedDeploymentArtifacts(current.release, incoming, retired, observed, applier, installId);
  if (retained === null) return null;
  for (const key of memberArtifactKeys(members, [current.release, incoming, ...retired])) retained.keys.add(key);
  const memberSnapshot = canon(members);
  return pruneDeploymentArtifacts(custody, retained, async () => {
    if (canon(await readMemberDeploymentInventory(custody)) !== memberSnapshot) return false;
    if ((await readCurrent()) === null) return false;
    const allRegional = await discoverRegionalDeployments(custody.aws, account, region, regions);
    const known = new Set(observed.map(({ target, region }) => `${region}/${target.name}`));
    if (allRegional.some(({ target, region }) => !known.has(`${region}/${target.name}`))) return false;
    const liveApp = await describeOneStack(custody.aws, app.StackId as string, true);
    if (
      liveApp === null ||
      liveApp.StackId !== app.StackId ||
      liveApp.StackStatus !== app.StackStatus ||
      JSON.stringify(liveApp.Parameters) !== JSON.stringify(app.Parameters)
    )
      return false;
    for (const { before, target, region } of observed) {
      const live = await readUpgradeStartingState(custody.aws, { account, region, target });
      if (live === null || startingStateSha256(live) !== startingStateSha256(before)) return false;
    }
    return true;
  });
}

/**
 * A thrown failure while stocking or reviewing, named by its AWS call and code, or by setup's own stop code (such as
 * RELEASE_OBJECT_TAMPERED); any other error by its kind alone. Never a message, which may carry what it was given.
 */
function publishFailure(e: unknown): string {
  if (e instanceof AwsCallError) return `${e.service}:${e.action} (${e.code})`;
  const code = e instanceof Error ? Reflect.get(e, "code") : undefined;
  if (typeof code === "string" && /^[A-Z][A-Z0-9_]{2,63}$/.test(code)) return code;
  const kind = e instanceof Error && /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(e.name) ? e.name : "failure";
  return `an unexpected ${kind}`;
}

/** The protected release's publish step: a missing approved session, or any failure it throws, comes back as its cause. */
export function publishWithCause<C>(
  custody: C | null,
  publish: (custody: C, repair?: RepairTarget | "all") => Promise<Published>,
): (repair?: RepairTarget | "all") => Promise<Published> {
  return (repair) =>
    custody === null
      ? Promise.resolve({
          ok: false,
          cause: `the approved administrator session (${APPROVED_SETUP_SESSION}) is missing`,
        })
      : publish(custody, repair).catch((e: unknown): Published => ({ ok: false, cause: publishFailure(e) }));
}

async function publishUpgradeReview(
  deps: SetupDeps,
  aws: SetupAws,
  custody: SigningCustody,
  at: ReleaseLocation,
  dir: ReleaseDirPort,
  io: MoveIo,
  repair?: RepairTarget | "all",
): Promise<Published> {
  const stop = (cause: string): Published => ({ ok: false, cause });
  const { account, region, installId } = custody;
  const release = dir.release.verified;
  let signing: Readonly<Record<string, SigningEvidence>> | null = null;
  const signCode = async (): Promise<Published> => {
    const signed = await signUpgradeArchives(
      deps,
      custody,
      readOnlyAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) }),
      at,
      release,
      io,
    );
    if ("cause" in signed) return stop(signed.cause);
    signing = signed.evidence;
    return { ok: true };
  };
  const trust = releaseTrustOfDeps(deps);
  const published = await publishDeploymentRelease(custody, release, dir.release.read, dir.bytes, signCode, trust);
  if (!published.ok) return published;
  if (signing === null) return stop("the release's archives were not signed");
  const bucket = `wardensec-templates-${account}-${region}-${installId}`;
  const enabled = await enabledRegionsReader(custody.aws)();
  if (!enabled.ok) return stop("the account's enabled Regions are unread");
  const closed: string[] = [];
  const regional = await discoverRegionalDeployments(custody.aws, account, region, enabled.regions, (name) =>
    closed.push(name),
  );
  const observed: HeldDeployment[] = [];
  const members = await readMemberDeploymentInventory(custody);
  const fence = (signing as Readonly<Record<string, SigningEvidence>>)["wardensec-fence-writer.zip"];
  if (fence === undefined) return stop("wardensec-fence-writer.zip has no signing evidence");
  let memberIntents: readonly DeploymentIntent[] = [];
  if (members !== null && members.instances.length > 0) {
    const readOnly = readOnlyAws({ region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) });
    const ledger = await setupA17Reads({ aws, readOnly, account, region, partition: "aws" }).fold();
    if (!("state" in ledger) || ledger.state.status !== "folded" || ledger.state.degraded !== null)
      return stop("the install ledger did not fold cleanly, so member deployments cannot be reviewed");
    memberIntents = await reviewMemberDeployments(custody, members, release, fence, approvedMemberScope(ledger.state));
  }
  let edgeTemplate: Uint8Array | undefined;
  const stackReview = await reviewUpgradeDeployments({
    activeMembers:
      memberIntents.some((intent) => intent.parameters.DefendEnabled !== "no") ||
      members?.instances.some(
        ({ overrides }) => (overrides.DefendEnabled ?? members.defaults.DefendEnabled) !== "no",
      ) === true,
    installedEdgeTemplate: () => edgeTemplate,
    async installedEdgeRelease() {
      const hub = observed.find(({ target }) => target.name === STACK_NAMES.hub)?.before;
      const sha = hub?.stack_id && hub.parameters.ReleaseSha256;
      const trust = releaseTrustOfDeps(deps);
      if (!sha || !/^[0-9a-f]{64}$/.test(sha) || !trust) return null;
      const prior = await verifyStocked(
        stockedReader({ aws: custody.aws, owner: account }, deploymentArtifacts(custody)),
        sha,
        trust.builtInRoot,
        trust.allowTestRoots === true,
      );
      return prior.ok ? prior.release : null;
    },
    pushStagedArn: () => readPushStagedArn(custody.aws),
    ecsEndpointGroupId: (stackId) => readEcsEndpointGroupId(custody.aws, stackId),
    hubPlacement: () => readHubPlacement(aws, account),
    logSettings: () => readInstallLogSettings(custody.aws, account, region, installId),
    stockFounder: async (key, bytes) =>
      (await putAt({ aws, account, bucket: at.bucket }, key, bytes, "ECS owner reference")).version,
    refuse: (detail) => io.out([detail]),
    account,
    region,
    installId,
    release,
    signing,
    template: dir.release.read,
    async current(scope, observe) {
      const before = await readUpgradeStartingState(
        custody.aws,
        scope,
        scope.target.name === STACK_NAMES.edge
          ? (_, original) => {
              edgeTemplate = original;
            }
          : observe,
      );
      if (before !== null) observed.push({ ...scope, before });
      return before;
    },
    regional,
    codeVersion(sha) {
      const archived = release.text.files.find((file) => file.sha256 === sha && file.name.endsWith(".zip"));
      return archived ? verifiedDeploymentArchive(custody.aws, account, bucket, archived) : Promise.resolve(null);
    },
  });
  if (stackReview === null) return stop("the stacks' deployment review could not be built");
  const hubBefore = observed.find(({ target }) => target.name === STACK_NAMES.hub)?.before;
  const shut = closedRegions(closed, hubBefore?.stack_id ? hubBefore.parameters : null);
  if (shut !== null && "stop" in shut) return stop(shut.stop);
  if (shut !== null) io.out([shut.note]);
  const review = inUpgradeOrder(includeMemberIntents(stackReview, memberIntents, repair));
  if (review === null) return stop("the deployment review could not be built from its intents");
  await putAt(
    { aws, account, bucket: at.bucket },
    deploymentReviewKey(review, io.now(), repair !== undefined),
    Buffer.from(canon(review.intents)),
    "deployment review",
  );
  const pruned = await retainUpgradeArtifacts(deps, aws, custody, release, observed, enabled.regions, members).catch(
    () => null,
  );
  io.out([
    `Deployment plan SHA-256 ${review.commitment}.`,
    ...(pruned === null
      ? ["Previous deployment artifacts were retained because live references could not be verified."]
      : pruned > 0
        ? [`Removed ${pruned} retired deployment artifact versions.`]
        : []),
    ...review.intents.map(
      ({ target, region, template_sha256 }) => `  ${target.name} (${region}) template SHA-256 ${template_sha256}`,
    ),
  ]);
  return { ok: true };
}

async function moveCommand(
  deps: SetupDeps,
  parsed: Parsed,
  identity: z.infer<typeof CallerIdentity>,
  session: SetupSession,
): Promise<number> {
  const { region } = session;
  const { Account: account } = identity;
  const move = parsed.command === "rollback" ? "rollback" : "upgrade";
  if (move === "rollback" && parsed.to === undefined) {
    deps.stderr("A release must be named for rollback. Nothing was changed.\n");
    return ExitCode.USAGE;
  }
  const gate = deps.upgradeGate?.({ region, account }) ?? null;
  if (gate === null) {
    deps.stderr(
      `warden ${move}: this build cannot reach the install service, and every ${move} step goes through it. ` +
        "Nothing was read and nothing was changed.\n",
    );
    return ExitCode.FAILED;
  }
  if (parsed.targetSha === undefined && parsed.to !== undefined && parsed.to !== gate.target.version) {
    deps.stderr(
      `warden ${move}: this setup belongs to ${printable(gate.target.version, 64)}, not ${printable(parsed.to, 64)}. ` +
        `Run \`${releaseCommand(move, undefined, [], printable(parsed.to, 64))}\` so the launcher loads that release. Nothing was changed.\n`,
    );
    return ExitCode.USAGE;
  }
  const dir = move === "upgrade" ? (deps.releaseDir?.() ?? null) : null;
  const image = dir !== null && usesInstallImage(dir.release.verified.text) ? dir : null;
  if (image !== null && image.release.verified.release_sha256 !== gate.target.release_sha256) {
    return ExitCode.FAILED;
  }
  const options = { region, ...(deps.loader === undefined ? {} : { loader: deps.loader }) };
  const aws = setupAws(options);
  let releaseAt: (ReleaseLocation & { installId: string }) | null = null;
  if (image !== null) {
    const at = await readReleaseAt(aws, image.release.verified.text.release, region, account);
    const scopeRefusal =
      at.organizationScoped === true
        ? formatSetupRefusal("UPGRADE_ORG_SCOPE", "PREFLIGHT", `${ORG_UPGRADE_REFUSAL}`)
        : at.organizationScoped === undefined
          ? formatSetupRefusal("UPGRADE_SCOPE_UNREAD", "APPROVED", `${UPGRADE_SCOPE_UNREAD}`)
          : null;
    if ("unread" in at || at.installId === undefined) {
      deps.stderr(
        `${scopeRefusal ?? formatSetupRefusal("RELEASE_IMAGE_MISSING", "APPROVED", "could not read the install's release bucket and InstallId.")}\n`,
      );
      return ExitCode.FAILED;
    }
    const alpha2 = await alpha2Stop(readOnlyAws(options), aws, at);
    if (alpha2 !== null) {
      deps.stdout(`${alpha2}\n`);
      return ExitCode.FAILED;
    }
    if (scopeRefusal !== null) {
      deps.stderr(`${scopeRefusal}\n`);
      return ExitCode.FAILED;
    }
    if (
      (deps.eksAccessReader || isScopedInstaller(identity.Arn)) &&
      !(await reviewedUpgradeAccess(deps, parsed, identity, session))
    )
      return ExitCode.CONFIG_INVALID;
    releaseAt = { ...at, installId: at.installId };
  }
  const prompt = parsed.planOnly || !deps.isTTY ? null : (deps.prompt?.() ?? null);
  if (prompt === null && !parsed.planOnly) {
    deps.stderr(
      `warden ${move}: each step needs a terminal to confirm its summary. ` +
        "`--plan` prints the step summaries without one. Nothing was changed.\n",
    );
    return ExitCode.USAGE;
  }
  // The setup image receives the verified release without the archive path or early approval.
  // An online release can also lack a publication receipt, so keep the advice conditional.
  const bundleRetry =
    image !== null && image.bytes.publishedAt === undefined
      ? releaseCommand("upgrade", undefined, [], image.release.verified.text.release)
      : undefined;
  const io: MoveIo = {
    sourceProfile: parsed.sourceProfile,
    out: (lines) => {
      const hint = bundleRetry && lines.some((line) => line.includes(bundleRetry)) ? `\n${UPGRADE_BUNDLE_RETRY}` : "";
      deps.stdout(`${lines.join("\n")}${hint}\n`);
    },
    approve: async (card, word) => {
      if (prompt === null) return false;
      deps.stdout(`${card.join("\n")}\n`);
      if (move === "upgrade") return confirmPlanId(prompt, word);
      const typed = await prompt.ask(`Type ${word} to apply it; anything else stops here: `);
      return typed.trim() === word;
    },
    consoleLink: gate.consoleLink,
    now: deps.now ?? (() => Date.now()),
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
  };
  try {
    if (move === "rollback" && parsed.targetSha !== undefined) {
      const sha = parsed.targetSha;
      const refusedMove = (
        issues: readonly { code: string; detail: string }[],
        phase: "plan" | "apply" = "plan",
        mismatch = false,
      ) => {
        io.out(moveRefusalLines("rollback", parsed.to ?? "<release>", issues, phase, parsed.sourceProfile, mismatch));
        if (issues.some((r) => r.code === "GATE_INDEX_EXPIRED")) {
          io.out(["Run warden refresh with the current installer to offer the fresh signed index, then retry."]);
        }
        if (issues.some((r) => r.code === "GATE_NEEDS_ADOPTION") && parsed.to !== undefined) {
          io.out([io.consoleLink({ version: parsed.to, release_sha256: sha, seq: 0, rollback_floor: 0 })]);
        }
        return ExitCode.FAILED;
      };
      if (!/^[0-9a-f]{64}$/.test(sha) || gate.port.rollback === undefined)
        return refusedMove([
          {
            code: raiseSetupRefusal("GATE_OP_UNAVAILABLE", "APPROVED"),
            detail: "Check the requested release and installer support for rollback in Install › Version.",
          },
        ]);
      if (!parsed.planOnly) {
        const issue = await offerMountedIndex(deps, region, account);
        if (issue !== null)
          return refusedMove([{ code: raiseSetupRefusal("GATE_INDEX_UNWITNESSED", "APPROVED"), detail: issue }]);
      }
      const planned = await gate.port.rollback(sha, "plan");
      if (!planned.ok) return refusedMove(planned.refusals, "plan", planned.targetMismatch);
      if (planned.release.version !== parsed.to || planned.release.release_sha256 !== sha)
        return refusedMove([], "plan", true);
      const card = [`Restore the effectively adopted ${planned.release.version} (${sha}).`];
      if (parsed.planOnly) {
        io.out(card);
        return ExitCode.OK;
      }
      const rollbackCmd = releaseCommand("rollback", undefined, [], parsed.to);
      const readRollback = () =>
        observeReadback(() => gate.port.readback(sha), `rollback to ${parsed.to}`, io, rollbackCmd);
      const verified =
        planned.hosting === "eks"
          ? "The install service verified the rollback and narrowed image admission."
          : "The install service verified the rollback.";
      if ((await readRollback()).ok) {
        io.out([verified]);
        return ExitCode.OK;
      }
      if (!(await io.approve(card, planned.hosting === "eks" ? "kubernetes" : "rollback"))) return ExitCode.OK;
      const applied = await gate.port.rollback(sha, "apply");
      if (!applied.ok) return refusedMove(applied.refusals, "apply", applied.targetMismatch);
      if (applied.release.version !== parsed.to || applied.release.release_sha256 !== sha)
        return refusedMove([], "apply", true);
      const postRollback = await readRollback();
      if (!postRollback.ok) {
        io.out([formatRollbackPending(parsed.to, postRollback)]);
        return ExitCode.FAILED;
      }
      io.out([verified]);
      return ExitCode.OK;
    }
    if (image !== null && releaseAt !== null) {
      const release = image.release.verified;
      const enrolled = releaseAt;
      const protectedRelease =
        deps.signingCustody !== undefined && release.manifest.files["wardensec-applier.zip"] !== undefined;
      const custody =
        protectedRelease && !parsed.planOnly
          ? (deps.signingCustody?.({ account, region, installId: releaseAt.installId }) ?? null)
          : null;
      const reads = readOnlyAws(options);
      return await moveInstallImageGate(
        aws,
        reads,
        makeLiveAliasVerifier({
          region,
          loader: deps.loader,
          transport: deps.awsTransport,
          io,
          release: release.text.release,
        }),
        image,
        releaseAt,
        gate,
        io,
        parsed.planOnly,
        () =>
          recordInstallerRelease(deps, journalDirOf(parsed, deps.env), image.release.verified.text.release, "upgrade"),
        protectedRelease
          ? {
              async migrateApplier(planOnly, adopted, hosting, hashes) {
                const trust = releaseTrustOfDeps(deps);
                const known: AdoptedReleases = {
                  hashes,
                  async read(sha) {
                    if (trust === null) return null;
                    const stock = stockedReader({ aws, owner: account }, enrolled.bucket);
                    const held = await verifyStocked(stock, sha, trust.builtInRoot, trust.allowTestRoots === true);
                    return held.ok ? held.release : null;
                  },
                };
                // Before the signature, stop: nothing waits on a step that cannot finish. After it, a notice is
                // enough: a plan that the old applier could not use stays open for the renewed one.
                const holdWith = (line: string): boolean | string => {
                  if (!planOnly && !adopted) return line;
                  io.out([line]);
                  return true;
                };
                const updateFirst = (behind: boolean) =>
                  behind ? holdWith(applierUpdateFirst(release.text.release)) : true;
                const settleFirst = (stack: Described) => holdWith(applierUnsettled(stack, release.text.release));
                if (hosting === "eks") {
                  const behind = await applierBehindNow(reads, release, known, io.out);
                  if (behind === null) return adopted;
                  return typeof behind === "boolean" ? updateFirst(behind) : settleFirst(behind.unsettled);
                }
                const port = planOnly ? null : custody?.applierUpdate?.();
                if (!planOnly && !port) {
                  if (custody === null)
                    io.out(["The administrator session needed to inspect and migrate wardensec-applier is missing."]);
                  return false;
                }
                if (port && port.release.verified.release_sha256 !== release.release_sha256) return false;
                let live: Described | undefined;
                const needed = await ecsApplierMigrationNeeded(port?.aws ?? reads, io.out, (stack) => {
                  live = stack;
                });
                if (needed !== null && typeof needed !== "boolean") return settleFirst(needed.unsettled);
                if (needed === null || live === undefined) return false;
                if (!needed) return updateFirst(await applierBehind(live, release, known));
                if (!port) {
                  io.out(["Update wardensec-applier for ECS before the release deployment."]);
                  return true;
                }
                return applyEcsApplierMigration(deps, port, { account, partition: "aws" }, io.out, async (change) =>
                  io.approve([], change.planSha256.slice(0, 8)),
                );
              },
              addressStop: (signed) =>
                upgradeAddressStop(aws, { partition: "aws", region, account }, release.text.release, io.out, signed),
              signedRole: () =>
                signedAccountRole(
                  aws,
                  enrolled,
                  release.release_sha256,
                  setupA17Reads({ aws, readOnly: reads, account, region, partition: "aws" }).snapshot(),
                ),
              present: (management, repair) => {
                const Prefix = deploymentReviewPrefix(release.release_sha256);
                return readReviewPresent(
                  parsed.planOnly ? "plan" : custody,
                  release,
                  io.out,
                  () =>
                    aws.call(
                      "s3",
                      "ListObjectsV2",
                      { Bucket: enrolled.bucket, Prefix, ExpectedBucketOwner: account, MaxKeys: 1 },
                      z.object({ KeyCount: z.number().int().min(0).max(1) }),
                    ),
                  management === undefined
                    ? undefined
                    : () => reviewMatchesBillingScope(aws, enrolled, release.release_sha256, management, repair),
                );
              },
              failedStack: (target) => repairableStack(aws, account, enrolled.installId, target),
              publish: publishWithCause(custody, (held, repair) =>
                publishUpgradeReview(deps, aws, held, enrolled, image, io, repair),
              ),
              offerIndex: publishWithCause(custody, (held) => offerProtectedIndex(held, release, image.bytes)),
            }
          : undefined,
      );
    }
    const publishedAt =
      dir?.release.verified.release_sha256 === gate.target.release_sha256 ? dir.bytes.publishedAt : undefined;
    const r = await runMove(gate.port, io, { move, target: gate.target, planOnly: parsed.planOnly, publishedAt });
    if (move === "upgrade" && r.outcome === "done") {
      recordInstallerRelease(deps, journalDirOf(parsed, deps.env), gate.target.version, "upgrade");
    }
    if (r.outcome !== "refused" && r.outcome !== "unconfirmed") return ExitCode.OK;
    const code = r.issues[0]?.code;
    const refusal =
      code !== undefined && isStopCode(code) ? { code } : { code: raiseSetupRefusal("COMMAND_FAILED", "APPROVED") };
    return reportOperationStop(
      move,
      {
        ...refusal,
        cause: "The release change stopped.",
        detail: r.issues.map(({ detail }) => detail),
        ...(STOP_CLASSES[refusal.code] === "retry"
          ? {
              next: withSourceProfile(
                releaseCommand(move, undefined, ["--plan"], gate.target.version),
                parsed.sourceProfile,
              ),
            }
          : {}),
      },
      aws,
      operationStopOutput(deps, parsed, region, account),
    );
  } finally {
    prompt?.close();
    if (move !== "upgrade" || !parsed.planOnly)
      await recordAdoption(() => gate.port.status(), journalDirOf(parsed, deps.env), io.now());
  }
}

/** Who the effective ledger gives a door to (the fold A17 reads). */
function doorRoster(
  folded: Awaited<ReturnType<ReturnType<typeof setupA17Reads>["fold"]>>,
  now: () => number,
): DoorRoster {
  if ("state" in folded) return { kind: "folded", state: folded.state, now_ms: now() };
  return folded.unread === NO_GENESIS ? { kind: "pre_genesis" } : { kind: "unread", why: folded.unread };
}

async function runRefreshCommand(deps: SetupDeps, parsed: Parsed, region: string, account: string): Promise<number> {
  const gate = deps.refreshGate?.({ region, account }) ?? null;
  if (gate === null) {
    deps.stderr(`${REFRESH_WORDS.noGate("")}\n`);
    return ExitCode.FAILED;
  }
  const prompt = parsed.planOnly || !deps.isTTY ? null : (deps.prompt?.() ?? null);
  const io: MoveIo = {
    out: (lines) => deps.stdout(`${lines.join("\n")}\n`),
    approve: async (card, word) => {
      if (prompt === null) return false;
      deps.stdout(`${card.join("\n")}\n`);
      const typed = await prompt.ask(`Type ${word} to apply it; anything else stops here: `);
      return typed.trim() === word;
    },
    consoleLink: gate.consoleLink,
    now: deps.now ?? (() => Date.now()),
    sleep: deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms))),
  };
  try {
    const issue = await offerMountedIndex(deps, region, account);
    if (issue !== null) {
      io.out([formatSetupRefusal("GATE_INDEX_UNWITNESSED", "APPROVED", `${issue}`)]);
      return ExitCode.FAILED;
    }
    const r = await runRefresh(gate.port, io, { planOnly: prompt === null });
    return r.outcome === "healthy" || r.outcome === "rolled_back" || r.outcome === "gitops_ready"
      ? ExitCode.OK
      : ExitCode.FAILED;
  } finally {
    prompt?.close();
    await recordAdoption(() => gate.port.status(), journalDirOf(parsed, deps.env), io.now());
  }
}
