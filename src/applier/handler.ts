import { MAX_APPROVAL_INTENTS } from "../authority/deployment-limits.js";
import { approvedScopeLists, scopeUnion, signedScopeBody } from "../install/approval-scopes.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import {
  ambiguousCloudFormationReply,
  CloudFormationOutcomeUnknown,
  readCloudFormationOutcome,
} from "../install/cfn-reconciliation.js";
import { journalWindowPort } from "../install/journal-window-port.js";
import { windowContext } from "../install/window-context.js";
import { dispatchWindowQuery, withWindowDispatch } from "../install/window-dispatch.js";
import { windowJournal } from "../install/window-journal.js";
import { latestBaseUpdateCommand } from "../release/command.js";
import { authorityReader } from "./apply.js";
import { deploymentRetired } from "./approval.js";
import { type BootstrapCloseRefusal, readBootstrapCloseRefusal } from "./bootstrap-close-refusal.js";
import {
  type ClosingCode,
  closureConcurrency,
  closureLimit,
  type Denial,
  dispatchDenial,
  readClosure,
  sealApproval,
} from "./closure.js";
import { readInstallationHosting } from "./hosting.js";
import { finalObservation } from "./terminal-closure.js";
import {
  proposalKey,
  reconcileVacantChangeSet,
  vacantChangeSetWriter,
  vacantProposalName,
  vacantStart,
} from "./vacant-proposal.js";
import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import { createHash, randomBytes } from "node:crypto";
import { readBody } from "../authority/kernel/body.js";
import { fold } from "../authority/kernel/fold.js";
import { type DefendDeploymentApproval, readDefendDeployment } from "../authority/kernel/kinds/defend-deployment.js";
import { ACCOUNT, REGION } from "../authority/kernel/kinds/read.js";
import { readAuthority } from "../authority/kernel/read.js";
import { walkObjects } from "../authority/kernel/walk.js";
import { AwsError, DEFAULT_DEADLINE_MS, httpsTransport } from "../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { collectPages } from "../awslite/protocol.js";
import { s3Client } from "../awslite/s3.js";
import { cloudFormationClient, PERMISSIVE_STACK_POLICY } from "../awslite/svc/cloudformation.js";
import { eventsClient } from "../awslite/svc/events.js";
import { iamClient } from "../awslite/svc/iam.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../awslite/svc/lambda-versions.js";
import { organizationsClient } from "../awslite/svc/organizations.js";
import { stsClient } from "../awslite/svc/sts.js";
import { ALLOW_CANDIDATE, candidateAllowed } from "../gate/apply/rollback.js";
import { applyWindowOf } from "../gate/apply/window.js";
import { gateAliasProof } from "../gate/code-pin.js";
import { verifyStocked } from "../gate/release-load.js";
import { lambdaCloseWindow, prepareLambdaWindow } from "../gate/window-close-authority.js";
import { gateWindowPort, reportGateFuseDrift, windowIamTransport, windowPolicyScope } from "../gate/window-port.js";
import { channelSlots, retainsChannelSlots } from "../install/channel-deployment.js";
import { EDGE_SWITCHED_RULES, isPinnedS3Version, releaseObjectKey, STACK_NAMES } from "../install/contract.js";
import {
  closeWindow,
  hostingPolicyArns,
  openWindow,
  WindowHostingMismatch,
  WindowHostingUnread,
  WindowJournalHold,
} from "../install/deploy-window.js";
import { FUSE_CLOCK_IAM_TIMEOUT_MS, FUSE_POLICY_NAMES } from "../install/deploy-window-fuse.js";
import {
  APPLIER_STACK_TEMPLATES,
  applierStackScope,
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  deploymentTemplateFile,
  deploymentTemplateLocation,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import { deploymentRequest } from "../install/deployment-request.js";
import { confirmedPagerRoutes, pagerRemoval } from "../install/pager-removal.js";
import {
  memberAuditName,
  REGIONAL_AUDIT_TEMPLATE,
  regionalAuditChangesMatch,
  regionalAuditRepairChangesMatch,
} from "../install/regional-audit.js";
import { deployRoleArnOf, serialDigest, serialRunId } from "../install/serial-window-authority.js";
import { lambdaRemainingTime } from "../install/window-close-authority.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import { canonicalJson, type Json } from "../release/canon.js";
import { fileMatches } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";
import { removalStarted } from "../verifier/removal.js";
import { bootstrapCloseIntent, bootstrapCloseRows } from "./bootstrap-close.js";
import { applierStackPort } from "./cfn-writer.js";
import { deploymentClaim, legacyClaimBlocks, legacyClaimEntry, legacyStackClaimMayBelong } from "./claim.js";
import { asObject, stackCode, usesHubSigningConfig } from "./code.js";
import {
  actualDefendArnsMatch,
  claimDefendActivation,
  type DefendUpdate,
  defendActivationKey,
  defendPreparationBytes,
  defendPreparationKey,
  defendStackAttemptKey,
  exactDefendStackEvent,
  permitsDefendStackTransition,
  readDefendAllocations,
  verifyDefendActivation,
} from "./defend-stage.js";
import { runFuseClock, s3FuseLockStore } from "./fuse-clock.js";
import { ledgerReader, ledgerSource, releaseContent } from "./ledger-reader.js";
import { trustedLedgerBounds } from "./ledger-time.js";
import {
  applyMemberInstances,
  matchesMemberOperation,
  memberCode,
  memberOperationId,
  memberOperationSettled,
  readMemberState,
} from "./member.js";
import {
  boundOutcomeIndex,
  outcomeAttemptKey,
  outcomeBytes,
  outcomeIndexBytes,
  outcomeIndexKey,
  outcomeKey,
  parseOutcome,
  readOutcome,
  readStackOutcome,
  rejectedScopeBytes,
  rejectedScopeKey,
  unsentBytes,
  unsentKey,
} from "./outcome.js";
import {
  deploymentOutcomeRequest,
  peerOutcome,
  readApplierJournalObject,
  verifyUnsentBatch,
} from "./outcome-request.js";
import {
  approvedRegionalAuditConfig,
  inspectRegionalAuditTarget,
  regionalAuditIntent,
  regionalAuditRulesState,
} from "./regional-audit.js";
import { applierRelease, bindingDeploymentSequence, installedEdgeSource } from "./release.js";
import { applyDeploymentRequest } from "./request.js";
import {
  attemptProof,
  executeRecordedRollback,
  rollbackAttemptKey,
  rollbackTarget,
  signedConfiguration,
  signedConfigurationKey,
} from "./rollback.js";
import { deploymentAttempt, deploymentAttemptKey, readDeploymentAttempt, settledDeployment } from "./settled.js";
import { evidenceReader, SignedArchiveRefused, type SignedArchiveStore } from "./signing.js";
import { applyVerifiedStack, executeApprovedChangeSet, StackSendDeclined, type StackWriter } from "./stack.js";
import { policySettingMatches, readStartingState, settingMatches, startingStateSha256 } from "./starting-state.js";
import {
  claimDisposition,
  closureKey,
  type RecordedCall,
  recordedAttempt,
  refusalKey,
  retryEvidence,
  submissionKey,
  submissionToken,
  unpackAttempt,
} from "./submission.js";
import { acquireWriter } from "./writer-lock.js";

const applierS3Transport = httpsTransport({ maxSockets: closureConcurrency });
const sha256 = (value: Uint8Array | string) => createHash("sha256").update(value).digest("hex");

type ApplierContext = { getRemainingTimeInMillis(): number };

// Templates predating the Hosting parameter name handler and granted only the EKS policy set.
const handlerLegacy = (request: unknown, context?: ApplierContext) => handler(request, "eks", context);

export { handlerLegacy as handler };
export const handlerEks = (request: unknown, context?: ApplierContext) => handler(request, "eks", context);
export const handlerEcs = (request: unknown, context?: ApplierContext) => handler(request, "ecs", context);

async function handleFuseClock(request: unknown, hosting: "eks" | "ecs") {
  const region = lambdaRegion(process.env);
  const lockBucket = process.env.FUSE_LOCK_BUCKET ?? "";
  const lockKey = process.env.FUSE_LOCK_KEY ?? "";
  const client = { region, credentials: lambdaCredentialSource(process.env), deadlineMs: FUSE_CLOCK_IAM_TIMEOUT_MS };
  const { account } = await stsClient(client).getCallerIdentity();
  const expectedKey = `fuse-lock/${hosting}.json`;
  const expectedBucketPrefix = `wardensec-templates-${account}-${region}-`;
  if (!lockBucket.startsWith(expectedBucketPrefix) || lockKey !== expectedKey) {
    return {
      ok: false as const,
      code: "FUSE_CLOCK_FAILED" as const,
      detail: "The fuse clock lock environment is missing or does not match this account and hosting.",
    };
  }
  const iam = iamClient(client);
  const s3 = s3Client({ ...client, expectedBucketOwner: account });
  const fuseArn = `arn:aws:iam::${account}:policy/${FUSE_POLICY_NAMES[hosting]}`;
  return runFuseClock(request, {
    iam,
    lock: s3FuseLockStore(s3, lockBucket, lockKey),
    fuseArn,
    now: Date.now,
    sleep: (ms) => new Promise<void>((r) => setTimeout(r, ms)),
  });
}

export const fuseHandlerEks = (request: unknown) => handleFuseClock(request, "eks");
export const fuseHandlerEcs = (request: unknown) => handleFuseClock(request, "ecs");

async function handler(request: unknown, configured: "eks" | "ecs", context?: ApplierContext) {
  const unavailable = { ok: false, code: "APPLIER_EVIDENCE_UNREAD" } as const;
  let releaseWriter: Awaited<ReturnType<typeof acquireWriter>> = null;
  try {
    const builtInRoot = builtInRootBytes();
    if (builtInRoot === null) return unavailable;
    const root = builtInRoot;
    const region = lambdaRegion(process.env);
    const client = { region, credentials: lambdaCredentialSource(process.env), dispatch: dispatchWindowQuery };
    const { account } = await stsClient(client).getCallerIdentity();
    const timeLeftMs = () => context?.getRemainingTimeInMillis() ?? 0;
    const hostingReads = cloudFormationClient({ ...client, deadlineMs: 2500 });
    const installation = await readInstallationHosting(hostingReads, timeLeftMs);
    if (installation.hosting === "unread")
      return { ok: false, code: "APPLIER_HOSTING_UNREAD", detail: installation.detail };
    const { hosting, base } = installation;
    if (configured !== hosting) {
      const data = {
        ok: false,
        code: "APPLIER_BOOTSTRAP_CLOSE_HOSTING",
        since: Date.now(),
        unchanged: false,
        configured,
        installation: hosting,
        inputs: sha256(JSON.stringify([base.stackId, configured, hosting])),
      };
      return {
        ok: false,
        code: data.code,
        data,
        detail: `Applier hosting is ${configured} and installation hosting is ${hosting}. Resume from the administrator session with \`${latestBaseUpdateCommand()}\`.`,
      };
    }
    const installId = base.parameters.find(({ key }) => key === "InstallId")?.value ?? "";
    if (!/^[a-z2-7]{8}$/.test(installId) || !ACCOUNT.test(account)) return unavailable;
    const initialVersion = base.parameters.find(({ key }) => key === "DeployJournalVersion")?.value;
    const deployRole = deployRoleArnOf({
      partition: "aws",
      account,
      ...(initialVersion ? { deployRoleSuffix: "V2" } : {}),
    });
    const outputs = (base.outputs ?? []).filter(({ key }) => key === "DeployRoleArn");
    if (outputs.length !== 1 || outputs[0]?.value !== deployRole || base.roleArn !== null) return unavailable;
    // Regional stacks use the home base's role. Their own Region need not have a base stack.
    const deployment = { installId, roleArn: deployRole };
    const cfnIn = (targetRegion: string) => ({
      ...cloudFormationClient({ ...client, region: targetRegion }),
      deployment,
    });
    const cfn = cfnIn(region);
    const s3 = s3Client({ ...client, expectedBucketOwner: account, transport: applierS3Transport });
    const windowInvocation = {
      s3,
      scope: { install: installId, region, account, partition: "aws" },
      context: { getRemainingTimeInMillis: () => lambdaRemainingTime(context) },
      credentials: client.credentials,
    };
    const closeInvocation = initialVersion ? prepareLambdaWindow(windowInvocation) : undefined;
    const iam = iamClient({ ...client, transport: windowIamTransport() });
    const reader = evidenceReader(
      stsClient(client),
      { ...client, transport: applierS3Transport },
      { account, installId },
    );
    const aliases = { aliases: lambdaClient(client), versions: lambdaVersionsClient(client) };
    const bucket = `wardensec-templates-${account}-${region}-${installId}`;
    const journalBucket = `wardensec-apply-${account}-${region}-${installId}`;
    async function remember(key: string, bytes: Uint8Array) {
      const result = await s3.putObjectIfAbsent(journalBucket, key, bytes);
      if (!result.ok && result.reason !== "exists") throw new Error("applier evidence could not be recorded");
    }
    const get = async (key: string) => {
      try {
        return (await s3.getObject(bucket, key)).body;
      } catch (error) {
        if (error instanceof AwsError && error.status === 404) return null;
        throw error;
      }
    };
    const store = {
      get: releaseContent(get),
      async firstSeen(key: string) {
        const object = await s3.getObject(bucket, key, { maxBytes: 64 });
        return !isPinnedS3Version(object.versionId) || object.lastModified === null
          ? null
          : object.lastModified.getTime();
      },
      async list(prefix: string) {
        const keys: string[] = [];
        let token: string | undefined;
        for (let page = 0; page < 20; page++) {
          const result = await s3.listObjects(bucket, { prefix, continuationToken: token });
          keys.push(...result.entries.map((entry) => entry.key));
          if (!result.truncated) return keys;
          token = result.nextContinuationToken ?? undefined;
          if (token === undefined) break;
        }
        throw new Error("artifact listing did not settle");
      },
    };
    const clock = { now: Date.now, sleep: (ms: number) => new Promise<void>((done) => setTimeout(done, ms)) };
    const rawWindow = gateWindowPort({
      ...clock,
      iam,
      lambda: aliases.aliases,
      cfnIn,
      account,
      partition: "aws",
      random: randomBytes,
      policyScope: windowPolicyScope(hosting),
      ...(initialVersion ? { roleGeneration: "2" as const } : {}),
      reportFuseDrift: (notice) => reportGateFuseDrift("applier", notice),
      ...("legacy" in installation ? { legacyHosting: true } : {}),
    });
    const legacy = {
      port: journalWindowPort(rawWindow, windowJournal(s3, `wardensec-release-${account}-${installId}`)),
      timeLeftMs,
      handoff: undefined,
    };
    async function windowOf(id: string | undefined, verify: () => Promise<boolean>) {
      if (!initialVersion) return legacy;
      if (id === undefined || !/^[a-f0-9]{64}$/.test(id) || !(await verify()))
        throw new Error("The serial applier deployment approval is unreadable.");
      const run = serialRunId(id);
      const store = await lambdaCloseWindow({
        raw: rawWindow,
        cfn,
        iam,
        ...windowInvocation,
        ...(closeInvocation === undefined ? {} : { invocation: closeInvocation }),
        nextRun: { run, plan: id },
        async verifyApproval(binding) {
          const ledger = binding.run === run && binding.plan === id && (await verifyOnce(verify));
          if (!ledger) throw new Error("The applier deployment approval changed.");
          const state = ledger.folded();
          if (state.status !== "folded" || state.degraded !== null || removalStarted(state))
            throw new Error("The applier deployment approval can no longer be verified.");
          const decision = state.decisions.find(({ body_sha256 }) => body_sha256 === id);
          const expires =
            decision?.defend_activation_expires_ms ??
            decision?.defend_preparation_expires_ms ??
            Number.MAX_SAFE_INTEGER;
          return { id, expires };
        },
      });
      await store.settle();
      return { port: { ...rawWindow, openingPort: store.writer }, timeLeftMs, handoff: store.handoff };
    }
    const generations = authorityReader(async (generation) => {
      const ledger = `wardensec-authority-${account}-${installId}-g${generation}`;
      const { input } = await readAuthority({
        hub: ledgerSource(s3, ledger),
        tags: {
          async roleTags() {
            const tags = await collectPages((token) => iam.listRoleTags("Wardensec-Hub-ReadOnly", token), {
              maxPages: 50,
              maxItems: 50,
            });
            return Object.fromEntries(tags.map(({ key, value }) => [key, value]));
          },
        },
        mailbox: null,
        checkpoint: null,
        bucket: { name: ledger, generation: Number(generation) },
        sts_account_id: account,
        trust: { models: [] },
      });
      return input;
    });
    const { readLedger, verifyOnce, stocked } = ledgerReader(
      { get },
      root,
      generations,
      async () => (await cfn.describeStacks(STACK_NAMES.hub, null)).items[0]?.parameters,
      () => trustedLedgerBounds(() => stsClient(client).getCallerIdentity(), account),
    );

    function legacyBlocks(intent: DeploymentIntent, hash: string, approval: string, requireQuiet = false) {
      return legacyClaimBlocks(
        s3,
        journalBucket,
        intent,
        hash,
        approval,
        async () => {
          const ledger = await readLedger();
          const state = fold(ledger.input, ledger.now);
          const decision = state.decisions.find((row) => row.body_sha256 === approval);
          if (state.degraded !== null || !decision) throw new Error("could not verify legacy claim authority");
          return decision.lm;
        },
        requireQuiet
          ? async () => (await trustedLedgerBounds(() => stsClient(client).getCallerIdentity(), account)).early
          : undefined,
      );
    }
    async function claimState(intent: DeploymentIntent, approval: string) {
      const hash = deploymentIntentSha256(intent);
      const read = async (key: string) => (await readApplierJournalObject(s3, journalBucket, key, 4096))?.body;
      const refusal = await read(refusalKey(approval, hash));
      if (refusal) {
        if (claimDisposition(refusal, approval, intent) !== "refused") throw new Error("unread refusal");
        return { refusal: refusal.toString("utf8") };
      }
      const claim = await read(submissionKey(approval, hash));
      if (claim) {
        const disposition = claimDisposition(claim, approval, intent);
        return disposition === "refused" ? { refusal: claim.toString("utf8") } : disposition;
      }
      if (!(await legacyBlocks(intent, hash, approval, true))) return "absent" as const;
      if (intent.target.kind === "stack" && (await read(deploymentAttemptKey(hash)))) return "unknown" as const;
      if (intent.target.kind === "member-instances" && (await read(`claims/applied/${approval}/${hash}.json`)))
        return "unknown" as const;
      return "legacy" as const;
    }
    async function expiredActivation(approval: string) {
      const ledger = await readLedger();
      const state = fold(ledger.input, ledger.now);
      if (state.status !== "folded" || state.degraded !== null || state.defend.on?.by !== approval) return null;
      const row = state.decisions.find((d) => d.body_sha256 === approval && d.status === "applied");
      const envelope = walkObjects(ledger.input.hub, ledger.input.mailbox, ledger.input.capped).hub.find(
        (r) => r.seq === row?.seq && sha256(r.record.body_c14n) === approval,
      );
      const body = envelope && readBody(envelope.record.body_c14n);
      const stage = body?.ok ? readDefendDeployment(body.body.defend_deployment) : null;
      if (stage?.stage !== "activate" || ledger.now.early < stage.expires_ms) return null;
      return { commitment: stage.deployment_intents_sha256, preparation: stage.preparation_sha256 };
    }
    const scopeBodies = new Map<string, ReturnType<typeof signedScopeBody>>();
    const approvalTimes = new Map<string, number>();
    async function scopeBody(approval: string) {
      const known = scopeBodies.get(approval);
      if (known) return known;
      const ledger = await readLedger(),
        state = fold(ledger.input, ledger.now),
        body = signedScopeBody(state, ledger.input, approval);
      const decision = state.decisions.find(
        (row) => row.body_sha256 === approval && row.source === "hub" && row.seq !== null,
      );
      if (!decision) throw Error("missing approval time");
      approvalTimes.set(approval, decision.lm);
      scopeBodies.set(approval, body);
      return body;
    }
    async function verifiedIndex(approval: string, bytes: Buffer) {
      return boundOutcomeIndex(bytes, approval, await scopeBody(approval));
    }
    const observe = (query: object) =>
      deploymentOutcomeRequest(
        query,
        account,
        region,
        installId,
        s3,
        cfnIn,
        async () => (await trustedLedgerBounds(() => stsClient(client).getCallerIdentity(), account)).early,
        claimState,
        async (approval, intent) => {
          const ledger = await readLedger();
          return deploymentRetired(ledger.input, ledger.now, approval, intent);
        },
        verifiedIndex,
        async (approval, hash, bytes) => {
          const proof = JSON.parse(bytes.toString());
          if (
            !Array.isArray(proof.scopes) ||
            proof.scopes.length > 3 ||
            !bytes.equals(rejectedScopeBytes(approval, proof.scopes))
          )
            throw Error("invalid admission refusal");
          const body = await scopeBody(approval);
          const hashes = scopeUnion(approvedScopeLists(body, proof.scopes));
          if (
            hashes.length <= MAX_APPROVAL_INTENTS ||
            !hashes.includes(hash) ||
            (await journalObject(outcomeIndexKey(approval), 64 * 1024))
          )
            throw Error("unverified admission refusal");
          return hashes.length;
        },
      );
    const reserveWrite = () => {
      if (context && context.getRemainingTimeInMillis() <= 2 * DEFAULT_DEADLINE_MS + 1000)
        throw Error("remaining time reserved for closure");
    };
    const readForClosure = (key: string, max?: number) => {
      reserveWrite();
      return journalObject(key, max);
    };
    const hasLegacy = async (approval: string, hash: string) => {
      const stack = await legacyClaimEntry(s3, journalBucket, `claims/${hash}.json`, reserveWrite);
      if (stack) {
        const signed = approvalTimes.get(approval);
        if (signed === undefined || legacyStackClaimMayBelong(stack.lastModified.getTime(), signed)) return true;
      }
      return Boolean(await legacyClaimEntry(s3, journalBucket, `claims/${approval}/${hash}.json`, reserveWrite));
    };
    const takeSlot = () =>
      acquireWriter(
        s3,
        journalBucket,
        async () => (await trustedLedgerBounds(() => stsClient(client).getCallerIdentity(), account)).early,
      );
    const finalRead = (query: object) =>
      finalObservation(() => observe(query), takeSlot, readForClosure, remember, clock.now, hasLegacy, verifiedIndex);
    if (request && typeof request === "object" && "op" in request && request.op === "verify-unsent") {
      return await verifyUnsentBatch(
        request,
        expiredActivation,
        async (approval, intent) => {
          const result = await finalRead({
            op: "outcome",
            approval_sha256: approval,
            intent: canonicalJson(intent as unknown as Json),
            verify_start: true,
          });
          return "outcome" in result ? result : {};
        },
        remember,
      );
    }
    if (request && typeof request === "object" && "op" in request && request.op === "outcome")
      return peerOutcome(await finalRead(request));
    const statusProbe =
      request !== null && typeof request === "object" && "op" in request && request.op === "bootstrap-close-status";
    if (statusProbe && Object.keys(request).length !== 1) return { ok: false, code: "APPLIER_REQUEST_INVALID" };
    if (!statusProbe) {
      releaseWriter = await takeSlot();
      if (releaseWriter === null) return { ok: false, code: "APPLIER_BUSY" };
    }
    const writerSlot = () => {
      if (releaseWriter === null) throw new Error("The applier request has no journal writer.");
      return releaseWriter.slot;
    };
    let newlyRecorded: { hash: string; operation: Denial["operation"]; resource: string; token: string } | undefined;
    let denied: Denial | undefined;
    async function dispatch<T>(
      operation: Denial["operation"],
      resource: string | undefined,
      token: string,
      send: () => Promise<T>,
    ) {
      const first = newlyRecorded;
      newlyRecorded = undefined;
      try {
        return await send();
      } catch (error) {
        if (
          first &&
          first.hash === freshClaim &&
          first.operation === operation &&
          first.resource === resource &&
          first.token === token
        ) {
          denied = dispatchDenial(error, operation, first.resource, token) ?? undefined;
          if (denied && signedIntent) await closeApproval(signedIntent, "APPLIER_CHANGE_SET_FAILED");
        }
        throw error;
      }
    }
    async function writeStack(
      targetRegion: string,
      stillApproved: () => Promise<boolean>,
      write: (writer: StackWriter) => Promise<"applied" | "unchanged" | "refused">,
      beforeSend?: (stackId: string, token: string, arn: string) => Promise<void>,
      fixedToken?: string,
      closeApproval?: { id: string; verify: () => Promise<boolean> },
    ): Promise<"applied" | "unchanged" | "refused"> {
      const open = await windowOf(closeApproval?.id, closeApproval?.verify ?? stillApproved);
      const lease = await openWindow(open.port, "gate");
      if (!lease.ok) return "refused";
      const targetCfn = cfnIn(targetRegion);
      // The serial dispatcher already invokes its exact approval on every read and write.
      // Keep an additional guard only when the stack has a distinct dispatch condition.
      const covered = initialVersion && closeApproval?.verify === stillApproved;
      const approved =
        initialVersion && fixedToken
          ? () => windowContext.exit(async () => (await verifyOnce(stillApproved)) !== null)
          : stillApproved;
      try {
        return await withWindowDispatch(
          open.port,
          lease.lease,
          () =>
            write({
              deployRoleArn: deployRole,
              cfn: applierStackPort(targetCfn),
              clock,
              artifactRegion: region,
              stillApproved: approved,
              async execute(arn, name) {
                // The signed submission names a stack ARN. Reserve that same incarnation in
                // the serial marker, then compare the held proposal again at the send boundary.
                const proposed = initialVersion && fixedToken ? await targetCfn.describeChangeSet(arn, null) : null;
                if (
                  proposed &&
                  (proposed.changeSetId !== arn ||
                    proposed.stackName !== name ||
                    !proposed.stackId.startsWith(`arn:aws:cloudformation:${targetRegion}:${account}:stack/${name}/`))
                )
                  throw new Error("The proposed stack does not match the approved target.");
                let exactStack: string | undefined = proposed?.stackId;
                const execution = await applyWindowOf(
                  open,
                  {
                    canDispatch: approved,
                    execute: (id, token, stackId) =>
                      executeApprovedChangeSet(
                        () =>
                          dispatch("ExecuteChangeSet", exactStack ?? stackId, token, () =>
                            targetCfn.executeChangeSet(id, token, exactStack ?? stackId),
                          ),
                        approved,
                      ),
                    async observeExecute(ref) {
                      const stack = exactStack ?? ref.exact?.stackId;
                      if (!stack) return null;
                      const events = await collectPages((token) => targetCfn.describeStackEvents(stack, token), {
                        maxPages: 10,
                        maxItems: 1000,
                      });
                      return events.some((event) => event.stackId === stack && event.clientRequestToken === ref.token)
                        ? ref.token
                        : null;
                    },
                    async read(ref) {
                      const stack = (await cfnIn(ref.region).describeStacks(ref.stack, null)).items[0];
                      return stack
                        ? { status: stack.stackStatus, updated: stack.lastUpdatedTime?.getTime() ?? null }
                        : null;
                    },
                    regionOf: () => targetRegion,
                    submissionToken: fixedToken,
                  },
                  initialVersion ? lease.lease : undefined,
                )();
                if (!execution.ok) throw new Error("deploy window refused");
                try {
                  await execution.execute(
                    arn,
                    name,
                    proposed && fixedToken
                      ? { stackId: proposed.stackId, owner: installId, token: fixedToken }
                      : undefined,
                    beforeSend === undefined
                      ? undefined
                      : async (token) => {
                          const held = await targetCfn.describeChangeSet(arn, null);
                          if (held.changeSetId !== arn || (proposed && held.stackId !== proposed.stackId))
                            throw new Error("the change set moved before execution");
                          exactStack = held.stackId;
                          await beforeSend(held.stackId, token, arn);
                          const live = (await targetCfn.describeStacks(name, null)).items[0];
                          if (
                            live?.stackId === held.stackId &&
                            /^(?:UPDATE|CREATE|UPDATE_ROLLBACK)_COMPLETE$/.test(live.stackStatus) &&
                            (await targetCfn.getStackPolicy(name)) === null
                          ) {
                            if (!(await approved()))
                              throw new Error("the stack approval changed before setting its policy");
                            await guardedCloudFormationSend({
                              operation: "SetStackPolicy",
                              target: held.stackId,
                              send: () => targetCfn.setPermissiveStackPolicy(name),
                              read: async () =>
                                (await targetCfn.getStackPolicy(name)) === PERMISSIVE_STACK_POLICY
                                  ? { accepted: undefined }
                                  : null,
                              sleep: clock.sleep,
                            });
                          }
                        },
                  );
                } finally {
                  await execution.close();
                }
              },
            }),
          covered
            ? undefined
            : async () => {
                if (!(await approved())) throw new Error("The stack approval changed before dispatch.");
              },
        );
      } finally {
        if (!lease.lease.verificationFailure) {
          const status = initialVersion && lease.lease.marker ? await rawWindow.stackStatus(lease.lease.marker) : null;
          if (open.handoff && status?.endsWith("_IN_PROGRESS")) await open.handoff(lease.lease);
          else
            await closeWindow(
              open.port,
              lease.lease,
              initialVersion ? { settled: !status?.endsWith("_IN_PROGRESS") } : {},
            );
        }
      }
    }

    if (request && typeof request === "object" && "op" in request && request.op === "continue-rollback") {
      const refuse = { ok: false, code: "APPLIER_ROLLBACK_UNPROVEN" };
      if (
        Object.keys(request).length !== 3 ||
        !("stack" in request) ||
        typeof request.stack !== "string" ||
        !("region" in request) ||
        typeof request.region !== "string" ||
        !REGION.test(request.region) ||
        !applierStackScope({ kind: "stack", name: request.stack }, request.region, region)
      )
        return refuse;
      const scope = {
        account,
        region: request.region,
        stack: request.stack,
        role: deployRole,
      };
      const targetCfn = cfnIn(scope.region);
      const founded = async () => {
        const ledger = await readLedger();
        const state = fold(ledger.input, ledger.now);
        return state.status === "folded" && state.degraded === null && state.genesis !== null && !removalStarted(state);
      };
      if (!(await founded().catch(() => false))) return refuse;
      const evidence = async (key: string) =>
        (await readApplierJournalObject(s3, journalBucket, key, 1024))?.body ?? null;
      const known = await rollbackTarget(targetCfn, evidence, scope);
      if (known === null) return refuse;
      const plan = serialDigest(["continue-rollback", known.stackId, known.token, known.beforeSha256]);
      const window = await windowOf(plan, founded);
      const execution = await applyWindowOf(window, {
        ...(initialVersion ? { rollbackOwner: installId } : {}),
        canDispatch: founded,
        execute: (stackId, token) =>
          executeRecordedRollback(
            () => remember(rollbackAttemptKey(stackId, token), attemptProof(stackId, known.beforeSha256)),
            founded,
            () =>
              guardedCloudFormationSend({
                operation: "ContinueUpdateRollback",
                target: stackId,
                send: () => targetCfn.continueUpdateRollback(stackId, token, scope.role),
                read: async () => {
                  const live = (await targetCfn.describeStacks(scope.stack, null)).items[0];
                  if (live?.stackId !== stackId) return null;
                  return live.stackStatus === "UPDATE_ROLLBACK_IN_PROGRESS" ||
                    live.stackStatus === "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS" ||
                    live.stackStatus === "UPDATE_ROLLBACK_COMPLETE"
                    ? { accepted: undefined }
                    : null;
                },
                sleep: clock.sleep,
              }),
          ),
        async read(ref) {
          const live = (await targetCfn.describeStacks(ref.stack, null)).items[0];
          return live ? { status: live.stackStatus, updated: live.lastUpdatedTime?.getTime() ?? null } : null;
        },
        regionOf: () => scope.region,
      })();
      if (!execution.ok) return refuse;
      try {
        await execution.execute(known.stackId, scope.stack, undefined, async () => {
          const held = await rollbackTarget(targetCfn, evidence, scope);
          if (
            !(await founded()) ||
            held?.stackId !== known.stackId ||
            held.token !== known.token ||
            held.beforeSha256 !== known.beforeSha256
          )
            throw new Error("rollback evidence changed");
        });
        return { ok: true };
      } finally {
        await execution.close();
      }
    }

    if (
      request !== null &&
      typeof request === "object" &&
      "op" in request &&
      (request.op === "close-bootstrap" || request.op === "bootstrap-close-status") &&
      Object.keys(request).length === 1
    ) {
      const adopted = async () => {
        const ledger = await readLedger();
        const state = fold(ledger.input, ledger.now);
        if (state.status !== "folded" || state.degraded !== null || state.genesis === null || removalStarted(state))
          return null;
        const release = state.trust.adopted?.release_sha256;
        const approval =
          state.decisions.filter(({ kind, status }) => kind === "release.adopt" && status === "applied").at(-1)
            ?.body_sha256 ?? state.genesis.commitment;
        return release === undefined ? null : { release, approval };
      };
      const current = await adopted().catch(() => null);
      if (current === null) return { ok: false, code: "APPLIER_APPROVAL_MISSING" };
      const releaseSha256 = current.release;
      const closeProof = {
        id: current.approval,
        verify: async () => {
          const fresh = await adopted();
          return fresh?.release === releaseSha256 && fresh.approval === current.approval;
        },
      };
      const checked = await verifyStocked(store, releaseSha256, root);
      const stack = STACK_NAMES.gate;
      const name = `${stack}.yaml`;
      const file = checked.ok ? checked.release.text.files.find((row) => row.name === name) : undefined;
      const canon = checked.ok ? checked.release.text.canon.find((row) => row.name === name) : undefined;
      if (!file || !canon) return unavailable;
      const { key } = deploymentTemplateLocation({
        account,
        installId,
        storeRegion: region,
        stack,
        sha256: file.sha256,
        version: "",
      });
      const object = await s3.getObject(bucket, key);
      if (object.versionId === null || !fileMatches(name, object.body, file)) return unavailable;
      const version = object.versionId;
      const scope = { account, region, target: { kind: "stack", name: stack } } as const;
      const before = await readStartingState(cfn, scope);
      if (before === null || before.stack_id === null || before.template_sha256 !== canon.sha256) return unavailable;
      if (before.parameters.GateBootstrap === "no") {
        if (initialVersion) await windowOf(closeProof.id, closeProof.verify);
        const held = await cfn.describeStacks(before.stack_id, null);
        const live = held.items[0];
        return held.next === null &&
          held.items.length === 1 &&
          live?.stackId === before.stack_id &&
          /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(live.stackStatus) &&
          live.parameters.some(({ key, value }) => key === "GateBootstrap" && value === "no")
          ? { ok: true }
          : { ok: false, code: "APPLIER_BUSY" };
      }
      const artifact = { file, canon, bytes: object.body, version };
      const intent = bootstrapCloseIntent({ account, region, installId, releaseSha256 }, before, artifact);
      const rememberCloseRefusal = async (code: BootstrapCloseRefusal["code"], details: unknown) => {
        const fingerprint = sha256(
          JSON.stringify([current.approval, releaseSha256, startingStateSha256(before), version, code, details]),
        );
        if (request.op === "bootstrap-close-status") {
          return {
            ok: false,
            code,
            data: { ok: false, code, since: clock.now(), unchanged: false, inputs: fingerprint },
          };
        }
        const key = `claims/configurations/bootstrap-close/${fingerprint}`;
        const read = async () => {
          const held = await readApplierJournalObject(s3, journalBucket, key, 512);
          if (held === null) return null;
          const prior = readBootstrapCloseRefusal(held.body);
          if (prior?.code !== code || prior.unchanged) throw new Error("Invalid bootstrap closure refusal");
          return prior;
        };
        const prior = await read();
        if (prior !== null) return { ok: false, code, data: { ...prior, unchanged: true } };
        const refusal = { ok: false, code, since: clock.now(), unchanged: false, inputs: fingerprint };
        await remember(key, Buffer.from(JSON.stringify(refusal)));
        const saved = await read();
        if (saved === null) return unavailable;
        return { ok: false, code, data: { ...saved, unchanged: saved.since !== refusal.since } };
      };
      if (intent === null) return await rememberCloseRefusal("APPLIER_BOOTSTRAP_CLOSE_INPUTS", null);
      const policyScope = windowPolicyScope(hosting);
      const tags = await legacy.port.roleTags();
      try {
        hostingPolicyArns(legacy.port.policyArns, tags, { hosting: policyScope, legacy: "legacy" in installation });
      } catch (error) {
        if (error instanceof WindowHostingUnread)
          return { ok: false, code: "APPLIER_HOSTING_UNREAD", detail: error.message };
        if (error instanceof WindowHostingMismatch)
          return await rememberCloseRefusal("APPLIER_BOOTSTRAP_CLOSE_HOSTING", [
            policyScope,
            tags["wardensec:hosting"],
          ]);
        throw error;
      }
      const stillApproved = async () => {
        const fresh = await adopted();
        if (fresh?.release !== releaseSha256 || fresh.approval !== current.approval) return false;
        const held = await readStartingState(cfn, scope);
        return held !== null && startingStateSha256(held) === intent.before_sha256;
      };
      if (request.op === "bootstrap-close-status") return { ok: true };
      const result = await writeStack(
        region,
        stillApproved,
        (writer) =>
          applyVerifiedStack(writer, intent, artifact, [], (rows, evidence) =>
            bootstrapCloseRows(rows, evidence, before.parameters.Hosting === "ecs"),
          ),
        undefined,
        undefined,
        closeProof,
      );
      return result === "refused" ? { ok: false, code: "APPLIER_BOOTSTRAP_CLOSE_REFUSED" } : { ok: true };
    }
    if (
      request !== null &&
      typeof request === "object" &&
      "op" in request &&
      request.op === "reconcile-regional-audit"
    ) {
      if (
        Object.keys(request).length !== 2 ||
        !("region" in request) ||
        typeof request.region !== "string" ||
        !REGION.test(request.region) ||
        request.region === region
      ) {
        return { ok: false, code: "APPLIER_REQUEST_INVALID" };
      }
      const targetRegion = request.region;
      const stackName = memberAuditName(targetRegion);
      if (stackName === null) return { ok: false, code: "APPLIER_REQUEST_INVALID" };
      const auditScope = { account, homeRegion: region, installId, targetRegion };
      const approved = await approvedRegionalAuditConfig(readLedger, cfn, auditScope).catch(() => null);
      if (approved === null) return { ok: false, code: "APPLIER_APPROVAL_MISSING" };
      const checked = await verifyStocked(store, approved.releaseSha256, root);
      const file = checked.ok
        ? checked.release.text.files.find((row) => row.name === REGIONAL_AUDIT_TEMPLATE)
        : undefined;
      const canon = checked.ok
        ? checked.release.text.canon.find((row) => row.name === REGIONAL_AUDIT_TEMPLATE)
        : undefined;
      if (!file || !canon) return unavailable;
      const targetCfn = cfnIn(targetRegion);
      const expected = { parameters: approved.parameters, templateCanonSha256: canon.sha256 };
      const inspectScope = {
        account,
        targetRegion,
        installId,
        ...(initialVersion ? { deployRoleSuffix: "V2" as const } : {}),
      };
      let targetState = await inspectRegionalAuditTarget(targetCfn, inspectScope, expected);
      if (targetState.kind === "complete") {
        const rules = await regionalAuditRulesState(eventsClient({ ...client, region: targetRegion }), {
          account,
          partition: "aws",
          targetRegion,
        }).catch(() => null);
        if (rules === "present") return { ok: true, state: "already-current" };
        if (rules === null) return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
        targetState = { kind: "drifted", stackId: targetState.stackId };
      }
      if (
        targetState.kind !== "absent" &&
        targetState.kind !== "review_in_progress" &&
        targetState.kind !== "drifted"
      ) {
        return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
      }
      const repair = targetState.kind === "drifted";
      const repairStackId = targetState.kind === "drifted" ? targetState.stackId : null;
      const { key } = deploymentTemplateLocation({
        account,
        installId,
        storeRegion: region,
        stack: stackName,
        sha256: file.sha256,
        version: "",
      });
      const object = await s3.getObject(bucket, key);
      if (object.versionId === null || !fileMatches(REGIONAL_AUDIT_TEMPLATE, object.body, file)) return unavailable;
      const artifact = { file, canon, bytes: object.body, version: object.versionId };
      const intentScope = {
        account,
        region: targetRegion,
        target: { kind: "stack", name: stackName },
      } as const;
      const before = repair ? await readStartingState(targetCfn, intentScope, installId, true) : undefined;
      if (repair && (before === undefined || before === null || before.stack_id !== repairStackId))
        return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
      const intent = regionalAuditIntent(
        { account, targetRegion, installId, releaseSha256: approved.releaseSha256 },
        approved.parameters,
        artifact,
        before ?? undefined,
      );
      if (intent === null) return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
      const expectedParams = canonicalJson(approved.parameters as unknown as Json);
      const verifyAuditApproval = async () => {
        const again = await approvedRegionalAuditConfig(readLedger, cfn, auditScope).catch(() => null);
        return (
          again?.releaseSha256 === approved.releaseSha256 &&
          canonicalJson(again.parameters as unknown as Json) === expectedParams
        );
      };
      const stillApproved = async () => {
        const again = await approvedRegionalAuditConfig(readLedger, cfn, auditScope).catch(() => null);
        if (
          again === null ||
          again.releaseSha256 !== approved.releaseSha256 ||
          canonicalJson(again.parameters as unknown as Json) !== expectedParams
        ) {
          return false;
        }
        if (repair) {
          const held = await readStartingState(targetCfn, intentScope, installId, true).catch(() => null);
          return held !== null && startingStateSha256(held) === intent.before_sha256;
        }
        const held = await inspectRegionalAuditTarget(targetCfn, inspectScope, expected).catch(
          () => ({ kind: "unowned" }) as const,
        );
        return held.kind === "absent" || held.kind === "review_in_progress";
      };
      let repairRowsRejected = false;
      const result = await writeStack(
        targetRegion,
        stillApproved,
        (writer) =>
          applyVerifiedStack(writer, intent, artifact, [], (rows, evidence) => {
            if (!repair) return regionalAuditChangesMatch(rows);
            const ok = regionalAuditRepairChangesMatch(rows);
            if (!ok && evidence.refusals.length === 0) repairRowsRejected = true;
            return ok;
          }),
        undefined,
        undefined,
        {
          id: sha256(JSON.stringify([approved.releaseSha256, targetRegion, expectedParams])),
          verify: verifyAuditApproval,
        },
      );
      // Report rebuild-required only when in-place repair is proved insufficient (empty change set or disallowed
      // rows) and the verified owned stack still matches the exact expected identity and starting state.
      if (
        repair &&
        repairStackId !== null &&
        (result === "unchanged" || (result === "refused" && repairRowsRejected))
      ) {
        if (await stillApproved()) {
          return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REBUILD_REQUIRED", stackId: repairStackId };
        }
        return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
      }
      if (result === "refused" || (repair && result !== "applied"))
        return { ok: false, code: "APPLIER_REGIONAL_AUDIT_REFUSED" };
      return { ok: true, state: result };
    }
    let release: VerifiedRelease | null = null;
    let edgeSwitch = false;
    const reconcile =
      request !== null && typeof request === "object" && "op" in request && request.op === "reconcile-member";
    let signedRequest = request;
    if (reconcile) {
      if (!("plan" in request) || Object.keys(request).length !== 2)
        return { ok: false, code: "APPLIER_REQUEST_INVALID" };
      const plan = deploymentRequest(request.plan);
      if (plan === null || readDeploymentIntent(plan.intent)?.target.kind !== "member-instances")
        return { ok: false, code: "APPLIER_REQUEST_INVALID" };
      signedRequest = plan;
    }
    const appliedKey = (hash: string) => `claims/applied/${deploymentRecord}/${hash}.json`;
    const pendingKey = (hash: string) => `claims/member-pending/${deploymentRecord}/${hash}.json`;
    const memberOperation = (intent: DeploymentIntent) => memberOperationId(intent, undefined, deploymentRecord);
    const memberReceipt = (hash: string, id: string, operation: string) =>
      Buffer.from(canonicalJson({ v: 2, intent_sha256: hash, stackset_id: id, operation }));
    const signedDeployment = deploymentRequest(signedRequest);
    const deploymentRecord = signedDeployment?.approval_sha256;
    const rememberOutcome = async (
      intent: DeploymentIntent,
      resource: string,
      token: string | null,
      template: string,
      call?: RecordedCall,
    ) => {
      if (deploymentRecord === undefined) throw new Error("deployment approval is missing");
      const key = (token === null ? outcomeKey : outcomeAttemptKey)(deploymentRecord, deploymentIntentSha256(intent));
      const bytes = outcomeBytes(deploymentRecord, intent, writerSlot(), resource, token, template);
      const wrote = await s3.putObjectIfAbsent(journalBucket, key, call ? recordedAttempt(bytes, call) : bytes);
      if (!wrote.ok) throw new Error("applier outcome attempt was already recorded or could not be stored");
      if (call && token)
        newlyRecorded = { hash: deploymentIntentSha256(intent), operation: call.operation, resource, token };
    };
    async function rememberStackGuards(
      intent: DeploymentIntent,
      approval: string,
      stackId: string,
      token: string,
      template: string,
      staged: boolean,
    ) {
      if (staged)
        await remember(
          defendStackAttemptKey(approval, deploymentIntentSha256(intent)),
          Buffer.from(canonicalJson({ stack: stackId, token })),
        );
      const after = startingStateSha256({
        stack_id: stackId,
        template_sha256: template,
        parameters: intent.parameters,
      });
      await remember(signedConfigurationKey(stackId, after), signedConfiguration(stackId, after));
      await remember(rollbackAttemptKey(stackId, token), attemptProof(stackId, intent.before_sha256));
      await remember(deploymentAttemptKey(deploymentIntentSha256(intent)), deploymentAttempt(stackId, token, after));
    }
    const defendScope = { account, region, install_id: installId };
    async function readDefend() {
      const held = await cfn.describeStacks(STACK_NAMES.defend, null);
      return held?.next === null && held.items.length === 1 ? held.items[0] : undefined;
    }
    async function journalObject(key: string, maxBytes = 8192) {
      const held = await readApplierJournalObject(s3, journalBucket, key, maxBytes);
      return held === null ? null : Buffer.from(held.body);
    }
    const proposalReceipt = (key: string) => journalObject(key, 512 * 1024);
    async function acknowledgedProposal(key: string): Promise<{ arn: string; stackId: string } | undefined> {
      const body = await journalObject(`${key}.accepted`);
      if (body === null) return undefined;
      const parsed: unknown = JSON.parse(body.toString());
      if (
        !parsed ||
        typeof parsed !== "object" ||
        !("arn" in parsed) ||
        !("stackId" in parsed) ||
        typeof parsed.arn !== "string" ||
        typeof parsed.stackId !== "string"
      )
        throw new Error("The accepted proposal receipt could not be read.");
      return { arn: parsed.arn, stackId: parsed.stackId };
    }
    async function signedStartingState(intent: DeploymentIntent) {
      const cloud = cfnIn(intent.region);
      const before = await readStartingState(cloud, intent);
      if (before || !deploymentRecord || !vacantStart(intent)) return before;
      const key = proposalKey(deploymentRecord, intent);
      const proposal = vacantProposalName(await proposalReceipt(key));
      if (!proposal) return null;
      await reconcileVacantChangeSet(
        cloud,
        intent,
        { StackName: intent.target.name, ChangeSetName: proposal, ClientToken: proposal },
        clock.sleep,
        await acknowledgedProposal(key),
      );
      return vacantStart(intent);
    }
    async function readStagedStack(intent: DeploymentIntent, createOnly: boolean): Promise<string | null> {
      if (!deploymentRecord || intent.target.kind !== "stack") return null;
      const targetCfn = cfnIn(intent.region);
      const name = intent.target.name;
      const file = deploymentTemplateFile(intent.target, intent.region);
      const signed = release?.text.canon.find((line) => line.name === file);
      const live = await readStartingState(targetCfn, intent);
      if (
        !live ||
        live.stack_id === null ||
        live.template_sha256 !== signed?.sha256 ||
        canonicalJson(live.parameters) !== canonicalJson(intent.parameters)
      )
        return null;
      const held = await targetCfn.describeStacks(live.stack_id, null);
      if (
        held.next !== null ||
        held.items.length !== 1 ||
        held.items[0]?.stackId !== live.stack_id ||
        !/^(CREATE|UPDATE)_COMPLETE$/.test(held.items[0].stackStatus)
      )
        return null;
      const attempt = await journalObject(defendStackAttemptKey(deploymentRecord, deploymentIntentSha256(intent)));
      if (attempt === null) {
        return !createOnly && startingStateSha256(live) === intent.before_sha256 ? live.stack_id : null;
      }
      const read = JSON.parse(attempt.toString()) as { stack?: string; token?: string };
      if (typeof read.token !== "string" || read.stack !== live.stack_id) return null;
      const events = await targetCfn.describeStackEvents(live.stack_id, null);
      return exactDefendStackEvent(live.stack_id, name, read.token, events.items, createOnly) ? live.stack_id : null;
    }

    async function readPrepared(intent: DeploymentIntent, planId: string) {
      if (!deploymentRecord) return false;
      const applied = await readStagedStack(intent, true);
      if (applied === null) return false;
      const stack = await readDefend();
      const outputs = readDefendAllocations(stack, defendScope);
      if (!stack || outputs === null || stack.stackId !== applied) return false;
      await remember(
        defendPreparationKey(deploymentRecord),
        defendPreparationBytes(defendScope, planId, applied, outputs),
      );
      return true;
    }

    async function activationIsCurrent(
      intent: DeploymentIntent,
      stage: Extract<DefendDeploymentApproval, { stage: "activate" }>,
      requireActive = intent.target.name !== STACK_NAMES.defend,
      update?: DefendUpdate,
    ) {
      const live = await readDefend();
      const key = defendPreparationKey(stage.preparation_sha256);
      if (live && (await journalObject(key)) === null) {
        const bytes = await journalObject(outcomeIndexKey(stage.preparation_sha256), 64 * 1024);
        const index = bytes && (await verifiedIndex(stage.preparation_sha256, bytes));
        const ledger = await readLedger();
        const signed = signedScopeBody(fold(ledger.input, ledger.now), ledger.input, stage.preparation_sha256);
        const preparation = signed.defend_deployment;
        const digest =
          preparation && typeof preparation === "object" && "deployment_intents_sha256" in preparation
            ? preparation.deployment_intents_sha256
            : null;
        const prepared = index && index.scopes.find((g) => deploymentIntentSetSha256(g) === digest);
        const hash = prepared?.length === 1 && index?.preparation === null ? prepared[0] : null;
        const final = hash && (await journalObject(outcomeKey(stage.preparation_sha256, hash)));
        const proof = hash && final ? parseOutcome(final, stage.preparation_sha256, hash) : null;
        const outputs = readDefendAllocations(live, defendScope);
        if (
          proof?.result === "applied" &&
          proof.operation === "stack" &&
          proof.resource === live.stackId &&
          proof.token &&
          outputs &&
          (await readStackOutcome(cfn, live.stackId, STACK_NAMES.defend, proof.token)) === "applied"
        ) {
          await remember(key, defendPreparationBytes(defendScope, stage.plan_id, live.stackId, outputs));
        }
      }
      return verifyDefendActivation({ live, scope: defendScope, stage, requireActive, receipt: journalObject, update });
    }

    let pendingMember: string | null = null;
    async function hasMemberReceipt(key: string, expected: Uint8Array) {
      const got = await journalObject(key, 1024);
      if (got === null) return false;
      if (!got.equals(expected)) throw new Error("unread member submission receipt");
      return true;
    }
    let freshClaim: string | undefined;
    const claim = deploymentClaim({
      fresh: (hash) => {
        freshClaim = hash;
      },
      s3,
      journalBucket,
      approvalFor: () => deploymentRecord,
      recovery: { read: journalObject, legacyBlocks },
      async startingStateSha256(intent) {
        if (intent.target.kind === "member-instances") {
          const file = release?.text.canon.find((item) => item.name === "wardensec-member-defend.yaml");
          return file === undefined ? null : ((await readMemberState(cfn, intent, file.sha256))?.before ?? null);
        }
        const before = await signedStartingState(intent);
        if (
          before !== null &&
          before.stack_id !== null &&
          intent.target.name === STACK_NAMES.hub &&
          intent.parameters.GenesisCommitment !== before.parameters.GenesisCommitment
        )
          return null;
        return before === null ? null : startingStateSha256(before);
      },
    });
    const closed = async () => {
      if (!deploymentRecord) return false;
      const bytes = await journalObject(closureKey(deploymentRecord), closureLimit);
      if (bytes) readClosure(bytes, deploymentRecord);
      return bytes !== null;
    };
    const closedResult = async () => {
      if (!signedDeployment) return unavailable;
      const result = await observe({
        op: "outcome",
        approval_sha256: deploymentRecord,
        intent: signedDeployment.intent,
      });
      if (!("outcome" in result)) return unavailable;
      if (result.outcome === "pending") return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
      if (!("closed" in result) || !result.closed) return unavailable;
      if (result.outcome === "applied" || result.outcome === "already-current")
        return {
          ok: false,
          code: "APPLIER_ALREADY_APPLIED",
          detail: "This change was applied by an earlier attempt. The approval is closed to further sends.",
        };
      if (["refused", "not-applied", "failed", "rolled-back"].includes(result.outcome))
        return { ok: false, code: result.closureCode ?? "APPLIER_PAGER_ROUTE_REQUIRED" };
      return unavailable;
    };
    if (await closed()) return await closedResult();
    const approvalClosed = new Error("Approval closed to further sends");
    async function closeApproval(intent: DeploymentIntent, code: ClosingCode): Promise<never> {
      if (!signedDeployment) throw Error("missing signed approval");
      const bytes = await readForClosure(outcomeIndexKey(signedDeployment.approval_sha256), 64 * 1024);
      if (
        !scopeHashes ||
        !bytes ||
        canonicalJson((await verifiedIndex(signedDeployment.approval_sha256, bytes)).intents) !==
          canonicalJson([...scopeHashes])
      )
        throw Error("signed scope missing before closure");
      await sealApproval(
        signedDeployment.approval_sha256,
        deploymentIntentSha256(intent),
        code,
        scopeHashes,
        freshClaim,
        clock.now(),
        readForClosure,
        remember,
        denied,
        (hash) => hasLegacy(signedDeployment.approval_sha256, hash),
      );
      throw approvalClosed;
    }
    let scopeHashes: readonly string[] | undefined;
    const signedIntent = signedDeployment && readDeploymentIntent(signedDeployment.intent);
    return await applyDeploymentRequest(
      {
        account,
        installId,
        closeApproval,
        async accountRole() {
          const org = await organizationsClient(client).describeOrganization();
          return org === null ? "standalone" : org.managementAccountId === account ? "management" : "member";
        },
        async bindScope(approval, decision) {
          if (!decision.scopes) throw Error("unverified complete approval");
          const hashes = scopeUnion(decision.scopes);
          const preparation =
            decision.defendDeployment?.stage === "activate" ? decision.defendDeployment.preparation_sha256 : null;
          const key = outcomeIndexKey(approval);
          if (hashes.length > MAX_APPROVAL_INTENTS) {
            if (await journalObject(key, 64 * 1024))
              throw Error("existing approval index cannot prove capacity rejection");
            const bytes = rejectedScopeBytes(approval, decision.scopes);
            if (bytes.length > 64 * 1024) throw Error("scope proof too large");
            await remember(rejectedScopeKey(approval), bytes);
            if (!(await journalObject(rejectedScopeKey(approval), 64 * 1024))?.equals(bytes))
              throw Error("inconsistent rejected scope");
            return false;
          }
          const bytes = outcomeIndexBytes(approval, hashes, preparation, decision.scopes);
          const prior = await journalObject(key, 64 * 1024);
          if (!prior) await remember(key, bytes);
          const held = prior ?? (await journalObject(key, 64 * 1024));
          if (!held) throw Error("missing approval index");
          if (!held.equals(bytes)) {
            const checked = await verifiedIndex(approval, held);
            if (canonicalJson(hashes) !== canonicalJson(checked.intents) || checked.preparation !== preparation)
              throw Error("conflicting approval index");
          }
          scopeHashes = hashes;
          return true;
        },
        readLedger,
        async verifiedRelease(hash) {
          const ledger = await readLedger();
          const state = ledger.folded();
          if (state.status !== "folded" || state.degraded !== null || state.trust.adopted?.release_sha256 !== hash)
            return null;
          const seq = await bindingDeploymentSequence(
            store,
            root,
            state.install_records.adoptions,
            hash,
            false,
            stocked,
          );
          if (seq === null) return null;
          const signedCandidate = state.install_records.params.find(
            ({ stack, name }) => stack === "gate" && name === ALLOW_CANDIDATE,
          );
          const { date } = await stsClient(client).getCallerIdentity();
          const checked = await applierRelease(
            store,
            {
              release_sha256: hash,
              now: date.getTime(),
              builtInRoot: root,
              allowCandidate: candidateAllowed(signedCandidate?.value_sha256 ?? null),
            },
            seq,
          );
          release = checked !== null && !("state" in checked) ? checked : null;
          return checked;
        },
        installedEdge: (intent) => installedEdgeSource(store, root, cfn, readLedger, intent),
        async template(file, digest) {
          if (!APPLIER_STACK_TEMPLATES.has(file)) return null;
          const { key } = deploymentTemplateLocation({
            account,
            installId,
            storeRegion: region,
            stack: file.slice(0, -5),
            sha256: digest,
            version: "",
          });
          const artifact = await s3.getObject(bucket, key);
          return artifact.versionId === null ? null : { bytes: artifact.body, version: artifact.versionId };
        },
        async verifiedCode(intent, template, verified) {
          const member = intent.target.kind === "member-instances";
          if (member ? intent.region !== region : !applierStackScope(intent.target, intent.region, region)) return null;
          if (intent.target.name === STACK_NAMES.cluster || intent.target.name === STACK_NAMES.runtime) {
            const gate = (await cfn.describeStacks(STACK_NAMES.gate, null)).items[0];
            const hosting = gate?.parameters.find(({ key }) => key === "Hosting")?.value;
            if (hosting !== (intent.target.name === STACK_NAMES.cluster ? "eks" : "ecs")) return null;
          }
          if (intent.target.name === STACK_NAMES.defend && intent.parameters.DeploymentStage === "prepare")
            return stackCode(s3, bucket, intent, template, verified);
          const memberCodeSelected = member || intent.target.name === STACK_NAMES.memberDefend;
          if (memberCodeSelected || usesHubSigningConfig(intent.target.name)) {
            const hub = (await cfn.describeStacks(STACK_NAMES.hub, null)).items[0];
            const read = (name: string) => hub?.outputs.find(({ key }) => key === name)?.value;
            const versionArn = read("CodeSigningProfileVersionArn");
            const configArn = read("CodeSigningConfigArn");
            const profile =
              /^(arn:aws:signer:[a-z0-9-]+:[0-9]{12}:\/signing-profiles\/[A-Za-z0-9_]{2,64})\/([A-Za-z0-9]{10})$/.exec(
                versionArn ?? "",
              );
            if (
              !profile?.[1] ||
              !profile[2] ||
              !configArn ||
              !profile[1].startsWith(`arn:aws:signer:${region}:${account}:`)
            )
              return null;
            const archiveStore: SignedArchiveStore = {
              verifyJob: reader.verifyJob,
              list: store.list,
              async get(key, versionId) {
                try {
                  const object = await s3.getObject(bucket, key, { versionId, maxBytes: 50 * 1024 * 1024 });
                  return { bytes: object.body, version: object.versionId };
                } catch (error) {
                  if (error instanceof AwsError && error.status === 404) return null;
                  throw error;
                }
              },
            };
            const signing = { profileArn: profile[1], version: profile[2], configArn, store: archiveStore };
            return memberCodeSelected
              ? memberCode(intent, template, verified, signing)
              : stackCode(s3, bucket, intent, template, verified, signing);
          }
          return stackCode(s3, bucket, intent, template, verified);
        },
        async claim(intent, hash, apply) {
          if (intent.target.kind !== "member-instances") return claim(intent, hash, apply);
          const operation = memberOperation(intent);
          const receipt = memberReceipt(hash, intent.target.stackset_id, operation);
          const alreadySettled = await hasMemberReceipt(appliedKey(hash), receipt);
          if (reconcile) {
            if (!alreadySettled) {
              if (!deploymentRecord) return "busy";
              const observed = await observe({
                op: "outcome",
                approval_sha256: deploymentRecord,
                intent: canonicalJson(intent as unknown as Json),
              });
              if (
                !("outcome" in observed) ||
                (observed.outcome !== "applied" && observed.outcome !== "already-current")
              )
                return "busy";
              await remember(appliedKey(hash), receipt);
            }
          } else {
            if (alreadySettled) return "replay";
            if (!(await hasMemberReceipt(pendingKey(hash), receipt))) {
              if (!deploymentRecord) return "state_changed";
              return claim(intent, hash, apply);
            }
            pendingMember = operation;
          }
          await apply();
          return "applied";
        },
        async redeliver(intent, approval, stillApproved, authorized) {
          // A fresh authorized invocation supplies the second, separated inventory read.
          // An applied receipt otherwise short-circuits before writeStack can finish the seal.
          const stage = authorized?.defendDeployment;
          if (stage && closeInvocation) {
            const prior = await (await closeInvocation).journal.read();
            if (prior?.state.phase === "sample1" && prior.state.plan === approval)
              await windowOf(
                approval,
                async () =>
                  (await stillApproved()) &&
                  (stage.stage !== "activate" || (await activationIsCurrent(intent, stage))) &&
                  !(await closed()),
              );
          }
          if (reconcile || (await claimState(intent, approval)) !== "submission") return null;
          const hash = deploymentIntentSha256(intent);
          const item = await readApplierJournalObject(s3, journalBucket, outcomeAttemptKey(approval, hash), 512 * 1024);
          if (!item) return null;
          const recorded = unpackAttempt(item.body, approval, intent);
          if (!recorded || !item.lastModified || recorded.held.slot >= writerSlot())
            return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
          const cloud = cfnIn(intent.region);
          const early = async () =>
            (await trustedLedgerBounds(() => stsClient(client).getCallerIdentity(), account)).early;
          const at = item.lastModified.getTime();
          const check = async () => retryEvidence(cloud, intent, recorded, at, await early());
          const status = await readOutcome(cloud, approval, intent, recorded.evidence, (bytes) =>
            remember(outcomeKey(approval, hash), bytes),
          );
          if (status === "applied" || status === "already-current") {
            if (stage?.stage === "prepare" && !stage.retained_stack_id && !(await readPrepared(intent, stage.plan_id)))
              return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
            return { ok: false, code: "APPLIER_ALREADY_APPLIED" };
          }
          if (status === "rolled-back" || status === "failed") return { ok: false, code: "APPLIER_CHANGE_SET_FAILED" };
          if ((await journalObject(outcomeKey(approval, hash))) || (await check()) !== "redeliver")
            return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
          const ready = async () => {
            if ((await check()) !== "redeliver") return false;
            if (intent.target.name === STACK_NAMES.runtime && intent.parameters.Workload === "on") {
              const gate = release?.manifest.files["wardensec-gate.zip"]?.sha256;
              if (
                !gate ||
                (await gateAliasProof(aliases, gate, { hosting: "ecs", hasCluster: false })).kind !== "proven"
              )
                return false;
            }
            const stage = authorized?.defendDeployment;
            if (
              stage?.stage === "activate" &&
              (!(await activationIsCurrent(intent, stage)) ||
                !(await journalObject(defendActivationKey(stage.preparation_sha256)))?.equals(Buffer.from(approval)))
            )
              return false;
            return (await stillApproved()) && !(await closed());
          };
          const mark = async () =>
            remember(`claims/applied/redelivery/${approval}/${hash}/${writerSlot()}.json`, item.body);
          if (recorded.call.operation === "UpdateStackInstances") {
            if (!(await ready())) return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
            await remember(
              pendingKey(hash),
              memberReceipt(hash, recorded.call.input.stackSet, recorded.call.input.operationId),
            );
            await mark();
            if (!(await ready())) return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
            const input = recorded.call.input;
            try {
              if ((await cloud.updateStackInstances(input)).operationId !== input.operationId)
                throw new CloudFormationOutcomeUnknown("UpdateStackInstances", input.stackSet);
            } catch (error) {
              // A later refusal cannot settle the saved attempt. Only an exact operation read can.
              await readCloudFormationOutcome({
                operation: "UpdateStackInstances",
                target: input.stackSet,
                sleep: clock.sleep,
                async read() {
                  const operation = await cloud.describeStackSetOperation(input.stackSet, input.operationId);
                  return matchesMemberOperation(operation, input.stackSet, input.operationId)
                    ? { accepted: undefined }
                    : null;
                },
              }).catch((unread: unknown) => {
                if (unread instanceof CloudFormationOutcomeUnknown && unread.cause === undefined)
                  throw new CloudFormationOutcomeUnknown("UpdateStackInstances", input.stackSet, error);
                throw unread;
              });
            }
          } else {
            const call = recorded.call;
            const result = await writeStack(
              intent.region,
              ready,
              async (writer) => {
                await writer.execute(call.changeSet, intent.target.name);
                return "applied";
              },
              async (id, token, arn) => {
                if (id !== call.stack || token !== call.token || arn !== call.changeSet || !(await ready()))
                  throw new Error("redelivery evidence changed");
                await rememberStackGuards(
                  intent,
                  approval,
                  id,
                  token,
                  recorded.held.template,
                  authorized?.defendDeployment !== undefined,
                );
                await mark();
              },
              call.token,
              { id: approval, verify: ready },
            );
            if (result !== "applied") return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
          }
          return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
        },
        async readSettled(intent, digest, verified) {
          if (deploymentRecord) {
            if (!(await legacyBlocks(intent, digest, deploymentRecord))) return null;
            const attempt = await readApplierJournalObject(
              s3,
              journalBucket,
              outcomeAttemptKey(deploymentRecord, digest),
              512 * 1024,
            );
            if (attempt && unpackAttempt(attempt.body, deploymentRecord, intent)) return null;
          }
          const file = deploymentTemplateFile(intent.target, intent.region);
          const template = verified.text.canon.find(({ name }) => name === file);
          const bytes = template === undefined ? null : await journalObject(deploymentAttemptKey(digest));
          if (template === undefined || bytes === null) return null;
          const held = readDeploymentAttempt(bytes);
          if (!held) return "unsettled";
          if (deploymentRecord && held.token !== submissionToken(deploymentRecord, intent)) return null;
          return settledDeployment(cfnIn(intent.region), intent, bytes, template.sha256).catch(
            () => "unsettled" as const,
          );
        },
        async readPrepared(intent, { defendDeployment }) {
          return defendDeployment?.stage === "prepare" && (await readPrepared(intent, defendDeployment.plan_id));
        },
        async activationReady(intent, { defendDeployment }) {
          return defendDeployment?.stage === "activate" && (await activationIsCurrent(intent, defendDeployment));
        },
        async readActivated(intent, { defendDeployment }) {
          if (
            !deploymentRecord ||
            defendDeployment?.stage !== "activate" ||
            !(await activationIsCurrent(intent, defendDeployment, true)) ||
            !(await journalObject(defendActivationKey(defendDeployment.preparation_sha256)))?.equals(
              Buffer.from(deploymentRecord),
            )
          )
            return false;
          if (intent.target.kind === "stack") return (await readStagedStack(intent, false)) !== null;
          const signed = release?.text.canon.find((line) => line.name === "wardensec-member-defend.yaml");
          if (signed === undefined) return false;
          const hash = deploymentIntentSha256(intent);
          const id = intent.target.stackset_id;
          const operation = memberOperation(intent);
          const expected = memberReceipt(hash, id, operation);
          if (await hasMemberReceipt(pendingKey(hash), expected)) {
            if (!(await memberOperationSettled(cfn, intent, signed.sha256, operation))) return false;
            await remember(appliedKey(hash), expected);
            return true;
          }
          const held = await readMemberState(cfn, intent, signed.sha256);
          return held?.current === true && held.before === intent.before_sha256;
        },
        async settingsMatch(intent, template, changes) {
          const before = await readStartingState(cfnIn(intent.region), intent);
          if (!before) throw new Error("could not read the starting state of the signed setting");
          edgeSwitch = changes.some((change) => change.stack === "edge" && change.name === "EdgeEnabled");
          return (
            before !== null &&
            before.stack_id !== null &&
            (!changes.some(({ name }) => name === "ClusterAuditLogGroup") || before.parameters.Hosting !== "ecs") &&
            startingStateSha256(before) === intent.before_sha256 &&
            settingMatches(before, intent, sha256(canonicalJson(template)), changes)
          );
        },
        async policySettingsMatch(intent, template, changes) {
          const global = intent.target.name === STACK_NAMES.hubGlobal;
          if (global && intent.parameters.HubRegion !== region) return false;
          const before = await readStartingState(cfnIn(intent.region), intent, global ? installId : undefined);
          if (!before) throw new Error("could not read the starting state of the signed policy");
          if (!policySettingMatches(before, intent, sha256(canonicalJson(template)), changes)) return false;
          // When one scope review owns both routes, the global route can switch on only after the Hub admits it.
          if (global && changes.ReconHubRegion !== "") {
            const hub = (await cfn.describeStacks(STACK_NAMES.hub, null)).items[0];
            const params = new Map(hub?.parameters.map(({ key, value }) => [key, value]));
            return (
              params.get("ReconEnabled") === "yes" &&
              params.get("ProxiedRegions")?.split(",").includes(intent.region) === true
            );
          }
          return true;
        },
        async channelSettingsMatch(intent, template, settings) {
          const before = await readStartingState(cfn, intent);
          if (!before) throw new Error("could not read the starting state of the signed recipients");
          if (before.stack_id === null) return false;
          const plan = channelSlots(settings.channels, before.parameters, settings.addresses, settings.webhookHosts);
          return (
            plan !== null &&
            (settings.mayRemove || retainsChannelSlots(before.parameters, plan.values)) &&
            canonicalJson([...plan.placements]) === canonicalJson([...settings.placements]) &&
            policySettingMatches(before, intent, sha256(canonicalJson(template)), plan.values)
          );
        },
        async pagerRefusal(intent) {
          const before = await readStartingState(cfn, intent).catch(() => null);
          if (before === null || before.stack_id === null) return "APPLIER_PAGER_ROUTE_UNREAD";
          const topic = `arn:aws:sns:${region}:${account}:wardensec-pager`;
          const reason = await pagerRemoval(
            before.parameters,
            intent.parameters,
            () => confirmedPagerRoutes((token) => reader.subscriptions(topic, token), topic),
            intent.target.name,
          );
          if (reason === "last") return "APPLIER_PAGER_ROUTE_REQUIRED";
          return reason === "unread" ? "APPLIER_PAGER_ROUTE_UNREAD" : null;
        },
        async apply(intent, pinned, stillApproved, approval) {
          const source = pinned.installedEdge ?? release;
          const file = source?.text.files.find((row) => row.name === pinned.file);
          const canon = source?.text.canon.find((row) => row.name === pinned.file);
          if (!file || !canon) return "refused";
          const stage = approval.defendDeployment;
          const name = intent.target.name;
          if (name === STACK_NAMES.defend) {
            const before = await signedStartingState(intent);
            if (!before || !permitsDefendStackTransition(before, intent, stage)) return "refused";
            if (stage?.stage === "prepare" && stage.retained_stack_id) {
              const ledger = await readLedger();
              const state = fold(ledger.input, ledger.now);
              if (state.status !== "folded" || state.degraded !== null) return "refused";
              const previous = state.defend.on?.by;
              if (previous) {
                const expected = await expiredActivation(previous);
                if (
                  !expected ||
                  !(await journalObject(unsentKey(previous)))?.equals(
                    unsentBytes(previous, expected.commitment, expected.preparation),
                  )
                )
                  return "refused";
              }
              const held = await readStartingState(cfnIn(intent.region), intent, intent.install_id, true);
              const stack = await readDefend();
              const outputs = readDefendAllocations(stack, defendScope);
              if (
                !held ||
                held.stack_id !== stage.retained_stack_id ||
                held.template_sha256 !== canon.sha256 ||
                startingStateSha256(held) !== intent.before_sha256 ||
                !outputs ||
                !deploymentRecord ||
                !(await stillApproved())
              )
                return "refused";
              await remember(
                defendPreparationKey(deploymentRecord),
                defendPreparationBytes(defendScope, stage.plan_id, held.stack_id, outputs),
              );
              await rememberOutcome(intent, held.stack_id, null, canon.sha256);
              return "unchanged";
            }
          }
          const activates = stage?.stage === "activate" ? stage : undefined;
          let update: DefendUpdate | undefined;
          let remainsApproved = async () => (await stillApproved()) && !(await closed());
          if (activates !== undefined) {
            if (
              !deploymentRecord ||
              !(await activationIsCurrent(intent, activates)) ||
              !(await claimDefendActivation(activates.preparation_sha256, deploymentRecord, {
                put: remember,
                get: journalObject,
              }))
            )
              return "refused";
            remainsApproved = async () =>
              (await stillApproved()) &&
              (await activationIsCurrent(intent, activates, undefined, update)) &&
              !(await closed());
          } else if (
            (name === STACK_NAMES.hub || name === STACK_NAMES.cluster || intent.target.kind === "member-instances") &&
            intent.parameters.DefendEnabled === "yes"
          ) {
            const active = await readDefend();
            if (
              !active ||
              !actualDefendArnsMatch(active, defendScope) ||
              !active.parameters.some(({ key, value }) => key === "DeploymentStage" && value === "active")
            )
              return "refused";
          }
          if (intent.target.kind === "member-instances") {
            const hash = deploymentIntentSha256(intent);
            const id = intent.target.stackset_id;
            // A lost operation remains tied to its original approval. A fresh approval has a different claim and token.
            const outstanding = pendingMember;
            if (outstanding !== null) {
              try {
                const operation = await cfn.describeStackSetOperation(id, outstanding);
                if (!matchesMemberOperation(operation, id, outstanding))
                  throw new CloudFormationOutcomeUnknown("UpdateStackInstances", id);
              } catch (error) {
                if (!(error instanceof AwsError) || error.code !== "OperationNotFoundException") throw error;
                return "refused";
              }
            }
            const started =
              outstanding === null
                ? await applyMemberInstances(
                    {
                      ...cfn,
                      async updateStackInstances(request) {
                        try {
                          return await dispatch("UpdateStackInstances", request.stackSet, request.operationId, () =>
                            cfn.updateStackInstances(request),
                          );
                        } catch (error) {
                          if (!ambiguousCloudFormationReply(error)) throw error;
                          return await readCloudFormationOutcome({
                            operation: "UpdateStackInstances",
                            target: request.stackSet,
                            sleep: clock.sleep,
                            async read() {
                              const operation = await cfn.describeStackSetOperation(
                                request.stackSet,
                                request.operationId,
                              );
                              return matchesMemberOperation(operation, request.stackSet, request.operationId)
                                ? { accepted: { operationId: request.operationId } }
                                : null;
                            },
                          });
                        }
                      },
                    },
                    intent,
                    canon.sha256,
                    remainsApproved,
                    reconcile,
                    reconcile
                      ? undefined
                      : async (operation, request) => {
                          await rememberOutcome(intent, id, operation, canon.sha256, {
                            operation: "UpdateStackInstances",
                            input: request,
                          });
                          await remember(pendingKey(hash), memberReceipt(hash, id, operation));
                        },
                    approval.memberScopeOnly === true,
                    deploymentRecord,
                  )
                : { operation: outstanding };
            if (started === "unchanged" && !reconcile) {
              await rememberOutcome(intent, id, null, canon.sha256);
              await remember(appliedKey(hash), memberReceipt(hash, id, memberOperation(intent)));
            }
            if (typeof started === "string") return started;
            if (
              !(await memberOperationSettled(cfn, intent, canon.sha256, started.operation)) ||
              !(await remainsApproved())
            )
              return "refused";
            if (!reconcile) await remember(appliedKey(hash), memberReceipt(hash, id, started.operation));
            return "applied";
          }
          const paramsHash = release?.manifest.params_sha256;
          if (paramsHash === undefined) return "refused";
          const manifest = await get(releaseObjectKey(paramsHash));
          if (manifest === null || sha256(manifest) !== paramsHash) return "refused";
          const parsed = JSON.parse(manifest.toString("utf8")) as Json;
          const durable = asObject(asObject(parsed).never_replace)[file.name] ?? [];
          if (!Array.isArray(durable) || !durable.every((item) => typeof item === "string")) return "refused";
          const bytes = pinned.bytes;
          const gateDigest =
            intent.target.name === STACK_NAMES.runtime && intent.parameters.Workload === "on"
              ? release?.manifest.files["wardensec-gate.zip"]?.sha256
              : undefined;
          const staged =
            gateDigest === undefined
              ? remainsApproved
              : async () =>
                  (await gateAliasProof(aliases, gateDigest, { hosting: "ecs", hasCluster: false })).kind ===
                    "proven" && (await remainsApproved());
          if (
            intent.target.name === STACK_NAMES.runtime &&
            intent.parameters.Workload === "on" &&
            gateDigest === undefined
          )
            return "refused";
          const globalRecon = name === STACK_NAMES.hubGlobal ? approval.policySettings?.ReconHubRegion : undefined;
          const vacancy = deploymentRecord && vacantStart(intent) ? proposalKey(deploymentRecord, intent) : null;
          const previous = vacancy ? await proposalReceipt(vacancy) : null;
          const priorName = vacantProposalName(previous);
          const acknowledged = vacancy && previous ? await acknowledgedProposal(vacancy) : undefined;
          const applied = await writeStack(
            intent.region,
            staged,
            (writer) =>
              applyVerifiedStack(
                vacancy
                  ? {
                      ...writer,
                      reconcileVacantCreate: (request) =>
                        reconcileVacantChangeSet(cfnIn(intent.region), intent, request, clock.sleep, acknowledged),
                      proposalNonce: priorName ? Buffer.from(priorName.slice(-32), "hex") : undefined,
                      cfn: {
                        ...writer.cfn,
                        createChangeSet: vacantChangeSetWriter(
                          writer.cfn,
                          previous,
                          async (receipt) => {
                            await remember(vacancy, receipt);
                            if (!(await proposalReceipt(vacancy))?.equals(receipt))
                              throw Error("vacant proposal changed");
                          },
                          (request) =>
                            reconcileVacantChangeSet(cfnIn(intent.region), intent, request, clock.sleep, acknowledged),
                          (result) => remember(`${vacancy}.accepted`, Buffer.from(canonicalJson(result))),
                        ),
                      },
                    }
                  : { ...writer, reviewedWebhookHosts: approval.channelSettings?.webhookHosts },
                intent,
                { file, canon, bytes, version: pinned.version },
                durable,
                edgeSwitch
                  ? (rows) =>
                      rows.every(
                        (row) =>
                          row.resource_type === "AWS::ElasticLoadBalancingV2::ListenerRule" &&
                          row.action === "Modify" &&
                          row.replacement === "False" &&
                          EDGE_SWITCHED_RULES.includes(row.logical_id),
                      )
                  : globalRecon !== undefined
                    ? (rows) =>
                        rows.length <= 1 &&
                        rows.every(
                          (row) =>
                            row.logical_id === "HubTrailGlobalRecon" &&
                            row.resource_type === "AWS::Events::Rule" &&
                            row.action === (globalRecon === "" ? "Remove" : "Add") &&
                            row.replacement !== "True",
                        )
                    : undefined,
                async () => {
                  await closeApproval(intent, "APPLIER_CHANGE_SET_REFUSED");
                },
              ),
            async (stackId, token, arn) => {
              if (!deploymentRecord) throw new Error("missing deployment record");
              await rememberOutcome(intent, stackId, token, canon.sha256, {
                operation: "ExecuteChangeSet",
                stack: stackId,
                changeSet: arn,
                token,
              });
              await rememberStackGuards(intent, deploymentRecord, stackId, token, canon.sha256, stage !== undefined);
              if (activates && name === STACK_NAMES.defend && token === submissionToken(deploymentRecord, intent))
                update = { stackId, token, cfn };
            },
            deploymentRecord ? submissionToken(deploymentRecord, intent) : undefined,
            deploymentRecord ? { id: deploymentRecord, verify: remainsApproved } : undefined,
          );
          if (applied === "unchanged") {
            const held = await readStartingState(cfnIn(intent.region), intent, intent.install_id, true);
            if (
              held?.stack_id == null ||
              held.template_sha256 !== canon.sha256 ||
              canonicalJson(held.parameters) !== canonicalJson(intent.parameters) ||
              !(await remainsApproved())
            )
              return "refused";
            await rememberOutcome(intent, held.stack_id, null, canon.sha256);
          }
          if (stage?.stage !== "prepare" || applied !== "applied") return applied;
          return (await readPrepared(intent, stage.plan_id)) ? "applied" : "refused";
        },
      },
      signedRequest,
    ).catch((error: unknown) => {
      if (error instanceof StackSendDeclined) return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
      if (error === approvalClosed) return closedResult();
      throw error;
    });
  } catch (error) {
    if (error instanceof StackSendDeclined) return { ok: false, code: "APPLIER_ATTEMPT_UNSETTLED" };
    if (error instanceof WindowJournalHold) return { ok: false, code: "APPLIER_BUSY", detail: error.message };
    if (error instanceof CloudFormationOutcomeUnknown)
      return { ok: false, code: "APPLIER_CFN_OUTCOME_UNKNOWN", detail: error.operation };
    if (error instanceof SignedArchiveRefused) return { ok: false, code: error.code, detail: error.message };
    return unavailable;
  } finally {
    await releaseWriter?.().catch(() => undefined);
  }
}
