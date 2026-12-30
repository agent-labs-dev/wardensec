import { randomBytes } from "node:crypto";
import type { DecommissionView } from "../../authority/kernel/fold.js";
import type { Commitments } from "../../authority/kernel/genesis.js";
import { AwsError, type Transport, TransportError } from "../../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../../awslite/lambda.js";
import type { Page } from "../../awslite/protocol.js";
import { s3Client } from "../../awslite/s3.js";
import { retirementS3 } from "../../awslite/s3-retirement.js";
import { cloudFormationClient, type Stack, type StackEventSummary } from "../../awslite/svc/cloudformation.js";
import { iamClient } from "../../awslite/svc/iam.js";
import { lambdaClient } from "../../awslite/svc/lambda.js";
import {
  previewStackStatus,
  RETIRE_PREVIEW_MAX_AGE_MS,
  RETIRE_PREVIEW_MAX_BYTES,
  RETIRE_PREVIEW_REFRESH_MS,
  readRetirePreview,
  retirePreviewKey,
} from "../../footprint/retire-preview.js";
import { CloudFormationOutcomeUnknown } from "../../install/cfn-reconciliation.js";
import { STACK_NAMES } from "../../install/contract.js";
import {
  closeWindow,
  inProgress,
  MAX_WINDOW_TAGS,
  OUTSIDE_POLICY_SCOPE,
  openWindow,
  renewIfDue,
  renewLease,
  verifiedWindowCall,
  WINDOW_TAG_PREFIX,
  type WindowLease,
  WindowSettling,
} from "../../install/deploy-window.js";
import { type FuseDriftNotice, WindowJournalHold, WindowUnconfirmed } from "../../install/deploy-window-fuse.js";
import { ecsRemovalDetail } from "../../install/ecs-removal-cause.js";
import { ecsRemovalSettlement } from "../../install/ecs-removal-settlement.js";
import { ecsRetryFence, RETRY_PENDING, RetrySubmissionPending } from "../../install/ecs-retry-fence.js";
import { journalWindowPort } from "../../install/journal-window-port.js";
import { endpointOf, type KubeEndpoint, kubeTransport } from "../../install/kube/address.js";
import { CLUSTER_KEY, parseClusterRecord } from "../../install/kube/cluster-record.js";
import { clusterOfArn, tokenSource } from "../../install/kube/token.js";
import { memberAuditNames, memberAuditRegion } from "../../install/regional-audit.js";
import {
  changedStackResource,
  checkDeployRole,
  guardedRemovalWindow,
  stackEvidence,
} from "../../install/removal-evidence.js";
import {
  RemovalStackMismatch,
  signedRunRef,
  signedStackTargets,
  verifyStackBinding,
} from "../../install/removal-stack-binding.js";
import {
  isDefendClusterStack,
  MAX_REMOVAL_EVENT_PAGES,
  type RemovalScope,
  type RemovalTargets,
  readRemovalTargets,
  removalArn,
  removalOwned,
  removalRegion,
  removalToken,
  UNINSTALL_STACKS,
  withRemovalStacks,
} from "../../install/removal-target.js";
import {
  kubernetesApproval,
  MAX_MANIFEST_BYTES,
  retirementManifestKey,
  retirementSubmission,
} from "../../install/retirement-manifest.js";
import { deployRoleArnOf, serialRunId } from "../../install/serial-window-authority.js";
import { lambdaRemainingTime } from "../../install/window-close-authority.js";
import { windowStackOptions, withWindowDispatch } from "../../install/window-dispatch.js";
import { windowJournal } from "../../install/window-journal.js";
import { awsStore, type LedgerRead } from "../../notary/store.js";
import { redactString } from "../../redact/log-text.js";
import { readStoredVersion } from "../../state/stored-version.js";
import { ledgerFolder } from "../ledger-fold.js";
import { preparedDefendStack, settledParameter } from "../stack-outputs.js";
import { lambdaCloseWindow } from "../window-close-authority.js";
import { gateWindowPort, reportGateFuseDrift, windowIamTransport, windowPolicyScope } from "../window-port.js";
import { RetireStackAbsent, retireCfnIn, retireS3, retireStackReadTransport } from "./aws.js";
import { attemptKey, requireAttempt } from "./freeze-attempt.js";
import type { RetireCommitments, RetireDeps, RetireKubeDeps, RetireStacks, RetireState } from "./index.js";
import { RETIRE_BATCH_PAUSED, RETIRE_STACK_ORDER, RetireObservationIncomplete, RetireTargetError } from "./index.js";
import { appliedChartRefs } from "./inventory.js";
import { KubeDeleter } from "./kube.js";
import { pinDecision, readPinDecision } from "./pins.js";
import { readStoppedAuthority, uninstallOperations } from "./uninstall.js";

// The retire functions' production composition: every port createRetire and
// createRetireKube take, over awslite, from each function's own role and closed variables. Imported only by handler.ts;
// it reaches neither the apply path nor the hands (src/gate/import-graph.test.ts).
//
// - The fold is the head's (ledger-fold.ts): the authority bucket read the way the notary reads it, judged under the
//   adopted release's trust facts. `retire` (not in a VPC) reads the hub role's commitment tags like the head and acts
//   only on a fold with nothing degraded.
// - `retire-kube` sits in the hands' VPC placement, whose security group reaches the cluster and S3 only: IAM, where
//   the commitment tags live, is out of its reach. It folds the same ledger with the two commitments the head read and
//   passed in its Invoke payload. Only RetireRole may invoke it (RetireKubeInvokedByRetire); a value that is
//   not the real commitment folds as genesis_mismatch, so a caller gains nothing; the kernel still judges every
//   signature, the lock and the window.
// - The stacks are deleted under Wardensec-Deploy, the global watchers' stack in the global region, each inside its own
//   deploy window (lease opener `retire`, the stack's marker written with the lease and a fresh token before the
//   DeleteStack, which carries that token) held through the delete wait and closed when the delete settles; a delete
//   that is still running when the invocation nears its end is answered as incomplete, its marker holding the window
//   for that delete alone, so a re-run waits it out without deleting again.
// - The cluster is reached at the endpoint and CA the head wrote to gate/cluster.json, with an EKS token minted from
//   retire-kube's own role (a presigned GetCallerIdentity, no AWS call).

type Env = Readonly<Record<string, string | undefined>>;

/** Test seams only: the Lambda runtime calls `handler(event, context)`, so production never passes these. */
export interface RetireHooks {
  readonly transport?: Transport;
  readonly kubeTransport?: (endpoint: KubeEndpoint) => Transport;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly reportFuseDrift?: (notice: FuseDriftNotice) => void;
}

export class RetireConfigError extends Error {}

/** The retire's one hosting variable: "ecs" on a gate stack with no Kubernetes half (wardensec-gate.yaml), else absent. */
export const RETIRE_HOSTING = "HOSTING";

const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const AUTHORITY = /^wardensec-authority-\d{12}-[a-z2-7]{8}-g\d{2}$/;
const INSTALL_ID = /^[a-z2-7]{8}$/;
const FUNCTION_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:(\d{12}):function:/;
/** Where the global watchers' stack lives (src/model/primitives.ts GLOBAL_REGION; that module is not in the zip). */
const GLOBAL_REGION = "us-east-1";
const HUB_ROLE = "Wardensec-Hub-ReadOnly";
const POLL_MS = 10_000;
const SPARE_MS = 60_000;
// Closing a serial window needs its grant removal, then the journal's 61 s sample gap and 60 s signing margin.
const CLOSE_RESERVE_MS = 180_000;
// A regional delete can take several minutes. Start one in a serial window only with four minutes to wait for it before
// that reserve. An earlier role generation's window has no journal to close, so its deletes need less.
const NEXT_SERIAL_DELETE_MS = CLOSE_RESERVE_MS + 240_000;
const NEXT_DELETE_MS = 240_000;

const sleepFor = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function remaining(context: () => unknown): () => number {
  return () => {
    const c = context();
    const f = (c as { getRemainingTimeInMillis?: unknown } | null)?.getRemainingTimeInMillis;
    return typeof f === "function" ? Number(f.call(c)) : Number.POSITIVE_INFINITY;
  };
}

function config(env: Env, allowNoAuthority = false) {
  const releaseBucket = env.RELEASE_BUCKET ?? "";
  const authorityBucket = env.AUTHORITY_BUCKET ?? "";
  const installId = env.INSTALL_ID ?? "";
  if (!BUCKET.test(releaseBucket)) throw new RetireConfigError("RELEASE_BUCKET is not well formed");
  if (!AUTHORITY.test(authorityBucket) && !(allowNoAuthority && authorityBucket === ""))
    throw new RetireConfigError("AUTHORITY_BUCKET is not well formed");
  if (!INSTALL_ID.test(installId)) throw new RetireConfigError("INSTALL_ID is not well formed");
  const suffix = env.DEPLOY_ROLE_SUFFIX ?? "";
  if (suffix !== "" && suffix !== "V2") throw new RetireConfigError("DEPLOY_ROLE_SUFFIX is not well formed");
  return { releaseBucket, authorityBucket, installId, deployRoleSuffix: suffix === "V2" ? ("V2" as const) : undefined };
}

function removalScope(
  c: ReturnType<typeof config>,
  account: string,
  region: string,
  context: () => unknown,
): RemovalScope {
  return {
    account,
    region,
    partition: partitionOf(context),
    install: c.installId,
    deployRoleSuffix: c.deployRoleSuffix,
  };
}

function partitionOf(context: () => unknown): string {
  const arn = (context() as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  return (typeof arn === "string" ? /^arn:(aws[a-z-]*):/.exec(arn)?.[1] : undefined) ?? "aws";
}

function accountOf(context: () => unknown): string {
  const arn = (context() as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  const m = typeof arn === "string" ? FUNCTION_ARN.exec(arn) : null;
  if (m?.[1] === undefined) throw new RetireConfigError("the function ARN names no account");
  return m[1];
}

/** The retire's view of its own fold: the decommissions at its clock, and the running (adopted) release. */
function stateReader(
  env: Env,
  context: () => unknown,
  hooks: RetireHooks,
  commitments: "read" | "passed",
): (passed?: RetireCommitments) => Promise<RetireState | null> {
  const c = config(env);
  const account = accountOf(context);
  const opts = { region: lambdaRegion(env), credentials: lambdaCredentialSource(env), transport: hooks.transport };
  const s3 = s3Client({ ...opts, expectedBucketOwner: account });
  // Both the kube half and the retiring invocation after its hub delete use the head's verified commitments.
  const iam: Parameters<typeof awsStore>[1] =
    commitments === "read"
      ? iamClient(opts)
      : { listRoleTags: () => Promise.reject(new Error("the fold uses the admitted commitments")) };
  const store = awsStore(s3, iam, {
    bucket: c.authorityBucket,
    mailbox: null,
    hub_role: HUB_ROLE,
    checkpoint: null,
  });
  const get = async (key: string): Promise<Uint8Array | null> => {
    try {
      return new Uint8Array((await s3.getObject(c.releaseBucket, key, { maxBytes: 1024 * 1024 })).body);
    } catch (e) {
      if (e instanceof AwsError && (e.status === 404 || e.code === "NoSuchKey")) return null;
      throw e;
    }
  };
  const objects = {
    get,
    async list(prefix: string) {
      const out: { key: string; lm: number }[] = [];
      let token: string | undefined;
      for (let page = 0; page < 20; page++) {
        const p = await s3.listObjects(c.releaseBucket, { prefix, continuationToken: token, maxKeys: 1000 });
        out.push(...p.entries.map((e) => ({ key: e.key, lm: e.lastModified.getTime() })));
        if (!p.truncated || p.nextContinuationToken === null) return out;
        token = p.nextContinuationToken;
      }
      throw new Error("the release listing is longer than the uninstall reads");
    },
  };
  return async (passed) => {
    let anchored: Commitments | null = null;
    const authority = {
      async read(): Promise<LedgerRead> {
        const r = await store.read();
        // The kube half's A17 readback is not read: it only makes genesis's Defend choice effective, which no retire
        // step consults.
        const used: Commitments =
          commitments === "read"
            ? r.commitments
            : passed === undefined
              ? { genesis: "unread", recovery: "unread", a17_readback: "unread" }
              : { genesis: passed.genesis, recovery: passed.recovery, a17_readback: "unread" };
        anchored = used;
        return { ...r, commitments: used };
      },
    };
    const s = await ledgerFolder({
      authority,
      objects,
      authorityBucket: c.authorityBucket,
      account,
      now: hooks.now ?? (() => Date.now()),
    })();
    if (s.status !== "folded") return null;
    if (s.degraded !== null) return null;
    const running = s.trust.adopted?.release_sha256;
    if (running === undefined) return null;
    const a = anchored as Commitments | null;
    if (a === null || !commitmentValue(a.genesis) || !commitmentValue(a.recovery)) return null;
    return {
      decommissions: s.install_records.decommissions.map((d) => ({
        ...d,
        recordedMs: s.decisions.find((v) => v.body_sha256 === d.body_sha256)?.lm,
      })),
      running_release_sha256: running,
      commitments: { genesis: a.genesis, recovery: a.recovery },
    };
  };
}

const commitmentValue = (v: string | null | undefined): v is string | null =>
  v === null || (typeof v === "string" && /^[0-9a-f]{64}$/.test(v));

/** `wardensec-gate-retire`'s ports. */
export function retireFromEnv(env: Env, context: () => unknown, hooks: RetireHooks = {}): RetireDeps {
  const c = config(env);
  const account = accountOf(context);
  const region = lambdaRegion(env);
  const credentials = lambdaCredentialSource(env);
  const opts = { region, credentials, transport: hooks.transport };
  // The window judges a signature by its date, so both come from one clock.
  const { now } = hooks;
  const stackOpts = windowStackOptions({ ...opts, now: now && (() => new Date(now())) });
  // retryStackRead repeats these reads itself.
  const stackRead = windowStackOptions({
    ...opts,
    transport: retireStackReadTransport(hooks.transport),
    retryReads: false,
  });
  const read = {
    [region]: cloudFormationClient(stackRead),
    [GLOBAL_REGION]: cloudFormationClient({ ...stackRead, region: GLOBAL_REGION }),
  };
  const suffix = c.deployRoleSuffix;
  const scope = removalScope(c, account, region, context);
  const deployRole = deployRoleArnOf(scope);
  const timeLeftMs = remaining(context);
  const sleep = hooks.sleep ?? sleepFor;
  const cfnIn = (r: string) => read[r] ?? cloudFormationClient({ ...stackRead, region: r });
  // One retirement lease per bound stack pass. Each delete still requires its own exact marker.
  const iam = iamClient({ ...opts, transport: windowIamTransport(opts.transport) });
  const hosting = env[RETIRE_HOSTING];
  if (hosting !== undefined && hosting !== "ecs") throw new RetireConfigError("HOSTING is not well formed");
  const installedHosting = hosting ?? "eks";
  const rawWindow = gateWindowPort({
    ...(suffix === "V2" ? { roleGeneration: "2" as const } : {}),
    policyScope: windowPolicyScope(installedHosting),
    iam,
    lambda: lambdaClient(opts),
    cfnIn: (r) => cloudFormationClient({ ...stackOpts, region: r }),
    partition: partitionOf(context),
    account,
    now: hooks.now ?? (() => Date.now()),
    sleep,
    random: (n) => new Uint8Array(randomBytes(n)),
    reportFuseDrift: hooks.reportFuseDrift ?? ((notice) => reportGateFuseDrift("retire", notice)),
  });

  if (c.releaseBucket !== `wardensec-release-${account}-${c.installId}`)
    throw new RetireConfigError("RELEASE_BUCKET names another install");
  if (!c.authorityBucket.startsWith(`wardensec-authority-${account}-${c.installId}-g`))
    throw new RetireConfigError("AUTHORITY_BUCKET names another install");
  const s3 = s3Client({ ...opts, expectedBucketOwner: account });
  const window = journalWindowPort(rawWindow, windowJournal(s3, c.releaseBucket));
  const state = stateReader(env, context, hooks, "read");
  const unbound: RetireStacks = {
    exists: () => Promise.reject(new RetireTargetError("removal stack identities are absent")),
    delete: () => Promise.reject(new RetireTargetError("removal stack identities are absent")),
  };
  const bindStacks: NonNullable<RetireDeps["bindStacks"]> = async (
    raw,
    evidence,
    beforeWrite,
    ref,
    objects,
    cluster,
    inspect,
    step,
    commitments,
    approvalRun,
    approval,
  ) => {
    const tokenOf = (id: string) => removalToken(id, scope.install, signedRunRef(approval));
    const names = withRemovalStacks(RETIRE_STACK_ORDER, raw);
    const targets = raw === undefined ? null : readRemovalTargets(JSON.stringify(raw), scope, names);
    if (
      !targets ||
      !evidence ||
      names.some((name) => (targets[name] !== null) !== Object.hasOwn(evidence.stacks, name))
    )
      throw new RetireTargetError(
        "missing identities",
        "The request must include the Deploy RoleId and a resource digest for each stack.",
      );
    const regionOf = (name: string) => removalRegion(name, region, targets[name]);
    const readExact = async (name: string, id: string) => {
      let result: Awaited<ReturnType<ReturnType<typeof cloudFormationClient>["describeStacks"]>>;
      try {
        result = await retryStackRead(() => cfnIn(regionOf(name)).describeStacks(id, null), sleep);
      } catch (error) {
        if (name === STACK_NAMES.runtime && (error instanceof AwsError || error instanceof RetireStackAbsent))
          throw new RetireObservationIncomplete(
            ecsRemovalDetail(id, tokenOf(id), error instanceof RetireStackAbsent ? "absent" : "unread"),
          );
        throw error;
      }
      const s = result.items[0];
      if (
        result.next !== null ||
        result.items.length !== 1 ||
        s?.stackId !== id ||
        s.stackName !== name ||
        !removalOwned(
          scope,
          s.parameters.filter((v) => v.key === "InstallId").map((v) => v.value ?? ""),
          s.tags.filter((v) => v.key === "wardensec:install").map((v) => v.value),
        ) ||
        s.roleArn !== deployRole
      )
        throw new RetireTargetError("stack identity or ownership does not match this install");
      return s;
    };
    const path = retirementManifestKey(ref);
    const load = async () => {
      const object = await s3
        .getObject(c.authorityBucket, path, { maxBytes: MAX_MANIFEST_BYTES })
        .catch((error: unknown) => {
          if (error instanceof AwsError && error.status === 404) return null;
          throw error;
        });
      if (object === null) return null;
      try {
        const text = Buffer.from(object.body).toString("utf8");
        return readPinDecision(text, scope, names);
      } catch {
        throw new RetireTargetError(
          "malformed manifest",
          "The stored retirement manifest could not be verified. The remaining resources were kept.",
        );
      }
    };
    const declared =
      objects === undefined ? null : kubernetesApproval(cluster ?? objects[0]?.split("/")[0] ?? null, objects);
    if (hosting === "ecs" && (declared?.kube_cluster || cluster))
      throw new RetireTargetError("invalid cluster", "This ECS installation has no Kubernetes cluster to retire.");
    let pinned = await load();
    const submission = deleteSubmission(s3, c.authorityBucket, ref);
    const completed = (name: string, id: string) =>
      signedCompletion(scope, cfnIn, approval, name, id, submission, sleep);
    await checkSignedStacks(scope, cfnIn, approval, completed, sleep, pinned?.targets);
    const approvedTargets = signedStackTargets(approval ?? {}, scope);
    if (
      names.some((name) => approvedTargets[name] !== targets[name]) ||
      names.length !== withRemovalStacks(RETIRE_STACK_ORDER, approvedTargets).length
    )
      throw new RemovalStackMismatch("The requested stack identities differ from the signed inventory");
    if (pinned === null) {
      if (hosting !== "ecs" && !declared?.kube_cluster)
        throw new RetireTargetError("the first request must identify the approved Kubernetes cluster and objects");
      for (const name of names) {
        const id = targets[name];
        if (id != null) {
          await readExact(name, id);
        } else {
          // A deliberately omitted name is safe only if the service can confirm it does not exist.
          const absent = await retryStackRead(() => cfnIn(regionOf(name)).describeStacks(name, null), sleep).then(
            () => false,
            (e: unknown) => {
              if (e instanceof RetireStackAbsent) return true;
              throw e;
            },
          );
          if (!absent) throw new RetireTargetError("a present stack was omitted from the approved set");
        }
      }
      const card = declared ?? kubernetesApproval(null, []);
      const pins = pinDecision(card, await inspect(card.kube_objects));
      beforeWrite();
      await s3.putObjectIfAbsent(c.authorityBucket, path, Buffer.from(JSON.stringify({ targets, evidence, ...pins })));
      pinned = await load();
    }
    if (pinned === null) throw new RetireTargetError("the retirement snapshot could not be read back");
    const manifest = pinned;
    if (
      (hosting === "ecs") !== (manifest.kube_cluster === null) ||
      (cluster !== undefined && cluster !== manifest.kube_cluster) ||
      (declared && declared.kube_cluster !== manifest.kube_cluster)
    )
      throw new RetireTargetError(
        "manifest mismatch",
        "The declared Kubernetes cluster differs from the first retire request.",
      );
    if (declared) {
      const difference =
        declared.kube_objects.find((id) => !manifest.kube_objects.includes(id)) ??
        manifest.kube_objects.find((id) => !declared.kube_objects.includes(id));
      if (difference) {
        const [, kind, , name] = difference.split("/");
        throw new RetireTargetError(
          "manifest mismatch",
          `The declared UID set for ${kind} ${redactString(name ?? "").slice(0, 120)} differs from the first retire request.`,
        );
      }
    }
    const snapshot = manifest.targets;
    if (manifest.evidence.roleId !== evidence.roleId)
      throw new RetireTargetError(
        "manifest mismatch",
        "The declared Wardensec-Deploy RoleId differs from the first retire request.",
      );
    for (const name of names) {
      if (targets[name] !== snapshot[name])
        throw new RetireTargetError(
          "manifest mismatch",
          `The declared stack ARN for ${name} (${targets[name] ?? "absent"}) differs from the first retire request.`,
        );
      if (evidence.stacks[name]?.digest !== manifest.evidence.stacks[name]?.digest)
        throw new RetireTargetError(
          "manifest mismatch",
          `The declared resource digest for ${name} differs from the first retire request.`,
        );
    }
    const verifyRole = async () => {
      const live = await iam.getRole(suffix === "V2" ? "Wardensec-DeployV2" : "Wardensec-Deploy");
      try {
        checkDeployRole({ id: live.roleId, arn: live.arn }, deployRole, manifest.evidence.roleId);
      } catch {
        throw new RetireTargetError(
          "the Deploy role changed",
          "Wardensec-Deploy changed since approval. Its deploy window was left alone.",
        );
      }
    };
    const role = async () => {
      await verifyRole();
      beforeWrite();
    };
    // The hub owns the commitment tags. After its exact delete is accepted, even the dispatch
    // acknowledgement can outlive that role. Keep folding fresh records against this invocation's anchors.
    let afterHub: RetireDeps["state"] | undefined;
    const serialWindow = async () => {
      if (!approval || approval.until_ms === null)
        throw new RetireTargetError("The serial deploy close requires an in-force signed removal.");
      const plan = approval.body_sha256;
      const run = serialRunId(plan);
      const close = await lambdaCloseWindow({
        raw: rawWindow,
        cfn: cfnIn(region),
        iam,
        s3,
        scope,
        context: { getRemainingTimeInMillis: () => lambdaRemainingTime(context()) },
        credentials,
        nextRun: { run, plan },
        async verifyApproval(binding) {
          if (binding.plan !== plan || binding.run !== run)
            throw new RetireTargetError("The signed removal scope changed.");
          const current = await (afterHub ?? state)();
          const latest = current?.decommissions.find((row) => row.body_sha256 === plan);
          if (
            !latest ||
            current?.running_release_sha256 !== approval.release_sha256 ||
            latest.status !== approval.status ||
            latest.until_ms !== approval.until_ms ||
            latest.until_ms === null
          )
            throw new RetireTargetError("The signed removal approval changed or expired.");
          await role();
          return { id: plan, expires: latest.until_ms };
        },
      });
      return close;
    };
    /**
     * The stack standing under `name` now, read by name (null: CloudFormation says there is none), and held to the same
     * identity checks as the approved ones. One that fails them stops the step, named.
     */
    const standing = async (name: string) => {
      const named = (message: string) =>
        new RetireTargetError(
          message,
          `${name} stands but is not a stack of this install, so the uninstall stopped and left it as it is`,
        );
      let id: string;
      try {
        const r = await retryStackRead(() => cfnIn(regionOf(name)).describeStacks(name, null), sleep);
        const s = r.items[0];
        if (r.next !== null || r.items.length !== 1 || s === undefined) throw named("the stack read is ambiguous");
        id = s.stackId;
      } catch (e) {
        if (e instanceof RetireStackAbsent) return null;
        throw e;
      }
      return readExact(name, id).catch((e: unknown) => {
        throw e instanceof RetireTargetError ? named(e.message) : e;
      });
    };
    const idOf = async (name: string): Promise<string | null> => {
      const id = snapshot[name];
      if (id != null) return id;
      const current = await standing(name);
      if (current !== null)
        throw new RetireTargetError(
          "a present stack was absent from the pinned plan",
          `${current.stackId} appeared after approval and was kept. A new uninstall plan is required.`,
        );
      return null;
    };
    // Refuse before opening any delete windows when a previously absent stack now stands.
    for (const name of names) if (snapshot[name] == null) await idOf(name);
    // Only the stacks step can settle a previous window. Cluster verification just reads the pinned manifest.
    if (step !== "stacks") return { ...manifest.pins, ...unbound };
    const close = suffix === "V2" ? await serialWindow() : null;
    await close?.settle();
    const del = retireCfnIn(
      {
        ...stackOpts,
        onDeleteAccepted(id) {
          if (close && id === snapshot[STACK_NAMES.hub]) {
            const anchored = stateReader(env, context, hooks, "passed");
            afterHub = () => anchored(commitments);
          }
        },
      },
      deployRole,
    );
    const win = guardedRemovalWindow(close ? { ...rawWindow, openingPort: close.writer } : window, role);
    // Closing an already settled operation may remove its grants after the signed interval.
    // Recheck the physical role on every detach and release. Opening, renewal and new grants
    // still need the live approval. A serial lease keeps its own journal authority throughout.
    const release = guardedRemovalWindow(window, verifyRole);
    const cleanup = { ...win, detachPolicy: release.detachPolicy, untagRole: release.untagRole };
    const retryFence = (id: string) =>
      ecsRetryFence(
        s3,
        {
          account,
          install: scope.install,
          approval: approvalRun ?? "",
          root: id,
          token: tokenOf(id),
        },
        beforeWrite,
      );
    const settlement = async (id: string, status: "DELETE_FAILED" | "DELETE_COMPLETE") => {
      const fence = retryFence(id);
      const record = await fence.load();
      const result = await ecsRemovalSettlement(
        cfnIn(region),
        id,
        tokenOf(id),
        status,
        () => timeLeftMs() > SPARE_MS,
        record.preceding?.end,
      );
      if (!(await fence.unchanged(record))) throw new RetrySubmissionPending();
      return result !== true && result.cause === "unproven" && record.preceding
        ? { ...result, detail: RETRY_PENDING }
        : result;
    };
    const noReplacement = async (name: string, id: string) => {
      const current = await standing(name);
      if (current !== null && current.stackId !== id)
        throw new RetireTargetError(
          "a replacement stands",
          `${name} was made again after this uninstall was approved, so the uninstall stopped and left it as it is`,
        );
    };
    const verifyComplete = async (name: string, id: string) => {
      await noReplacement(name, id);
      if (!(await completed(name, id)))
        throw new RemovalStackMismatch(`${name} has no verified completion for this removal`);
    };
    const waitDeleted = async (name: string, id: string, lease: WindowLease | null) => {
      for (;;) {
        const status = (await readExact(name, id)).stackStatus;
        if (status === "DELETE_FAILED") return false;
        if (status === "DELETE_COMPLETE") {
          await verifyComplete(name, id);
          return true;
        }
        if (timeLeftMs() < (close && lease ? CLOSE_RESERVE_MS : SPARE_MS + POLL_MS)) return "pending" as const;
        if (lease !== null) await renewIfDue(win, lease);
        await sleep(POLL_MS);
      }
    };
    // Only this invocation and its approved target set can hand off the lease. The administrator's
    // runtime step is outside the group. An interrupted invocation leaves its markers to the closer.
    const eligible = names.filter((name) => name !== STACK_NAMES.runtime && snapshot[name] != null);
    const last = eligible.at(-1);
    let held: WindowLease | null = null;
    const windowForDelete = async (name: string, id: string, token: string) => {
      if (!held) {
        const opened = await openWindow(win, "retire", {
          region: regionOf(name),
          stack: name,
          token,
          exact: { stackId: id, owner: scope.install },
        });
        if (opened.ok) opened.lease.held = true;
        return opened;
      }
      const tags = await (held.journalPort ?? win).roleTags();
      if (Object.keys(tags).filter((key) => key.startsWith(WINDOW_TAG_PREFIX)).length >= MAX_WINDOW_TAGS)
        throw new RetireObservationIncomplete("The deploy window is at its marker limit. Run uninstall again.");
      await renewLease(win, held, {
        region: regionOf(name),
        stack: name,
        token,
        exact: { stackId: id, owner: scope.install },
      });
      return { ok: true as const, lease: held };
    };
    const nextDeleteMs = close ? NEXT_SERIAL_DELETE_MS : NEXT_DELETE_MS;
    const canClose = () => close === null || lambdaRemainingTime(context()) >= CLOSE_RESERVE_MS;
    /** The journal while it still names this approval and lease with no write pending. */
    const ownJournal = async (lease: WindowLease) => {
      const state = (await close?.journal.read())?.state;
      return state && state.plan === approval?.body_sha256 && state.lease?.key === lease.key && !state.pending
        ? state
        : null;
    };
    /**
     * A journal step refused because the invocation is ending is no failed delete: the lease stays for fenced recovery
     * and the wait is until it ends. Null for any other error, and for an uncertain write.
     */
    const outOfTime = async (failure: unknown, lease: WindowLease | null) => {
      const error = failure instanceof CloudFormationOutcomeUnknown ? failure.cause : failure;
      if (
        !(error instanceof WindowJournalHold) ||
        error instanceof WindowSettling ||
        error instanceof WindowUnconfirmed ||
        !lease ||
        lease.verificationFailure ||
        lease.attachmentUncertain ||
        canClose()
      )
        return null;
      const open = await ownJournal(lease).catch(() => null);
      return open?.lease && (open.phase === "active" || open.phase === "closing")
        ? new WindowSettling(open.lease.until + 1000)
        : null;
    };
    const finish = async (settled: boolean) => {
      const lease = held;
      held = null;
      if (!lease) return;
      if (lease.verificationFailure)
        throw new RetireTargetError("deploy window closure failed", lease.verificationFailure);
      // An unfinished serial delete keeps its claim, marker and grants for fenced recovery.
      if (close && !settled) return;
      const closed = await closeWindow(settled ? cleanup : win, lease, { settled }).catch(async (error: unknown) => {
        throw (await outOfTime(error, lease)) ?? error;
      });
      if (closed.outsideScope || closed.detachFailed)
        throw new RetireTargetError(
          "deploy window closure failed",
          closed.outsideScope
            ? OUTSIDE_POLICY_SCOPE
            : "The deploy window could not detach its temporary policies after the delete.",
        );
    };
    // Unwind the dispatch guard before closing a lease whose next delete never started.
    const BATCH_PAUSED = { failure: "RETIRE_INCOMPLETE", detail: RETIRE_BATCH_PAUSED } as const;
    const budgetPause = new Error("Insufficient time for another stack deletion");
    const pauseBatch = async () => {
      const lease = held;
      try {
        await finish(true);
      } catch (error) {
        // A serial writer must stop after sealing its first empty inventory. Only a fresh
        // execution can take the second sample. A close that ran out of time leaves its lease
        // for recovery. Never turn any other failed close into a normal pause.
        if (!(error instanceof WindowSettling) || !close || !lease) throw error;
        const state = await ownJournal(lease);
        const sealed = state?.phase === "sample1" && state.sample;
        const unclosed = !canClose() && (state?.phase === "active" || state?.phase === "closing");
        if (!sealed && !unclosed) throw error;
      }
      return BATCH_PAUSED;
    };
    const stacks: RetireStacks = {
      async exists(name) {
        const id = await idOf(name);
        if (id === null) return false;
        await noReplacement(name, id);
        if (name === STACK_NAMES.runtime) {
          let exact: Awaited<ReturnType<typeof readExact>>;
          try {
            exact = await readExact(name, id);
          } catch (error) {
            if (error instanceof AwsError || error instanceof RetireStackAbsent) return true;
            throw error;
          }
          if (exact.stackStatus !== "DELETE_COMPLETE") return true;
          await noReplacement(name, id);
          const completed = await settlement(id, "DELETE_COMPLETE");
          if (completed !== true) throw new RetireObservationIncomplete(completed.detail);
          return false;
        }
        if ((await readExact(name, id)).stackStatus !== "DELETE_COMPLETE") return true;
        await verifyComplete(name, id);
        return false;
      },
      async delete(name, confirmAttempt) {
        const id = await idOf(name);
        if (id === null) return true;
        await noReplacement(name, id);
        const token = tokenOf(id);
        if (name === STACK_NAMES.runtime) throw new RemovalStackMismatch(`${name} belongs to the administrator step`);
        const first = (await readExact(name, id)).stackStatus;
        if (first === "DELETE_COMPLETE") {
          await verifyComplete(name, id);
          return true;
        }
        // An earlier run's delete still running: its own marker holds the window; a second DeleteStack would start nothing.
        if (first === "DELETE_IN_PROGRESS") {
          await finish(true);
          return waitDeleted(name, id, null);
        }
        if (inProgress(first)) throw new Error("another operation is in progress on the approved stack");
        const verifyMembers = async () => {
          const approved = manifest.evidence.stacks[name];
          if (!approved) throw new RetireTargetError("the stack resources were not approved");
          const live = await stackEvidence(async (token) => {
            const page = await cfnIn(regionOf(name)).listStackResources(id, token);
            return {
              items: page.items.map((row) => ({
                logicalId: row.logicalResourceId,
                resourceType: row.resourceType,
                physicalId: row.physicalResourceId,
              })),
              next: page.next,
            };
          });
          const changed = changedStackResource(approved, live);
          if (changed !== undefined)
            throw new RetireTargetError(
              "stack resources changed",
              `${name} was kept. Resource ${changed} changed since approval. A fresh uninstall approval is needed.`,
            );
        };
        await verifyMembers();
        await role();
        // Check before either opening a lease or adding the next marker to a settled lease.
        if (!(lambdaRemainingTime(context()) >= nextDeleteMs)) return pauseBatch();
        const opened = await windowForDelete(name, id, token);
        if (!opened.ok) return { window: opened };
        const lease = opened.lease;
        held = lease;
        return withWindowDispatch(
          win,
          lease,
          async () => {
            const exact = await readExact(name, id);
            if (exact.stackStatus !== first) throw new Error("the approved stack changed before deletion");
            const controller = del(regionOf(name));
            if (exact.enableTerminationProtection) {
              await role();
              await verifiedWindowCall(
                win,
                lease,
                async () => {
                  beforeWrite();
                  await role();
                  await controller.unprotectStack(id, deployRole);
                },
                (e) => e instanceof AwsError && e.operation === "UpdateTerminationProtection" && e.status === 403,
                true,
                () => {
                  beforeWrite();
                  return Promise.resolve();
                },
              );
              if ((await readExact(name, id)).stackStatus !== first)
                throw new RetireTargetError("the approved stack changed while removing protection");
            }
            await role();
            await verifyMembers();
            if (!(await submission(name, id, token, beforeWrite)))
              throw new RemovalStackMismatch(`${name} has no verified delete submission`);
            beforeWrite();
            await verifiedWindowCall(
              win,
              lease,
              async () => {
                await role();
                await verifyMembers();
                beforeWrite();
                if (!(lambdaRemainingTime(context()) >= nextDeleteMs)) throw budgetPause;
                await controller.deleteStack(id, deployRole, token, confirmAttempt);
              },
              (e) => e instanceof AwsError && e.operation === "DeleteStack" && e.status === 403,
              true,
              () => {
                beforeWrite();
                return Promise.resolve();
              },
            );
            return waitDeleted(name, id, lease);
          },
          () => {
            beforeWrite();
            return Promise.resolve();
          },
        );
      },
    };
    let paused: typeof BATCH_PAUSED | undefined;
    return {
      ...manifest.pins,
      finishPass: () => finish(true),
      async exists(name) {
        try {
          const present = await stacks.exists(name);
          if (name === STACK_NAMES.runtime || (name === last && !present)) await finish(true);
          return present;
        } catch (error) {
          await finish(true);
          throw error;
        }
      },
      async delete(name, confirmAttempt) {
        if (paused) return paused;
        let settled = false;
        let handoff = false;
        try {
          const result = await stacks.delete(name, confirmAttempt);
          // The serial journal also needs live approval to seal a close. Finish now if that
          // approval could end inside this invocation instead of handing off the lease.
          const canHandoff = !close || (approval?.until_ms ?? 0) > win.now() + timeLeftMs();
          if (result === true && held && name !== last && held.marker?.stack === name && canHandoff) {
            // The exact DELETE_COMPLETE, submission and signed event were verified by waitDeleted.
            // If the journal cannot release this one marker, leave its evidence for recovery.
            await (held.journalPort ?? win).serialWindow?.terminal(held);
            // Close now, while there is time, instead of handing the lease to a delete that cannot start.
            if (canClose()) handoff = true;
            else paused = await pauseBatch();
          }
          settled = result !== "pending";
          return result;
        } catch (error) {
          if (error === budgetPause) return await pauseBatch();
          if (await outOfTime(error, held)) return BATCH_PAUSED;
          throw error;
        } finally {
          if (!handoff) await finish(settled);
        }
      },
    };
  };
  const lambda = lambdaClient({ ...opts, deadlineMs: KUBE_INVOKE_MS });
  return {
    state,
    now: hooks.now ?? Date.now,
    stacks: unbound,
    async verifyAttempt(run, ref, id, confirmed) {
      const bucket = `wardensec-state-${account}-${scope.install}`;
      await requireAttempt(s3, bucket, attemptKey(scope.install, run), ref, id, (hooks.now ?? Date.now)(), confirmed);
    },
    bindStacks,
    // ECS: there is no retire-kube to invoke, and no cluster or namespace to remove.
    invokeKube: hosting === "ecs" ? null : (payload) => invokeRetireKube(lambda, payload),
  };
}

// Retire-Kube can run for five minutes. Leave time for Lambda to return its final response.
const KUBE_INVOKE_MS = 310_000;

function invokeRetireKube(lambda: ReturnType<typeof lambdaClient>, payload: string) {
  return lambda.invoke("wardensec-gate-retire-kube", "live", JSON.parse(payload) as Record<string, unknown>);
}

type CloudFormationIn = (region: string) => ReturnType<typeof cloudFormationClient>;

const STACK_READ_CONCURRENCY = 3;
const STACK_READ_BACKOFF = [200, 500, 1000];

async function retryStackRead<T>(read: () => Promise<T>, sleep: typeof sleepFor): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (error) {
      const delay = STACK_READ_BACKOFF[attempt];
      const transient =
        (error instanceof AwsError && error.kind === "throttled") ||
        (error instanceof TransportError && error.failure === "network");
      if (delay === undefined || !transient) throw error;
      await sleep(delay);
    }
  }
}

async function readNamedStack(scope: RemovalScope, cfnIn: CloudFormationIn, name: string, sleep: typeof sleepFor) {
  const region = removalRegion(name, scope.region);
  const cfn = cfnIn(region);
  let result: Page<Stack>;
  try {
    result = await retryStackRead(() => cfn.describeStacks(name, null), sleep);
  } catch (error) {
    if (error instanceof RetireStackAbsent) return null;
    throw error;
  }
  const stack = result.items[0];
  if (
    result.next !== null ||
    result.items.length !== 1 ||
    stack === undefined ||
    stack.stackName !== name ||
    !removalArn(stack.stackId, name, scope)
  )
    throw new RemovalStackMismatch(`${name} has an unverified stack identity or Region in ${region}`);
  if (
    !removalOwned(
      scope,
      stack.parameters.filter((p) => p.key === "InstallId").map((p) => p.value ?? ""),
      stack.tags.filter((t) => t.key === "wardensec:install").map((t) => t.value),
    )
  )
    throw new RemovalStackMismatch(`${name} has different install ownership`);
  if (stack.roleArn !== null && stack.roleArn !== deployRoleArnOf(scope))
    throw new RemovalStackMismatch(`${name} has a different CloudFormation execution role`);
  return stack;
}

async function liveRemovalStacks(
  scope: RemovalScope,
  cfnIn: CloudFormationIn,
  approved: RemovalTargets,
  sleep: typeof sleepFor,
  pinned?: RemovalTargets,
) {
  const hub = await readNamedStack(scope, cfnIn, STACK_NAMES.hub, sleep);
  const regional =
    hub === null
      ? Object.keys(pinned ?? {}).filter((name) => memberAuditRegion(name) !== null)
      : memberAuditNames(hub.parameters.find((p) => p.key === "RegionalAuditRegions")?.value);
  const byRegion = new Map<string, string[]>();
  for (const name of [...UNINSTALL_STACKS, ...regional, ...Object.keys(approved).filter(isDefendClusterStack)]) {
    if (name === STACK_NAMES.hub) continue;
    const region = removalRegion(name, scope.region, approved[name]);
    const group = byRegion.get(region);
    if (group) group.push(name);
    else byRegion.set(region, [name]);
  }
  const groups = await Promise.all(
    [...byRegion].map(async ([region, names]) => {
      const read = async (name: string) =>
        [name, await readNamedStack({ ...scope, region }, cfnIn, name, sleep)] as const;
      const stacks = [];
      for (let i = 0; i < names.length; i += STACK_READ_CONCURRENCY)
        stacks.push(...(await Promise.all(names.slice(i, i + STACK_READ_CONCURRENCY).map(read))));
      return stacks;
    }),
  );
  return [[STACK_NAMES.hub, hub] as const, ...groups.flat()];
}

/** The retire role alone may create these write-once records in the existing manifest prefix. */
function deleteSubmission(s3: ReturnType<typeof s3Client>, bucket: string, ref: string) {
  return async (name: string, id: string, token: string, beforeWrite?: () => void) => {
    const { key, body } = retirementSubmission(ref, name, id, token);
    if (beforeWrite) {
      beforeWrite();
      await s3.putObjectIfAbsent(bucket, key, Buffer.from(body));
    }
    const recorded = await s3.getObject(bucket, key, { maxBytes: 2048 }).catch(() => null);
    return recorded !== null && Buffer.from(body).equals(recorded.body);
  };
}

async function checkSignedStacks(
  scope: RemovalScope,
  cfnIn: CloudFormationIn,
  approval: DecommissionView | undefined,
  completed: (name: string, id: string) => Promise<boolean>,
  sleep: typeof sleepFor,
  pinned?: RemovalTargets,
) {
  const approved = signedStackTargets(approval ?? {}, scope);
  const live = Object.fromEntries(
    (await liveRemovalStacks(scope, cfnIn, approved, sleep, pinned)).map(([name, stack]) => [
      name,
      stack?.stackStatus === "DELETE_COMPLETE" ? null : (stack?.stackId ?? null),
    ]),
  );
  await verifyStackBinding(approved, live, scope, approval?.stack_digest, (name, id) =>
    pinned?.[name] === id ? completed(name, id) : Promise.resolve(false),
  );
}

async function signedCompletion(
  scope: RemovalScope,
  cfnIn: CloudFormationIn,
  approval: DecommissionView | undefined,
  name: string,
  id: string,
  submission: ReturnType<typeof deleteSubmission>,
  sleep: typeof sleepFor,
) {
  if (approval?.from_ms == null || approval.until_ms == null) return false;
  const { from_ms, until_ms } = approval;
  const reader = cfnIn(removalRegion(name, scope.region, id));
  const token = removalToken(id, scope.install, signedRunRef(approval));
  if (!(await submission(name, id, token))) return false;

  let next: string | null = null;
  for (let page = 0; page < MAX_REMOVAL_EVENT_PAGES; page++) {
    const events: Page<StackEventSummary> | null = await retryStackRead(
      () => reader.describeStackEvents(id, next),
      sleep,
    ).catch(() => null);
    if (!events) return false;
    if (
      events.items.some(
        (event) =>
          event.stackId === id &&
          event.logicalResourceId === name &&
          event.resourceType === "AWS::CloudFormation::Stack" &&
          event.resourceStatus === "DELETE_COMPLETE" &&
          event.clientRequestToken === token &&
          (event.timestamp?.getTime() ?? 0) >= from_ms &&
          (event.timestamp?.getTime() ?? Infinity) < until_ms,
      )
    ) {
      return true;
    }
    if (!events.next || events.next === next) break;
    next = events.next;
  }
  return false;
}

export function retireUninstallFromEnv(env: Env, context: () => unknown, hooks: RetireHooks) {
  const c = config(env, true);
  const account = accountOf(context);
  if (
    c.releaseBucket !== `wardensec-release-${account}-${c.installId}` ||
    (c.authorityBucket !== "" && !c.authorityBucket.startsWith(`wardensec-authority-${account}-${c.installId}-g`))
  )
    throw new RetireConfigError("a retire bucket names another install");
  const opts = { region: lambdaRegion(env), credentials: lambdaCredentialSource(env), transport: hooks.transport };
  const s3 = s3Client({ ...opts, expectedBucketOwner: account });
  const del = retireS3(opts, account);
  const lambda = lambdaClient({ ...opts, deadlineMs: KUBE_INVOKE_MS });
  const state = c.authorityBucket === "" ? () => Promise.resolve(null) : stateReader(env, context, hooks, "read");
  const scope = removalScope(c, account, opts.region, context);
  const sleep = hooks.sleep ?? sleepFor;
  const cfnIn = (region: string) =>
    cloudFormationClient({
      ...opts,
      region,
      transport: retireStackReadTransport(hooks.transport),
      retryReads: false,
    });
  return uninstallOperations({
    account,
    install: c.installId,
    releaseBucket: c.releaseBucket,
    now: hooks.now ?? Date.now,
    s3: { ...s3, ...retirementS3({ ...opts, expectedBucketOwner: account }) },
    state,
    ...(env[RETIRE_HOSTING] === "ecs" ? {} : { invokeKube: (payload: string) => invokeRetireKube(lambda, payload) }),
    async publishPreview(approved, release, refresh) {
      const proof = await state();
      if (proof?.running_release_sha256 !== release) throw new Error("unverified retirement preview");

      const expected = readRemovalTargets(approved, scope, withRemovalStacks(UNINSTALL_STACKS, JSON.parse(approved)));
      if (expected === null) throw new Error("unverified retirement preview");
      const stacks = await liveRemovalStacks(scope, cfnIn, expected, sleep);
      const names = stacks.map(([name]) => name);
      if (names.length !== Object.keys(expected).length) throw new Error("retirement targets changed");
      const entries = new Map(stacks);
      const hub = entries.get(STACK_NAMES.hub);
      const org = hub?.parameters.filter((p) => p.key === "OrgId");
      const defend = entries.get(STACK_NAMES.defend);
      const cluster = entries.get(STACK_NAMES.cluster);
      const defendStage =
        preparedDefendStack(defend) &&
        settledParameter(hub, "DefendEnabled", "no") &&
        (cluster === null || settledParameter(cluster, "DefendEnabled", "no")) &&
        entries.get(STACK_NAMES.memberDefend) === null &&
        !names.some(isDefendClusterStack)
          ? "prepare"
          : undefined;
      const singleAccount =
        org?.length === 1 &&
        org[0]?.value === "" &&
        entries.get(STACK_NAMES.defend) === null &&
        entries.get(STACK_NAMES.memberDefend) === null &&
        !names.some(isDefendClusterStack) &&
        (await readNamedStack(scope, cfnIn, STACK_NAMES.org, sleep)) === null;
      if (stacks.some(([name, stack]) => expected[name] !== (stack?.stackId ?? null)))
        throw new Error("retirement targets changed");
      const targets = expected;
      const at = (hooks.now ?? Date.now)();
      const statuses = Object.fromEntries(
        stacks.flatMap(([name, stack]) => (stack ? [[name, stack.stackStatus]] : [])),
      );
      const previewStatuses = { ...statuses };
      if (defend)
        previewStatuses[STACK_NAMES.defend] = previewStackStatus(defend.stackStatus, defendStage === "prepare");
      const bytes = new TextEncoder().encode(
        JSON.stringify({
          at,
          release: proof.running_release_sha256,
          targets,
          statuses: previewStatuses,
          singleAccount,
        }),
      );
      const bucket = `wardensec-state-${account}-${c.installId}`;
      const key = retirePreviewKey(c.installId);
      const initial = await s3.putObjectIfAbsent(bucket, key, bytes);
      if (initial.ok) return at + RETIRE_PREVIEW_MAX_AGE_MS;
      const old = await readStoredVersion(
        async () => {
          const held = await s3.getObject(bucket, key, { maxBytes: RETIRE_PREVIEW_MAX_BYTES });
          if (held.etag === null) throw new Error("unconfirmed retirement preview");
          return { body: held.body, etag: held.etag };
        },
        ({ body }) => readRetirePreview(body, scope, proof.running_release_sha256, at, RETIRE_PREVIEW_REFRESH_MS - 1),
      );
      const prior = old.value;
      if (
        !refresh &&
        prior &&
        prior.singleAccount === singleAccount &&
        prior.defendStage === defendStage &&
        Object.keys(prior.targets).length === names.length &&
        names.every((name) => prior.targets[name] === targets[name] && prior.statuses[name] === statuses[name])
      )
        return prior.expires_ms;
      if (old.etag === null || !(await s3.putObjectIfMatch(bucket, key, bytes, old.etag)).ok)
        throw new Error("unconfirmed retirement preview");
      return at + RETIRE_PREVIEW_MAX_AGE_MS;
    },
    async verifyReceiptRemoval(approval) {
      const approved = signedStackTargets(approval, scope);
      const names = withRemovalStacks(RETIRE_STACK_ORDER, approved);
      const stored = await s3
        .getObject(c.authorityBucket, retirementManifestKey(approval.body_sha256), {
          maxBytes: MAX_MANIFEST_BYTES,
        })
        .catch((error: unknown) => {
          if (error instanceof AwsError && error.status === 404) return null;
          throw error;
        });
      const manifest = stored && readPinDecision(Buffer.from(stored.body).toString("utf8"), scope, names);
      const submission = deleteSubmission(s3, c.authorityBucket, approval.body_sha256);
      await checkSignedStacks(
        scope,
        cfnIn,
        approval,
        (name, id) => signedCompletion(scope, cfnIn, approval, name, id, submission, sleep),
        sleep,
        manifest?.targets,
      );
    },
    uninstallAlias: () =>
      /:function:wardensec-gate-retire:uninstall$/.test(
        String((context() as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn ?? ""),
      ),
    authorityForStopped: (id) =>
      readStoppedAuthority(
        { account, region: opts.region, partition: partitionOf(context), install: c.installId },
        id,
        cloudFormationClient({ ...opts, transport: retireStackReadTransport(hooks.transport) }),
        c.authorityBucket,
      ),
    deleteReceipt: (key, version) => del.deleteVersion(c.releaseBucket, key, version),
  });
}

/** `wardensec-gate-retire-kube`'s ports. */
export function retireKubeFromEnv(env: Env, context: () => unknown, hooks: RetireHooks = {}): RetireKubeDeps {
  const c = config(env);
  const clusterArn = env.CLUSTER_ARN ?? "";
  const cluster = clusterOfArn(clusterArn);
  const credentials = lambdaCredentialSource(env);
  const s3 = s3Client({
    region: lambdaRegion(env),
    credentials,
    transport: hooks.transport,
    expectedBucketOwner: cluster.account,
  });
  const token = tokenSource(
    async () => credentials(),
    cluster,
    hooks.now === undefined ? undefined : () => new Date((hooks.now as () => number)()),
  );
  let deleter: KubeDeleter | null = null;
  /** The client for the endpoint and CA the head wrote, for this function's own cluster; read once per warm function. */
  const connect = async (): Promise<KubeDeleter> => {
    if (deleter !== null) return deleter;
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array((await s3.getObject(c.releaseBucket, CLUSTER_KEY, { maxBytes: 64 * 1024 })).body);
    } catch {
      throw new Error("the install service wrote no cluster endpoint this function can read");
    }
    const rec = parseClusterRecord(bytes);
    if (rec === null || rec.cluster_arn !== clusterArn)
      throw new Error("the cluster endpoint record is not this cluster's");
    const endpoint = endpointOf(rec.endpoint.toLowerCase(), rec.certificate_authority);
    const transport = hooks.kubeTransport !== undefined ? hooks.kubeTransport(endpoint) : kubeTransport(endpoint, {});
    deleter = new KubeDeleter({ transport, host: endpoint.host, token });
    return deleter;
  };
  return {
    install: c.installId,
    now: hooks.now ?? Date.now,
    cluster: cluster.name,
    clusterArn,
    chartRefs: (installed) => appliedChartRefs(s3, c.releaseBucket, clusterArn, installed),
    state: stateReader(env, context, hooks, "passed"),
    kube: {
      get: async (ref) => (await connect()).get(ref),
      contents: async (namespace, kinds) => (await connect()).contents(namespace, kinds),
      freeze: async (ref, uid, install, check) => (await connect()).freeze(ref, uid, install, check),
      delete: async (ref, uid, version, check) => (await connect()).delete(ref, uid, version, check),
    },
    sleep: hooks.sleep ?? sleepFor,
  };
}
