import { vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { fold } from "../../authority/kernel/fold.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { AwsError, type HttpRequest, type HttpResponse, type Transport } from "../../awslite/http.js";
import { lambdaClient } from "../../awslite/svc/lambda.js";
import {
  chartObjects,
  inventory as fixtureInventory,
  HUB,
  templateBody,
} from "../../footprint/__fixtures__/uninstall.js";
import type { InstallInventory } from "../../footprint/record.js";
import { headKubePlan } from "../../gate/adopt.js";
import { appliedKey, unionRecordBytes } from "../../gate/kube/apply.js";
import { kubeDryRun } from "../../gate/kube/plan.js";
import { freezeAttempts } from "../../gate/retire/freeze-attempt.js";
import { createRetire, createRetireKube, RETIRE_STACK_ORDER, type RetireStacks } from "../../gate/retire/index.js";
import { appliedChartRefs } from "../../gate/retire/inventory.js";
import { KubeDeleter } from "../../gate/retire/kube.js";
import { pinDecision, readPinDecision } from "../../gate/retire/pins.js";
import { KUBE_KINDS, refOf } from "../../install/kube/address.js";
import type { EmberRegistry } from "../../model/config.js";
import { SdkError, type SdkHandler, sdkLoader } from "../../setup/__fixtures__/sdk.js";
import { CREDENTIALS_PKG } from "../../setup/credentials.js";
import { Bucket as S3Bucket } from "../../testing/__fixtures__/awslite-bucket.js";
import { jsonAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { DAY, iso, keeperId, Ledger, MIN, newKey } from "../../testing/authority-ledger.js";
import { INITIAL_EMBERS_DESCRIPTION } from "../embers.js";
import { CLUSTER_KEY, clusterRecordBytes } from "../kube/cluster-record.js";
import { stackEvidence } from "../removal-evidence.js";
import { signedRunRef, stackRows } from "../removal-stack-binding.js";
import { removalToken, UNINSTALL_STACKS } from "../removal-target.js";
import { kubernetesApproval, retirementManifestKey, retirementSubmission } from "../retirement-manifest.js";
import { WindowWorld } from "./deploy-window.js";
import { edgeTemplate, recordedProtectionChange } from "./edge-protection.js";
import { bodyOf, uninstallBucketVersions } from "./uninstall-bucket-versions.js";
import { uninstallChartClient } from "./uninstall-chart.js";
import type { UninstallEstate } from "./uninstall-estate-types.js";
import {
  assumeUninstallInstaller,
  INSTALLER_KEY,
  retireUninstallFixture,
  uninstallBucketPolicies,
} from "./uninstall-policy.js";
import { progressStore } from "./uninstall-progress-store.js";
import type { UninstallWrite } from "./uninstall-writes.js";

export type { UninstallEstate } from "./uninstall-estate-types.js";

vi.mock("../../launch/delegation-ttl.js", () => ({ parentDelegationTtl: vi.fn().mockResolvedValue(null) }));
vi.mock("../../setup/uninstall/parent-dns.js", async (original) => ({
  ...(await original<Record<string, unknown>>()),
  delegationWithdrawn: vi.fn().mockResolvedValue({ state: "withdrawn" }),
}));

// Test-only: an estate to uninstall, end to end. Setup's SDK calls are answered by sdkLoader handlers over this model;
// its signed calls (the retire's Invoke, the tag search, KMS, Logs) go out on a transport whose Lambda endpoint runs
// the gate's own retire functions (createRetire, and createRetireKube behind it) over the same model, folding a
// ledger with a keeper's signed install.decommission. Nothing stands in for the retire.

export const VALIDATION_ZONE = "ZWARDENDNS";
export const VALIDATION_SETS = ["console", "sign"].map((label) => ({
  Name: `_proof.${label}.wardensec.test.`,
  Type: "CNAME",
  TTL: 300,
  ResourceRecords: [{ Value: `_${label}.acm-validations.aws.` }],
}));
export const STATE_BUCKET = "wardensec-state-111111111111-q2r3s4t5";
export const EDGE_ALB =
  "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/wardensec-q2r3s4t5-e1/0123456789abcdef";
const FIREWALL_ID = "00000000-0000-4000-8000-000000000002";
const FIREWALL_ARN = `arn:aws:wafv2:us-east-1:111111111111:regional/webacl/wardensec-edge/${FIREWALL_ID}`;
export const EDGE_LOG_BUCKET = "wardensec-edge-logs-111111111111-q2r3s4t5";
export const TOPIC = "arn:aws:sns:us-east-1:111111111111:wardensec-notices";
const ADOPTED = "a".repeat(64);
const RETAINED_LEDGER = ["wd-StateBucket", "wd-AuthorityBucket"];
/** How long one retire invocation watches a delete: its 900-second timeout less the 70 seconds wiring.ts keeps. */
export const RETIRE_WATCH_MS = 830_000;

const notFound = (code: string, status = 400): never => {
  throw new SdkError(code, status);
};

export function uninstallEstate(
  o: {
    scannedEstate?: InstallInventory;
    sharedNote?: string;
    noRetentionHeaders?: boolean;
    orgStack?: boolean;
    kubeUnread?: boolean;
    missingKubeAnswer?: (key: string) => HttpResponse | undefined;
    keepDependants?: boolean;
    fullWorkloads?: boolean;
    legacyAppliedChart?: boolean;
    historicalTags?: readonly string[];
    historicalReads?: Record<string, SdkHandler>;
    keptAuthorityVersions?: SdkHandler;
    /** Keys KMS describes beside the install's own, by ARN: a key a stack's delete scheduled, say. */
    historicalKeys?: Readonly<Record<string, { readonly KeyState: string; readonly DeletionDate?: number } | "denied">>;
    refusedKubeDelete?: string;
    renderUnread?: boolean;
    chartRelease?: string;
    olderGate?: boolean;
    olderHub?: boolean;
    interruptReceiptDrain?: { once: boolean };
    decommission?: boolean;
    creationTimestamp?: (key: string, recordedMs: number) => string | undefined;
    decommissionTiming?: { readonly nowMs: number; readonly expiresMs: number };
    /**
     * When the decommission is signed (ledger milliseconds). Defaults to two hours before the fold's now, so the
     * solo-signed removal is past its 1-hour lock and its 72-hour effect window covers the whole fake-clock run.
     */
    decommissionSignedAtMs?: number;
    absentAtPreview?: readonly string[];
    stackUuid?: Readonly<Record<string, string>>;
    /** What the state bucket's footprint says instead of the estate's true inventory (a planted row, say). */
    written?: (inv: InstallInventory) => InstallInventory;
    /** AWS denies the selected read while leaving the modeled estate intact. */
    denyRead?: (action: string, input: Readonly<Record<string, unknown>>) => boolean;
    foreignStack?: string;
    lateExecutor?: boolean;
    writerTimeout?: number;
    foreignZoneRecord?: boolean;
    validationZone?: "own" | "customer" | "unread";
    sharedPrivateDns?: boolean;
    verifierReference?: () => boolean;
    nodeStillRegistered?: boolean;
    cutAfterHub?: boolean;
    /** The two kept buckets are inventoried under the names an install gives them, so a removal can bind them. S3 finds neither. */
    boundStorage?: true;
    raceProof?: () => boolean;
    missingAlb?: boolean;
    albAttributes?: string[];
    retiringPreview?: (parameters: unknown) => unknown;
    afterRetireDelete?: (name: string) => void;
    /**
     * Stacks whose deletes run `ms[name]` on the estate's clock and then end gone, or DELETE_FAILED for `failed`. As
     * retire/wiring.ts does, one invocation watches its deletes for at most `RETIRE_WATCH_MS` in all and then answers
     * that a stack is still deleting; a later invocation finds it DELETE_IN_PROGRESS under this removal's token and
     * watches again without a second DeleteStack. `advance` moves the test's clock by the time a watch takes.
     * `foreign`: CloudFormation's events carry another request's token, as when someone else's delete is the one
     * running. While the hub's own delete runs, the install service folds nothing (its role goes first, as on AWS) and
     * refuses every uninstall request.
     */
    slowDelete?: {
      readonly ms: Readonly<Record<string, number>>;
      readonly failed?: string;
      readonly advance: (ms: number) => void;
      readonly foreign?: true;
    };
    stackChildren?: Record<string, Record<string, string>>;
    /** The gate's stack runs as Wardensec-Deploy too, as a gate that updated itself leaves it. */
    gateAsDeploy?: boolean;
    deployRoleId?: () => string;
    lostKeyReply?: boolean;
    pendingAliasTarget?: string;
    partialObjectDeletes?: boolean;
    repositoryCreatedAt?: Record<string, Date>;
    foreignGuard?: boolean;
    /** The organization's answer to the guard's detach: refused, or lost with the change made, not made, unread, or followed by another policy of the same name. */
    detach?: "refused" | "lost_applied" | "lost_unapplied" | "lost_unread" | "lost_replaced";
    hubRead?: "emptyPage" | "validationError";
    /** Buckets in the account that no Warden stack declares, with their object counts. */
    foreignBuckets?: Record<string, number>;
    /**
     * The gate's retire has pinned the stack set (its first approved request, every stack standing then) in the
     * authority bucket the hub names.
     */
    pinned?: boolean;
    /**
     * An ECS install: wardensec-ecs, no cluster. As on AWS, the hub puts its checks function's network interfaces and
     * security group into the ECS stack's VPC, so a delete of wardensec-ecs fails while wardensec-hub stands, and the
     * hub's interfaces never go while it does. `failFirstDelete`: its first delete fails while Fargate network
     * interfaces linger in its VPC (two reads), and the next succeeds. `activeRevision`: a revision of
     * wardensec-scanner registered outside the stack stays ACTIVE after the stack is gone.
     */
    provisioningTag?: "denied" | "stray";
    /** What DescribeSecret answers for the decoy registry on each read. Defaults to the empty value the hub writes. */
    decoyRegistry?: () => Readonly<Record<string, unknown>> | "denied" | "missing";
    /** The signed decoy registration the fold answers with. This ledger holds no licence, so it cannot sign one itself. */
    decoyRegistration?: EmberRegistry;
    ecs?: {
      readonly failFirstDelete?: boolean;
      readonly scanner?: {
        changedTarget?: boolean;
        stillEnabled?: boolean;
        pending: number;
        departed?: boolean;
        service?: "owned" | "orphan";
        foreign?: boolean;
        stuck?: boolean;
        race?: boolean;
        scheduled: number;
      };
      /** Live runtime interfaces persist until CloudFormation receives its first delete. */
      readonly liveUntilDelete?: boolean;
      readonly activeRevision?: boolean;
      readonly foreignInactiveRevision?: boolean;
      readonly denyTaskTags?: boolean;
      readonly denyTaskSecondPage?: boolean;
      readonly omitTaskTag?: boolean;
      readonly partialTaskDeletes?: boolean;
    };
  } = {},
): UninstallEstate {
  const fixture =
    o.scannedEstate ??
    fixtureInventory({
      defend: false,
      members: false,
      chart: false,
      ...(o.orgStack ? { orgStack: true } : {}),
      ...(o.ecs === undefined ? {} : { ecs: true }),
    });
  const releaseBucket = `wardensec-release-${HUB.account}-${fixture.install_id}`;
  const spool = `wardensec-spool-${HUB.account}-${fixture.install_id}`;
  const writerProperties = new Map<string, Record<string, unknown>>();
  for (const stack of ["edge", "hub", "hub-global", "defend", "member-defend", "gate", "ecs", "applier"]) {
    const { Resources } = templateBody(stack) as {
      Resources: Record<string, { Type: string; Properties?: Record<string, unknown> }>;
    };
    for (const [logical, r] of Object.entries(Resources)) {
      if (
        [
          "AWS::Events::Rule",
          "AWS::Lambda::Function",
          "AWS::Scheduler::Schedule",
          "AWS::Scheduler::ScheduleGroup",
        ].includes(r.Type) &&
        r.Properties
      )
        writerProperties.set(`stack:wardensec-${stack}/${logical}`, r.Properties);
    }
  }
  const writerId = (r: { origin: string; name: string }) => {
    const props = writerProperties.get(`${r.origin}/${r.name}`);
    const name = props?.FunctionName ?? props?.Name;
    return typeof name === "string" ? name : undefined;
  };
  const inv = {
    ...fixture,
    rows: fixture.rows.map((r) => {
      const writer = writerId(r);
      if (writer) return { ...r, id: writer };
      return r.name === "Alb"
        ? { ...r, id: EDGE_ALB }
        : r.name === "WebAcl"
          ? { ...r, id: `wardensec-edge|${FIREWALL_ID}|REGIONAL` }
          : o.boundStorage && r.name === "StateBucket"
            ? { ...r, id: STATE_BUCKET }
            : o.boundStorage && r.name === "AuthorityBucket"
              ? { ...r, id: `wardensec-authority-${HUB.account}-${fixture.install_id}-g01` }
              : r.name === "EdgeLogBucket"
                ? { ...r, id: EDGE_LOG_BUCKET }
                : r.name === "InstallGuardPolicy"
                  ? { ...r, id: "p-install1" }
                  : r.name === "GuardHubPolicy"
                    ? { ...r, id: "p-guardhub1" }
                    : r.name === "NoDataPolicy"
                      ? { ...r, id: "p-nodata001" }
                      : r.name === "ReleaseBucket"
                        ? { ...r, id: releaseBucket }
                        : r.name === "SpoolBucket"
                          ? { ...r, id: spool }
                          : r;
    }),
  };
  if (o.validationZone !== "customer") {
    inv.rows = inv.rows.map((row) =>
      (row.name === "PublicZone" && row.origin === "stack:wardensec-base") ||
      (row.name === "Zone" && row.origin === "stack:wardensec-address")
        ? { ...row, id: VALIDATION_ZONE }
        : row,
    );
  }
  const written = o.written === undefined ? inv : o.written(inv);
  const stacks = new Set<string>(
    inv.rows.flatMap((r) => (r.origin.startsWith("stack:") ? [r.origin.slice("stack:".length)] : [])),
  );
  // The organization's stack stands in the management account, which this account's CloudFormation never lists.
  stacks.delete("wardensec-org");
  if (o.lateExecutor) stacks.add("wardensec-member-defend");
  const protectedOn = new Set(["wd-UserPool", EDGE_ALB, ...stacks]);
  const buckets = new Map<string, number>([
    ...[EDGE_LOG_BUCKET, "wd-AdvisoriesBucket", "wd-SignedCodeBucket", spool, releaseBucket].map(
      (b): [string, number] => [b, 3],
    ),
    ...Object.entries(o.foreignBuckets ?? {}),
  ]);
  const versionModel = uninstallBucketVersions(buckets, releaseBucket, HUB.account, () => estate.clock(), notFound);
  const repositories = new Map([
    ["wd-ChartRepository", 2],
    ["wd-ImageRepository", 4],
  ]);
  const kube = new Set(
    o.ecs === undefined
      ? ["Deployment/wardensec-console", "Role/gate", "Role/retire", "RoleBinding/retire", "Namespace"]
      : [],
  );
  if (!o.ecs && o.fullWorkloads) {
    for (const { kind, name } of chartObjects(true).map(refOf)) if (kind !== "Namespace") kube.add(`${kind}/${name}`);
  }
  const kubeUids = new Map<string, string>();
  const kubePolicies: string[] = [];
  const clusterArn = `arn:aws:eks:${HUB.region}:${HUB.account}:cluster/prod`;
  const renderStore = new Map<string, Uint8Array>();
  const render = async () => {
    const spec = {
      v: 1 as const,
      release_sha256: o.chartRelease ?? ADOPTED,
      values_sha256: "b".repeat(64),
      cluster_arn: clusterArn,
      namespace: "wardensec",
      delivery: "setup" as const,
      keeper_values: [],
      objects: chartObjects(o.fullWorkloads),
    };
    // The recorded installation started with its administrator-owned objects present.
    const seeded = new Map(
      spec.objects
        .filter(
          (o) =>
            o.kind === "Namespace" ||
            [
              "Role",
              "ClusterRole",
              "RoleBinding",
              "ClusterRoleBinding",
              "ValidatingAdmissionPolicy",
              "ValidatingAdmissionPolicyBinding",
            ].includes(String(o.kind)),
        )
        .map((o) => {
          const r = refOf(o);
          return [[r.kind, r.namespace, r.name].join("/"), o] as const;
        }),
    );
    const client = uninstallChartClient(spec.objects);
    for (const [key, object] of seeded) client.live.set(key, object);
    if (o.legacyAppliedChart) {
      for (const object of spec.objects) {
        const ref = refOf(object);
        const key = [ref.kind, ref.namespace, ref.name].join("/");
        if (seeded.has(key)) continue;
        const earlier = await client.dryRunApply(object, "apply");
        if (!earlier.ok) throw new Error("the historical server-side apply did not store the fixture object");
        const live = earlier.object;
        (live.metadata as Record<string, unknown>).uid = "22222222-2222-4222-8222-222222222222";
        client.live.set(key, live);
        const metadata = live.metadata as { managedFields: { manager: string; operation: string }[] };
        const owners = metadata.managedFields.filter((field) => field.manager === "wardensec-gate");
        if (owners.length !== 1 || owners[0]?.operation !== "Apply")
          throw new Error("the earlier chart fixture must have apply-only ownership");
        if (ref.kind === "Deployment") {
          const controller = {
            manager: "deployment-controller",
            operation: "Update",
            apiVersion: object.apiVersion,
            fieldsType: "FieldsV1",
            subresource: "status",
            fieldsV1: { "f:status": { "f:replicas": {} } },
          };
          metadata.managedFields.push(controller);
          live.status = { replicas: 1 };
        }
      }
    }
    const applied = await headKubePlan(
      {
        store: {
          get: async (key) => renderStore.get(key) ?? null,
          putIfAbsent(key, bytes) {
            if (renderStore.has(key)) return Promise.resolve("exists");
            renderStore.set(key, bytes);
            return Promise.resolve("put");
          },
        },
        async invoke(payload) {
          const dry = await kubeDryRun({
            ...spec,
            rendered: spec.objects,
            client,
          });
          return JSON.stringify({ ...dry, ...JSON.parse(payload) });
        },
      },
      spec,
    );
    if (!applied.ok) throw new Error("fixture chart plan failed");
    if (
      o.legacyAppliedChart &&
      applied.plan.objects.some((row) => row.action === "create" || row.creation_fields_sha256)
    )
      throw new Error("the recorded earlier chart may not require a create or handoff");
    const hash = applied.kube_plan_sha256;
    const reading = { state: "settled" as const, object: null, reason: null };
    renderStore.set(
      CLUSTER_KEY,
      clusterRecordBytes({
        cluster_arn: clusterArn,
        endpoint: "https://fixture.eks.amazonaws.com",
        certificate_authority: "fixture",
        controllers: {
          kube_plan_sha256: hash,
          measured_at: "2026-10-20T08:00:00Z",
          waited_s: 0,
          eso: reading,
          lbc: reading,
        },
      }),
    );
    if (!o.renderUnread) renderStore.set(appliedKey(hash), unionRecordBytes(hash));
  };
  let dependantPoll = 0;
  const replica = "ReplicaSet/wardensec-console-1";
  const pod = "Pod/wardensec-console-1-a";
  if (o.ecs === undefined) {
    kube.add(replica);
    kube.add(pod);
  }
  const uidFor = (key: string) => kubeUids.get(key) ?? key.replace("/", "--");
  // ECS: each family's revisions as ECS holds them. The stack registered 1 to 3 (3 is its physical id) and, deleted,
  // leaves them all INACTIVE; `activeRevision` adds a 4 of the scanner's that someone else registered.
  const ECS_FAMILIES = [
    "wardensec-console",
    "wardensec-egress",
    "wardensec-lane",
    "wardensec-preview",
    "wardensec-scanner",
  ];
  const otherRevision = `arn:aws:ecs:us-east-1:${HUB.account}:task-definition/wardensec-scanner:4`;
  const taskDefinitions = new Map<string, string>();
  if (o.ecs !== undefined) {
    for (const f of ECS_FAMILIES)
      for (const n of [1, 2, 3])
        taskDefinitions.set(`arn:aws:ecs:us-east-1:${HUB.account}:task-definition/${f}:${n}`, "ACTIVE");
    if (o.ecs.activeRevision === true) taskDefinitions.set(otherRevision, "ACTIVE");
    if (o.ecs.foreignInactiveRevision === true) taskDefinitions.set(otherRevision, "INACTIVE");
  }
  const ecsVpc = "vpc-0a1b2c3d4e5f60718";
  let interfaces = o.ecs?.failFirstDelete === true ? 2 : 0;
  let ecsDeleteFailed = false;
  const scanner = o.ecs?.scanner;
  let scheduleState = "ENABLED";
  let lastTick: number | undefined;
  const ecsArn = `arn:aws:ecs:${HUB.region}:${HUB.account}:cluster/wardensec`;
  const taskPrefix = ecsArn.replace(":cluster/", ":task/") + "/";
  const scannerDef = [...taskDefinitions.keys()].find((arn) => arn.endsWith("/wardensec-scanner:3"));
  const pendingTasks = new Set(
    Array.from({ length: scanner?.pending ?? 0 }, (_, i) => taskPrefix + i.toString(16).padStart(32, "0")),
  );
  const tickScanner = () => {
    const tick = Math.floor(estate.clock() / 300000);
    // Each tick of the enabled schedule starts one scanner task in the cluster, as RunTask does: listed and stoppable.
    if (scanner && lastTick !== undefined && scheduleState === "ENABLED" && stacks.has("wardensec-ecs"))
      for (let t = lastTick + 1; t <= tick; t++) {
        scanner.scheduled += 1;
        pendingTasks.add(`${taskPrefix}5${t.toString(16).padStart(31, "0")}`);
      }
    lastTick = tick;
  };
  const interfaceReads: number[] = [];
  const kms = new Set(["wd-SecretsKey", "wd-SecretsKeyAlias"]);
  const logs = new Set(["wd-LedgerLogGroup"]);
  const keyId = "4adacf4c-33a5-4459-ad6a-dc01a6e0548c";
  let keyDeletionDate: number | undefined;
  const zones = new Set([o.validationZone === "customer" ? "wd-Zone" : VALIDATION_ZONE]);
  let validationPresent = o.validationZone === "own" || o.validationZone === "customer";
  const pools = new Set(["wd-UserPool"]);
  const deletes: string[] = [];
  const progress: string[] = [];
  const attemptVersions: string[] = [];
  const attemptObjects = progressStore(attemptVersions);
  const progressObjects = progressStore(progress);
  const mails: string[] = [];
  const uninstallCalls: Record<string, unknown>[] = [];
  const receiptKey = `gate/create-receipts/intent/${"a".repeat(64)}.json`;
  const receipts = new Map([
    ["receipt1", receiptKey],
    ["receipt2", receiptKey],
  ]);
  const retireCalls: Record<string, unknown>[] = [];
  // The policies of wardensec-org on the hub account: the install guard, and what stands until its administrator acts.
  const guard = {
    attached: o.orgStack === true,
    hub: o.orgStack === true,
    noData: o.orgStack === true,
    replaced: false,
    /** Which policy reads AWS refuses: every one, only the resource control policies, or all since the account left. */
    unread: false as boolean | "resource" | "left",
  };

  // The ledger: genesis, then one keeper's decommission for the adopted release, signed two hours before the
  // fold's now so it is past its 1-hour lock with its whole effect window ahead.
  const L = new Ledger(HUB.account, inv.install_id);
  L.t = Date.parse("2026-10-20T09:45:00Z");
  const a = newKey(keeperId(1));
  L.genesis([a]);
  const stackIdOf = (name: string) =>
    `arn:aws:cloudformation:us-east-1:${HUB.account}:stack/${name}/${o.stackUuid?.[name] ?? "00000000-0000-0000-0000-000000000001"}`;
  for (const name of o.absentAtPreview ?? []) stacks.delete(name);
  const stackTargets = stackRows(
    Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, stacks.has(name) ? stackIdOf(name) : null])),
    "us-east-1",
  );
  // The solo-signed removal is past its 1-hour lock at the fold and its 72-hour effect window still covers the
  // fake-clock run: sign it two hours before the fold's now (L.now takes the offset from the ledger's clock).
  const foldOffsetMs = o.decommissionTiming?.nowMs ?? 3 * DAY + 10 * MIN;
  const signT = Math.max(L.t, o.decommissionSignedAtMs ?? L.t + foldOffsetMs - 2 * 60 * MIN);
  const keepT = L.t;
  if (signT !== L.t) L.t = signT;
  const decommission =
    o.decommission === false
      ? null
      : L.put(
          "install.decommission",
          keeperId(1),
          {
            release_sha256: ADOPTED,
            stack_targets: stackTargets,
            stack_digest: removalStackDigest(stackTargets),
            reason: "retire",
            not_before: iso(L.t),
            expires: iso(L.t + (o.decommissionTiming?.expiresMs ?? 5 * DAY)),
          },
          { key: a, ...(o.sharedNote ? { header: { note: o.sharedNote } } : {}) },
        );
  L.t = keepT;
  const folded = (): FoldState => fold(L.input(), L.now(foldOffsetMs));
  const tokenRecord = folded().install_records.decommissions.find((v) => v.body_sha256 === decommission?.body_sha256);
  const tokenRef = tokenRecord?.from_ms != null ? signedRunRef(tokenRecord) : undefined;
  const decisionMs = folded().decisions.find((d) => d.body_sha256 === decommission?.body_sha256)?.lm ?? L.t;
  const pinnedKey = decommission && retirementManifestKey(decommission.body_sha256);

  const stackNameOf = (selector: unknown) => String(selector).split("/").at(1) ?? String(selector);
  const deleted = new Map<string, string>();
  const submissions = new Map<string, string>();
  /** The slow delete's start on the clock while it runs, and the stacks whose delete failed. */
  const deletingSince = new Map<string, number>();
  /** When the install service's last retire invocation began, on the estate's clock. */
  let invokedAt = 0;
  /** CloudFormation ends a slow delete when its time has passed, whether or not anyone is watching it. */
  const settle = () => {
    for (const [name, since] of deletingSince) {
      if (estate.clock() < since + (o.slowDelete?.ms[name] ?? 0)) continue;
      deletingSince.delete(name);
      if (o.slowDelete?.failed === name) deleteFailed.add(name);
      else completeDeletion(name);
    }
  };
  const deleteFailed = new Set<string>();
  const deployedRole = `arn:aws:iam::${HUB.account}:role/Wardensec-Deploy`;
  const releaseStack = "wardensec-release";
  let retiring = false;
  let changeParameters: unknown;
  const retiringChange = `arn:aws:cloudformation:us-east-1:${HUB.account}:changeSet/wd-retiring/${"0".repeat(32)}`;
  const authorityBucket = `wardensec-authority-${HUB.account}-${inv.install_id}-g01`;
  const pinnedTargets = Object.fromEntries(
    RETIRE_STACK_ORDER.map((name) => [name, stacks.has(name) ? stackIdOf(name) : null]),
  );
  let storedManifest: string | null = null;
  const pinnedText = async () =>
    JSON.stringify({
      targets: pinnedTargets,
      kept_after_signature: [],
      kube_cluster: o.ecs ? null : "prod",
      kube_objects: o.ecs
        ? []
        : ["Deployment/wardensec-console", "Role/gate"].map((key) => {
            const [kind, name] = key.split("/");
            return `prod/${kind}/wardensec/${name}/${uidFor(key)}`;
          }),
      evidence: {
        roleId: "AROA00000000000000001",
        stacks: Object.fromEntries(
          await Promise.all(
            Object.entries(pinnedTargets)
              .filter(([, id]) => id !== null)
              .map(async ([name]) => [
                name,
                await stackEvidence(async () => ({
                  next: null,
                  items: inv.rows
                    .filter((row) => row.origin === `stack:${name}`)
                    .map((row) => ({ logicalId: row.name, resourceType: row.kind, physicalId: row.id })),
                })),
              ]),
          ),
        ),
      },
    });
  const initialStackIds = new Set([...stacks].map(stackIdOf));
  const initialKube = new Set(kube);
  const ownedRevisions = new Set([...taskDefinitions.keys()].filter((arn) => arn !== otherRevision));
  const otherWrites: UninstallWrite[] = [];
  const recordGateSubmission = (name: string) => {
    if (!decommission) throw new Error("missing decommission");
    const id = stackIdOf(name);
    const receipt = retirementSubmission(
      decommission.body_sha256,
      name,
      id,
      removalToken(id, inv.install_id, tokenRef),
    );
    submissions.set(receipt.key, receipt.body);
  };
  const completeDeletion = (name: string) => {
    stacks.delete(name);
    deleted.set(name, removalToken(stackIdOf(name), inv.install_id, tokenRef));
  };
  const hubVpc = "vpc-0123456789abcdef0";
  const node = "i-0123456789abcdef0";
  const hubStack = () => ({
    StackName: "wardensec-hub",
    StackId: stackIdOf("wardensec-hub"),
    CreationTime: new Date("2026-10-01T00:00:00Z"),
    StackStatus: deleted.has("wardensec-hub")
      ? "DELETE_COMPLETE"
      : deletingSince.has("wardensec-hub")
        ? "DELETE_IN_PROGRESS"
        : deleteFailed.has("wardensec-hub")
          ? "DELETE_FAILED"
          : "UPDATE_COMPLETE",
    EnableTerminationProtection: true,
    Parameters: [
      { ParameterKey: "Hosting", ParameterValue: o.ecs === undefined ? "eks" : "ecs" },
      { ParameterKey: "ClusterName", ParameterValue: o.ecs === undefined ? "prod" : "" },
      { ParameterKey: "InstallId", ParameterValue: inv.install_id },
      { ParameterKey: "OrgId", ParameterValue: o.orgStack ? "o-abcdefghij" : "" },
      { ParameterKey: "VpcId", ParameterValue: hubVpc },
    ],
    Outputs: [
      { OutputKey: "StateBucketName", OutputValue: STATE_BUCKET },
      { OutputKey: "NoticeTopicArn", OutputValue: TOPIC },
      { OutputKey: "AuthorityBucketName", OutputValue: authorityBucket },
    ],
  });
  let protectionInput: Record<string, unknown> = {};
  let protectionChange: string | null = null,
    edgeProtected = true;
  let edgeEnabled = "yes";
  let edgeUpdate: { id: string; enabled: string } | undefined;
  const windows = new WindowWorld(HUB.account);
  windows.tags.set("wardensec:hosting", o.ecs === undefined ? "eks" : "ecs");
  const administrator = { Account: HUB.account, Arn: `arn:aws:sts::${HUB.account}:assumed-role/Admin/you` };
  const concurrency = new Map<string, number>();
  const disabledAlarms = new Set<string>();
  const windowSdk = windows.sdk();
  const handlers: Record<string, SdkHandler> = {
    ...windowSdk,
    "iam:GetRole": () => ({
      Role: { RoleId: o.deployRoleId?.() ?? "AROA00000000000000001", Arn: deployedRole },
    }),
    "cloudwatch:DescribeAlarms": (i) => ({
      MetricAlarms: (i.AlarmNames as string[]).map((name) => ({
        AlarmName: name,
        AlarmArn: `arn:aws:cloudwatch:${HUB.region}:${HUB.account}:alarm:${name}`,
        ActionsEnabled: !disabledAlarms.has(name),
      })),
    }),
    "cloudwatch:DisableAlarmActions": (i) => {
      for (const name of i.AlarmNames as string[]) disabledAlarms.add(name);
      return {};
    },
    "lambda:ListVersionsByFunction": (i) => ({
      Versions: [{ FunctionArn: i.FunctionName, Version: "$LATEST", Timeout: o.writerTimeout ?? 45 }],
    }),
    "lambda:GetFunctionConcurrency": (i) => {
      const reserved = concurrency.get(String(i.FunctionName));
      return reserved === undefined ? {} : { ReservedConcurrentExecutions: reserved };
    },
    "lambda:PutFunctionConcurrency": (i) => {
      concurrency.set(String(i.FunctionName), Number(i.ReservedConcurrentExecutions));
      return { ReservedConcurrentExecutions: i.ReservedConcurrentExecutions };
    },
    "cloudformation:ListStackResources": (i) => {
      const name = stackNameOf(i.StackName);
      if ((!stacks.has(name) && !deleted.has(name)) || stackIdOf(name) !== i.StackName)
        return notFound("ValidationError");
      return {
        StackResourceSummaries: inv.rows
          .filter((row) => row.origin === `stack:${name}`)
          .map((row) => ({
            LogicalResourceId: row.name,
            ResourceType: row.kind,
            PhysicalResourceId: o.stackChildren?.[name]?.[row.name] ?? row.id,
          })),
      };
    },
    "cloudformation:DescribeStacks": (i) => {
      settle();
      if (o.denyRead?.("DescribeStacks", i) === true) return notFound("AccessDenied", 403);
      const name = stackNameOf(i.StackName);
      if (i.StackName === "wardensec-hub" && o.hubRead === "emptyPage") return { Stacks: [], NextToken: "more" };
      if (i.StackName === "wardensec-hub" && o.hubRead === "validationError") return notFound("ValidationError");
      if (!stacks.has(name) && (i.StackName !== stackIdOf(name) || !deleted.has(name))) {
        const error = new SdkError("ValidationError", 400);
        error.message = `Stack with id ${i.StackName} does not exist`;
        throw error;
      }
      if (name === "wardensec-hub") return { Stacks: [hubStack()] };
      return {
        Stacks: [
          {
            StackName: name,
            StackId: stackIdOf(name),
            CreationTime: new Date("2026-10-01T00:00:00Z"),
            StackStatus: deleted.has(name)
              ? "DELETE_COMPLETE"
              : deletingSince.has(name)
                ? "DELETE_IN_PROGRESS"
                : deleteFailed.has(name)
                  ? "DELETE_FAILED"
                  : name === "wardensec-ecs" && ecsDeleteFailed
                    ? "DELETE_FAILED"
                    : name === "wardensec-ecs" && o.ecs?.liveUntilDelete
                      ? "UPDATE_COMPLETE"
                      : name === "wardensec-edge" && !edgeProtected
                        ? "UPDATE_COMPLETE"
                        : name === releaseStack && retiring
                          ? "UPDATE_COMPLETE"
                          : "CREATE_COMPLETE",
            ...(name === "wardensec-gate"
              ? { Outputs: [{ OutputKey: "DeployWindowProtocol", OutputValue: "1" }] }
              : {}),
            ...(name === releaseStack
              ? { RoleARN: deployedRole, Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: releaseBucket }] }
              : {}),
            ...(["wardensec-edge", "wardensec-address", ...(o.gateAsDeploy ? ["wardensec-gate"] : [])].includes(name)
              ? { RoleARN: deployedRole }
              : {}),
            ...(name === "wardensec-address"
              ? {
                  Outputs: [
                    {
                      OutputKey: "ZoneId",
                      OutputValue:
                        inv.rows.find(
                          (row) =>
                            (row.name === "PublicZone" && row.origin === "stack:wardensec-base") ||
                            (row.name === "Zone" && row.origin === "stack:wardensec-address"),
                        )?.id ?? "",
                    },
                    {
                      OutputKey: "2NameServers",
                      OutputValue: "ns-1.awsdns-01.org, ns-2.awsdns-02.net, ns-3.awsdns-03.com, ns-4.awsdns-04.co.uk",
                    },
                  ],
                }
              : {}),
            ...(name === "wardensec-ecs" ? { Outputs: [{ OutputKey: "VpcId", OutputValue: ecsVpc }] } : {}),
            EnableTerminationProtection: protectedOn.has(name),
            Parameters: [
              ...(name === "wardensec-edge"
                ? [
                    { ParameterKey: "EdgeWebAclArn", ParameterValue: FIREWALL_ARN },
                    { ParameterKey: "EdgeDeletionProtection", ParameterValue: edgeProtected ? "on" : "off" },
                    { ParameterKey: "EdgeGeneration", ParameterValue: "1" },
                  ]
                : []),
              ...(name === "wardensec-defend"
                ? [
                    { ParameterKey: "Hosting", ParameterValue: o.ecs === undefined ? "eks" : "ecs" },
                    { ParameterKey: "HubVpcId", ParameterValue: o.ecs === undefined ? hubVpc : "" },
                  ]
                : []),
              ...(name === "wardensec-ecs" ? [{ ParameterKey: "Vpc", ParameterValue: ecsVpc }] : []),
              { ParameterKey: "InstallId", ParameterValue: name === o.foreignStack ? "aaaaaaaa" : inv.install_id },
              ...(name === "wardensec-base"
                ? [
                    { ParameterKey: "PublicZoneName", ParameterValue: "wd.example.com" },
                    { ParameterKey: "Hosting", ParameterValue: o.ecs === undefined ? "eks" : "ecs" },
                  ]
                : []),
              ...(name === "wardensec-address"
                ? [
                    { ParameterKey: "WhereDnsLives", ParameterValue: "elsewhere" },
                    { ParameterKey: "ZoneName", ParameterValue: "wd.example.com" },
                  ]
                : []),
              ...(name === releaseStack
                ? [
                    ...["NodeRoleArn", "BootstrapPrincipalArn", "GateZipSha256", "GateTemplateSha256"].map(
                      (ParameterKey) => ({ ParameterKey, ParameterValue: "" }),
                    ),
                    { ParameterKey: "Retiring", ParameterValue: retiring ? "yes" : "no" },
                  ]
                : []),
              ...(name === "wardensec-edge" && o.validationZone !== "unread"
                ? [
                    {
                      ParameterKey: "ZoneId",
                      ParameterValue: o.validationZone === "customer" ? "ZCUSTOMER" : VALIDATION_ZONE,
                    },
                  ]
                : []),
              ...(name === "wardensec-cluster"
                ? [
                    { ParameterKey: "ClusterName", ParameterValue: "prod" },
                    { ParameterKey: "NodeGroupName", ParameterValue: "wardensec" },
                  ]
                : []),
              ...(name === "wardensec-edge"
                ? [
                    { ParameterKey: "ConsoleHostname", ParameterValue: "console.example.test" },
                    { ParameterKey: "EdgeEnabled", ParameterValue: edgeEnabled },
                  ]
                : []),
            ],
          },
        ],
      };
    },
    // The stacks' own answer: what each declares, from the estate's true inventory, never the written one.
    "cloudformation:DescribeStackResource": (i) => {
      const name = stackNameOf(i.StackName);
      // A deleted stack still answers by its exact ID, as CloudFormation answers it.
      if (i.StackName === "wardensec-hub" && o.hubRead === "emptyPage") return { Stacks: [], NextToken: "more" };
      if (i.StackName === "wardensec-hub" && o.hubRead === "validationError") return notFound("ValidationError");
      if (!stacks.has(name) && (i.StackName !== stackIdOf(name) || !deleted.has(name))) {
        const error = new SdkError("ValidationError", 400);
        error.message = `Stack with id ${i.StackName} does not exist`;
        throw error;
      }
      const row = inv.rows.find((r) => r.origin === `stack:${name}` && r.name === i.LogicalResourceId);
      if (row === undefined) return notFound("ValidationError");
      return {
        StackResourceDetail: {
          StackId: stackIdOf(name),
          PhysicalResourceId: name === "wardensec-ecs" && row.name === "Vpc" ? ecsVpc : row.id,
          ResourceType: row.kind,
          LogicalResourceId: row.name,
        },
      };
    },
    "cloudformation:CreateChangeSet": (i) => {
      if (i.StackName === stackIdOf("wardensec-edge") && i.UsePreviousTemplate === true && windows.open()) {
        const changes = (
          i.Parameters as { ParameterKey: string; ParameterValue?: string; UsePreviousValue?: boolean }[]
        ).filter((v) => !v.UsePreviousValue);
        if (
          changes.length !== 1 ||
          changes[0]?.ParameterKey !== "EdgeDeletionProtection" ||
          changes[0].ParameterValue !== "off"
        )
          return notFound("ValidationError");
        protectionInput = i;
        protectionChange = `arn:aws:cloudformation:us-east-1:${HUB.account}:changeSet/${i.ChangeSetName}/00000000-0000-4000-8000-000000000001`;
        return { Id: protectionChange, StackId: String(i.StackName) };
      }
      if (i.StackName === "wardensec-edge" && windows.open()) {
        const enabled = (i.Parameters as { ParameterKey: string; ParameterValue?: string }[]).find(
          (p) => p.ParameterKey === "EdgeEnabled",
        )?.ParameterValue;
        if (enabled !== "yes" && enabled !== "no") return notFound("ValidationError");
        edgeUpdate = {
          id: `arn:aws:cloudformation:us-east-1:${HUB.account}:changeSet/${i.ChangeSetName}/0123`,
          enabled,
        };
        return { Id: edgeUpdate.id, StackId: stackIdOf("wardensec-edge") };
      }
      if (
        i.StackName !== stackIdOf(releaseStack) ||
        i.RoleARN !== deployedRole ||
        !Array.isArray(i.Parameters) ||
        !i.Parameters.some((p) => p.ParameterKey === "Retiring" && p.ParameterValue === "yes")
      )
        return notFound("ValidationError");
      changeParameters = i.Parameters;
      return { Id: retiringChange, StackId: stackIdOf(releaseStack) };
    },
    "cloudformation:GetTemplate": (i) => {
      if (
        (i.ChangeSetName !== undefined && i.ChangeSetName !== protectionChange) ||
        i.StackName !== stackIdOf("wardensec-edge") ||
        i.TemplateStage !== "Original"
      )
        return notFound("ValidationError");
      return { TemplateBody: edgeTemplate.toString() };
    },
    "cloudformation:DescribeChangeSet": (i) => {
      if (protectionChange && i.ChangeSetName === protectionChange && i.StackName === stackIdOf("wardensec-edge")) {
        return {
          Status: "CREATE_COMPLETE",
          ExecutionStatus: edgeProtected ? "AVAILABLE" : "EXECUTE_COMPLETE",
          StackId: String(i.StackName),
          ChangeSetId: protectionChange,
          Parameters: protectionInput.Parameters,
          Capabilities: protectionInput.Capabilities,
          ...recordedProtectionChange(inv.install_id),
        };
      }
      if (edgeUpdate && i.ChangeSetName === edgeUpdate.id)
        return {
          Status: "CREATE_COMPLETE",
          Changes: ["SignedOutRule", "ConsoleSignInRestartRule", "SignInHelpRule", "ConsoleRule"].map(
            (LogicalResourceId) => ({
              Type: "Resource",
              ResourceChange: {
                Action: "Modify",
                LogicalResourceId,
                ResourceType: "AWS::ElasticLoadBalancingV2::ListenerRule",
                Replacement: "False",
              },
            }),
          ),
        };
      if (i.ChangeSetName !== retiringChange) return notFound("ValidationError");
      return {
        StackId: stackIdOf(releaseStack),
        Parameters: o.retiringPreview ? o.retiringPreview(changeParameters) : changeParameters,
        Status: "CREATE_COMPLETE",
        Changes: ["ChartRepository", "ImageRepository"].map((LogicalResourceId) => ({
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            LogicalResourceId,
            ResourceType: "AWS::ECR::Repository",
            Replacement: "False",
          },
        })),
      };
    },
    "cloudformation:ExecuteChangeSet": (i) => {
      if (protectionChange && i.ChangeSetName === protectionChange && windows.open() && windows.markers().length) {
        edgeProtected = false;
        protectedOn.delete(EDGE_ALB);
        return {};
      }
      if (edgeUpdate && i.ChangeSetName === edgeUpdate.id && windows.open() && windows.markers().length) {
        edgeEnabled = edgeUpdate.enabled;
        edgeUpdate = undefined;
        return {};
      }
      if (i.ChangeSetName !== retiringChange) return notFound("ValidationError");
      retiring = true;
      return {};
    },
    "cloudformation:UpdateTerminationProtection": (i) => {
      if (guard.attached) return notFound("AccessDenied", 403);
      const name = stackNameOf(i.StackName);
      protectedOn.delete(name);
      return { StackId: stackIdOf(name) };
    },
    "cloudformation:DeleteStack": (i) => {
      const name = stackNameOf(i.StackName);
      // OnlyGateDrivesStacks: while the install guard is attached, an administrator's delete is denied. Once the hub is
      // gone the hub copy denies what the remaining stacks delete.
      if (guard.attached || (guard.hub && !stacks.has("wardensec-hub"))) return notFound("AccessDenied", 403);
      if (protectedOn.has(name)) return notFound("ValidationError");
      if (name === releaseStack) {
        if (!retiring) return notFound("RepositoryNotEmptyException");
        repositories.clear();
      }
      deletes.push(`admin stack ${name}`);
      if (name === "wardensec-ecs") {
        if (
          scanner?.race ||
          (pendingTasks.size && scanner?.service !== "owned") ||
          (o.ecs?.failFirstDelete && !ecsDeleteFailed)
        ) {
          ecsDeleteFailed = true;
          if (scanner?.race) {
            scanner.race = false;
            pendingTasks.add(taskPrefix + "a".repeat(32));
          }
          return {};
        }
        completeDeletion(name);
      }
      stacks.delete(name);
      deleted.set(name, String(i.ClientRequestToken));
      // The base stack's release store goes with it once emptied (CloudFormation refuses a bucket that is not).
      if (name === "wardensec-base") {
        if ((buckets.get(releaseBucket) ?? 0) > 0) return notFound("DeleteFailed");
        buckets.delete(releaseBucket);
        windows.tags.delete("wardensec:hosting");
      }
      return {};
    },
    "cloudformation:DescribeStackEvents": (i) => {
      settle();
      const name = stackNameOf(i.StackName);
      const since = deletingSince.get(name);
      if (since !== undefined || deleteFailed.has(name)) {
        const root = {
          StackId: stackIdOf(name),
          LogicalResourceId: name,
          ResourceType: "AWS::CloudFormation::Stack",
          ClientRequestToken: o.slowDelete?.foreign
            ? "someone-else"
            : removalToken(stackIdOf(name), inv.install_id, tokenRef),
        };
        return {
          StackEvents: [
            ...(since === undefined
              ? [{ ...root, Timestamp: new Date(estate.clock()), ResourceStatus: "DELETE_FAILED" }]
              : []),
            { ...root, Timestamp: new Date(since ?? estate.clock() - 1000), ResourceStatus: "DELETE_IN_PROGRESS" },
          ],
        };
      }
      const failed = name === "wardensec-ecs" && ecsDeleteFailed && !deleted.has(name);
      const status = failed ? "DELETE_FAILED" : "DELETE_COMPLETE";
      const at = Date.parse(failed ? "2026-10-23T09:00:00Z" : "2026-10-23T10:00:00Z");
      const root = {
        StackId: stackIdOf(name),
        LogicalResourceId: name,
        ResourceType: "AWS::CloudFormation::Stack",
        ClientRequestToken: failed ? removalToken(stackIdOf(name), inv.install_id, tokenRef) : deleted.get(name),
      };
      return {
        StackEvents:
          failed || deleted.has(name)
            ? [
                { ...root, Timestamp: new Date(at), ResourceStatus: status },
                ...(failed
                  ? [
                      {
                        ...root,
                        Timestamp: new Date(at - 1000),
                        LogicalResourceId: "AppSubnetA",
                        ResourceType: "AWS::EC2::Subnet",
                        ResourceStatus: "DELETE_FAILED",
                        ResourceStatusReason: "The subnet has dependencies and cannot be deleted.",
                      },
                      ...(scanner
                        ? [
                            {
                              ...root,
                              Timestamp: new Date(at - 1100),
                              LogicalResourceId: "WorkersGroup",
                              ResourceType: "AWS::EC2::SecurityGroup",
                              ResourceStatus: "DELETE_FAILED",
                              ResourceStatusReason: "resource sg-123 has a dependent object",
                            },
                            {
                              ...root,
                              Timestamp: new Date(at - 1200),
                              LogicalResourceId: "Cluster",
                              ResourceType: "AWS::ECS::Cluster",
                              ResourceStatus: "DELETE_FAILED",
                              ResourceStatusReason: "ClusterContainsTasksException",
                            },
                          ]
                        : []),
                    ]
                  : []),
                ...(name === "wardensec-ecs"
                  ? [{ ...root, Timestamp: new Date(at - 2000), ResourceStatus: "DELETE_IN_PROGRESS" }]
                  : []),
              ]
            : [],
      };
    },
    "s3:ListObjectsV2": (i) => {
      if (o.denyRead?.("ListObjectsV2", i) === true) return notFound("AccessDenied", 403);
      const prefix = String(i.Prefix);
      if (i.Bucket === STATE_BUCKET && prefix === "wardensec/q2r3s4t5/footprint/") {
        return { Contents: [{ Key: "wardensec/q2r3s4t5/footprint/01JA0000000000000000000000.json" }] };
      }
      return { Contents: [] };
    },
    "s3:GetObject": async (i) => {
      if (o.denyRead?.("GetObject", i) === true) return notFound("AccessDenied", 403);
      if (o.sharedNote && i.Bucket === authorityBucket) {
        const row = L.hub.find((row) => row.key === i.Key && row.version_id === i.VersionId);
        if (row?.bytes)
          return {
            ...bodyOf(Buffer.from(row.bytes).toString("utf8")),
            ...(o.noRetentionHeaders
              ? {}
              : { ObjectLockMode: "COMPLIANCE", ObjectLockRetainUntilDate: new Date(row.lm + 3653 * DAY) }),
          };
      }
      const windowObject = versionModel.get(i);
      if (windowObject) return windowObject;
      const submission = submissions.get(String(i.Key));
      if (submission && i.Bucket === authorityBucket && i.VersionId === "submission1") return bodyOf(submission);
      if (i.Bucket === STATE_BUCKET && i.Key === "wardensec/q2r3s4t5/footprint/01JA0000000000000000000000.json") {
        return bodyOf(JSON.stringify(written));
      }
      if (
        (storedManifest !== null || o.pinned) &&
        i.Bucket === authorityBucket &&
        i.Key === pinnedKey &&
        i.VersionId === "pin1"
      ) {
        return bodyOf(storedManifest ?? (await pinnedText()));
      }
      if (i.Bucket === STATE_BUCKET && String(i.Key).endsWith("/progress.json")) {
        try {
          const obj = (String(i.Key).includes("/attempts/") ? attemptObjects : progressObjects).get(String(i.Key));
          return { ...bodyOf(obj.body.toString()), ETag: obj.etag };
        } catch {
          return notFound("AccessDenied", 403);
        }
      }
      return notFound("NoSuchKey", 404);
    },
    "s3:ListBuckets": (i) => ({
      Buckets: [...buckets.keys()]
        .filter((Name) => Name.startsWith(String(i.Prefix ?? "")))
        .map((Name) => ({ Name, CreationDate: new Date("2026-11-01T00:00:00Z") })),
    }),
    "s3:HeadObject": (i) => {
      const n = Number(String(i.VersionId).replace(/^retire-/, ""));
      if (
        i.Bucket !== STATE_BUCKET ||
        !progress[n - 1]?.startsWith(String(i.Key) + "\n") ||
        o.denyRead?.("HeadObject", i)
      )
        return notFound("NoSuchVersion", 404);
      return { VersionId: i.VersionId };
    },
    ...(o.boundStorage ? { "s3:HeadBucket": () => notFound("NotFound", 404) } : {}),
    "s3:GetBucketTagging": (i) => ({
      TagSet:
        i.Bucket === STATE_BUCKET || buckets.has(String(i.Bucket))
          ? [{ Key: "wardensec:install", Value: inv.install_id }]
          : [],
    }),
    "logs:DescribeResourcePolicies": () => ({
      resourcePolicies: stacks.has("wardensec-boundaries")
        ? [
            {
              policyName: "wardensec-log-delivery",
              policyDocument: JSON.stringify({ Statement: [{ Sid: "WardensecLogDelivery" }] }),
            },
          ]
        : [],
    }),
    "iam:ListRoleTags": (input) =>
      o.sharedNote && input.RoleName === "Wardensec-Hub-ReadOnly"
        ? { Tags: [{ Key: "wardensec:genesis-commitment", Value: L.genesisCommitment }], IsTruncated: false }
        : windowSdk["iam:ListRoleTags"]?.(input),
    "s3:ListObjectVersions": (i) => {
      if (o.denyRead?.("ListObjectVersions", i) === true) return notFound("AccessDenied", 403);
      const b = String(i.Bucket);
      if (b === STATE_BUCKET) return { IsTruncated: false, Versions: [], DeleteMarkers: [] };
      if (b === authorityBucket) {
        if (
          o.sharedNote &&
          (String(i.Prefix).startsWith("r/") || (stacks.has("wardensec-hub") && i.Prefix === undefined))
        )
          return {
            IsTruncated: false,
            Versions: L.hub
              .filter((row) => i.Prefix === undefined || row.key === i.Prefix)
              .map((row) => ({
                Key: row.key,
                VersionId: row.version_id,
                Size: row.size,
                LastModified: new Date(row.lm),
                ETag: row.etag,
                StorageClass: row.storage_class,
              })),
          };
        if (!stacks.has("wardensec-hub") && i.Prefix === undefined && o.keptAuthorityVersions)
          return o.keptAuthorityVersions(i);
        if (submissions.has(String(i.Prefix)))
          return { IsTruncated: false, Versions: [{ Key: i.Prefix, VersionId: "submission1" }], DeleteMarkers: [] };
        return {
          IsTruncated: false,
          Versions:
            (storedManifest !== null || o.pinned) && i.Prefix === pinnedKey
              ? [{ Key: pinnedKey, VersionId: "pin1" }]
              : [],
          DeleteMarkers: [],
        };
      }
      const n = buckets.get(b);
      if (n === undefined) return notFound("NoSuchBucket", 404);
      return {
        IsTruncated: false,
        Versions: [
          ...versionModel.versionsOf(b, n),
          ...(b === releaseBucket ? [...receipts].map(([VersionId, Key]) => ({ Key, VersionId })) : []),
        ],
      };
    },
    "s3:DeleteObjects": (i) => {
      const b = String(i.Bucket);
      const batch = (i.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
      const Deleted = batch.filter(
        (obj, index) =>
          !policy.denied("role/Admin", "DeleteObjectVersion", b, obj.Key) && (!o.partialObjectDeletes || index === 0),
      );
      const Errors = batch.filter((obj) => !Deleted.includes(obj)).map((v) => ({ ...v, Code: "AccessDenied" }));
      const remaining = versionModel
        .versionsOf(b, buckets.get(b) ?? 0)
        .filter((v) => !Deleted.some((d) => d.Key === v.Key && d.VersionId === v.VersionId));
      versionModel.bucketVersions.set(b, remaining);
      buckets.set(b, remaining.length);
      return { Deleted, Errors };
    },
    "s3:DeleteBucket": (i) => {
      const b = String(i.Bucket);
      if ((buckets.get(b) ?? 0) > 0) return notFound("BucketNotEmpty", 409);
      deletes.push(`admin bucket ${b}`);
      buckets.delete(b);
      return {};
    },
    "s3:PutObject": (i) => {
      const windowObject = versionModel.put(i);
      if (windowObject) return windowObject;
      if (i.IfMatch && JSON.parse(String(i.Body)).state === "done" && o.raceProof?.())
        return notFound("PreconditionFailed", 412);
      try {
        return {
          VersionId: progressObjects.put(String(i.Key), String(i.Body), {
            IfNoneMatch: i.IfNoneMatch,
            IfMatch: i.IfMatch,
          }),
        };
      } catch (e) {
        if (e instanceof AwsError) return notFound(e.code, e.status);
        throw e;
      }
    },
    "ecr:DescribeRepositories": (i) => {
      const name = (i.repositoryNames as string[])[0] ?? "";
      if (!repositories.has(name)) return notFound("RepositoryNotFoundException");
      return {
        repositories: [
          {
            repositoryName: name,
            registryId: HUB.account,
            repositoryArn: `arn:aws:ecr:us-east-1:${HUB.account}:repository/${name}`,
            createdAt: o.repositoryCreatedAt?.[name] ?? new Date("2026-11-01T00:00:00Z"),
          },
        ],
      };
    },
    "ecr:ListTagsForResource": () => ({ tags: [{ Key: "wardensec:install", Value: inv.install_id }] }),
    "ecr:BatchDeleteImage": () => notFound("AccessDenied", 403),
    // ECS: the interfaces Fargate leaves in the VPC for a while, and the endpoints the tag index still lists, gone.
    "ec2:DescribeNetworkInterfaces": (i) => {
      const vpc = (i.Filters as { Name: string; Values: string[] }[] | undefined)?.find((f) => f.Name === "vpc-id");
      if (vpc?.Values[0] !== ecsVpc) return { NetworkInterfaces: [] };
      const hub = stacks.has("wardensec-hub") ? 1 : 0;
      if (o.ecs?.liveUntilDelete && stacks.has("wardensec-ecs") && !ecsDeleteFailed) {
        interfaceReads.push(3);
        return { NetworkInterfaces: ["task", "nat", "endpoint"].map((_, k) => ({ NetworkInterfaceId: `eni-0${k}` })) };
      }
      interfaceReads.push(interfaces + hub);
      const n = interfaces;
      interfaces = Math.max(0, interfaces - 1);
      return { NetworkInterfaces: Array.from({ length: n + hub }, (_, k) => ({ NetworkInterfaceId: `eni-0${k}` })) };
    },
    "ec2:DescribeVpcEndpoints": (input) => {
      if (!stacks.has("wardensec-hub")) return { VpcEndpoints: [] };
      const ids = (input.Filters as { Values: string[] }[])[0]?.Values ?? [];
      return {
        VpcEndpoints: inv.rows
          .filter(
            (row) =>
              row.kind === "AWS::EC2::VPCEndpoint" && row.origin === "stack:wardensec-hub" && ids.includes(row.id),
          )
          .map((row) => ({
            VpcEndpointId: row.id,
            VpcId: hubVpc,
            VpcEndpointType: "Interface",
            State: "available",
            PrivateDnsEnabled: o.sharedPrivateDns === true,
          })),
      };
    },
    "ec2:DescribeSecurityGroups": (input) => {
      if (o.denyRead?.("DescribeSecurityGroups", input)) return notFound("AccessDenied", 403);
      return {
        SecurityGroups: o.verifierReference?.()
          ? [
              {
                GroupId: "sg-00000000000000002",
                VpcId: hubVpc,
                OwnerId: HUB.account,
                IpPermissions: [
                  {
                    IpProtocol: "tcp",
                    FromPort: 443,
                    ToPort: 443,
                    UserIdGroupPairs: [{ GroupId: "sg-00000000000000001" }],
                  },
                ],
                IpPermissionsEgress: [],
              },
            ]
          : [],
      };
    },
    "eks:DescribeNodegroup": () => ({
      nodegroup: {
        nodegroupArn: `arn:aws:eks:${HUB.region}:${HUB.account}:nodegroup/prod/wardensec/fedcba98`,
        status: "ACTIVE",
        tags: { "wardensec:install": inv.install_id },
        resources: { autoScalingGroups: [{ name: "eks-wardensec" }] },
      },
    }),
    "ec2:DescribeInstances": () => ({ Reservations: [{ Instances: [{ InstanceId: node }] }] }),
    "elasticloadbalancing:DescribeTargetGroups": () => ({
      TargetGroups: o.nodeStillRegistered
        ? [
            {
              TargetGroupArn: `arn:aws:elasticloadbalancing:${HUB.region}:${HUB.account}:targetgroup/customer/0123456789abcdef`,
              TargetType: "instance",
            },
          ]
        : [],
    }),
    "elasticloadbalancing:DescribeTargetHealth": () => ({
      TargetHealthDescriptions: [{ Target: { Id: node }, TargetHealth: { State: "draining" } }],
    }),
    "wafv2:GetWebACLForResource": (i) =>
      i.ResourceArn === EDGE_ALB ? { WebACL: { ARN: FIREWALL_ARN } } : notFound("AccessDenied", 403),
    "wafv2:ListResourcesForWebACL": (i) =>
      i.WebACLArn === FIREWALL_ARN
        ? { ResourceArns: o.missingAlb || deleted.has("wardensec-edge") ? [] : [EDGE_ALB] }
        : notFound("AccessDenied", 403),
    "wafv2:GetWebACL": (i) =>
      i.Id !== FIREWALL_ID
        ? notFound("AccessDenied", 403)
        : deleted.has("wardensec-base-sign-in")
          ? notFound("WAFNonexistentItemException")
          : { WebACL: { ARN: FIREWALL_ARN } },
    "elasticloadbalancing:DescribeLoadBalancers": (i) =>
      Array.isArray(i.LoadBalancerArns) &&
      i.LoadBalancerArns[0] === EDGE_ALB &&
      (o.missingAlb || deleted.has("wardensec-edge"))
        ? notFound("LoadBalancerNotFound")
        : { LoadBalancers: [{ LoadBalancerArn: EDGE_ALB }] },
    "elasticloadbalancing:DescribeLoadBalancerAttributes": (i) => {
      if ((o.missingAlb || deleted.has("wardensec-edge")) && i.LoadBalancerArn === EDGE_ALB)
        return notFound("LoadBalancerNotFound");
      return {
        Attributes: (o.albAttributes ?? [String(protectedOn.has(String(i.LoadBalancerArn)))]).map((Value) => ({
          Key: "deletion_protection.enabled",
          Value,
        })),
      };
    },
    "elasticloadbalancing:ModifyLoadBalancerAttributes": (i) => {
      if (o.missingAlb && i.LoadBalancerArn === EDGE_ALB) return notFound("LoadBalancerNotFound");
      protectedOn.delete(String(i.LoadBalancerArn));
      return {};
    },
    "cognito-idp:DescribeUserPool": (i) => {
      const id = String(i.UserPoolId);
      if (!pools.has(id)) return notFound("ResourceNotFoundException");
      return {
        UserPool: {
          Id: id,
          Arn: `arn:aws:cognito-idp:${HUB.region}:${HUB.account}:userpool/${id}`,
          Name: "wardensec-console",
          DeletionProtection: protectedOn.has(id) ? "ACTIVE" : "INACTIVE",
          AutoVerifiedAttributes: ["email"],
          UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: ["email"] },
        },
      };
    },
    "cognito-idp:UpdateUserPool": (i) => {
      // The live refusal (Run 23): an e-mail pool's update must send its verification again.
      const verifies = JSON.stringify(i.AutoVerifiedAttributes) === JSON.stringify(["email"]);
      const settings =
        JSON.stringify(i.UserAttributeUpdateSettings) ===
        JSON.stringify({ AttributesRequireVerificationBeforeUpdate: ["email"] });
      if (!verifies || !settings) return notFound("InvalidParameterException");
      protectedOn.delete(String(i.UserPoolId));
      return {};
    },
    "cognito-idp:DeleteUserPool": (i) => {
      const id = String(i.UserPoolId);
      if (!pools.has(id)) return notFound("ResourceNotFoundException");
      if (protectedOn.has(id)) return notFound("InvalidParameterException");
      deletes.push(`admin pool ${id}`);
      pools.delete(id);
      return {};
    },
    "acm:DescribeCertificate": (i) => ({
      Certificate: {
        CertificateArn: i.CertificateArn,
        DomainValidationOptions: VALIDATION_SETS.map((r) => ({
          ResourceRecord: { Name: r.Name, Type: r.Type, Value: r.ResourceRecords[0]?.Value },
        })),
      },
    }),
    "route53:ListResourceRecordSets": (i) =>
      !zones.has(String(i.HostedZoneId))
        ? notFound("NoSuchHostedZone", 404)
        : {
            ResourceRecordSets: [
              { Name: "wardensec.test.", Type: "SOA" },
              {
                Name: "wardensec.test.",
                Type: "NS",
                TTL: 172800,
                ResourceRecords: ["a", "b", "c", "d"].map((name) => ({ Value: `ns-${name}.dns.test.` })),
              },
              ...(validationPresent && i.HostedZoneId === VALIDATION_ZONE ? VALIDATION_SETS : []),
              ...(o.foreignZoneRecord ? [{ Name: "customer.wardensec.test.", Type: "TXT" }] : []),
            ],
            IsTruncated: false,
          },
    "route53:ListTagsForResource": (i) => ({
      ResourceTagSet: { ResourceId: i.ResourceId, Tags: [{ Key: "wardensec:install", Value: inv.install_id }] },
    }),
    "route53:GetChange": ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }),
    "route53:ChangeResourceRecordSets": (i) => {
      if (stacks.has("wardensec-edge") || !validationPresent || i.HostedZoneId !== VALIDATION_ZONE)
        return notFound("InvalidChangeBatch");
      validationPresent = false;
      deletes.push(`admin records ${String(i.HostedZoneId)}`);
      return { ChangeInfo: { Id: "/change/C1", Status: "PENDING" } };
    },
    "route53:DeleteHostedZone": (i) => {
      deletes.push(`admin zone ${String(i.Id)}`);
      zones.delete(String(i.Id));
      return {};
    },
    "sns:Publish": (i) => {
      if (o.denyRead?.("Publish", i)) return notFound("AccessDenied", 403);
      if (!stacks.has("wardensec-hub")) return notFound("NotFound", 404);
      mails.push(String(i.Subject));
      return { MessageId: "notice-accepted" };
    },
    "organizations:ListPoliciesForTarget": (i) => {
      if (guard.unread === "left") return notFound("AWSOrganizationsNotInUseException", 400);
      if (guard.unread === true) return notFound("AccessDeniedException", 400);
      if (guard.unread === "resource" && i.Filter === "RESOURCE_CONTROL_POLICY")
        return notFound("AccessDeniedException", 400);
      if (i.Filter === "RESOURCE_CONTROL_POLICY")
        return { Policies: guard.noData ? [{ Id: "p-nodata001", Name: "Wardensec-NoData" }] : [] };
      return {
        Policies: [
          { Id: "p-customer1", Name: "Customer-Baseline" },
          ...(guard.hub ? [{ Id: "p-guardhub1", Name: "Wardensec-Guard-Hub" }] : []),
          ...(guard.attached
            ? [{ Id: o.foreignGuard ? "p-foreign1" : "p-install1", Name: "Wardensec-Install-Guard" }]
            : []),
          ...(guard.replaced ? [{ Id: "p-foreign1", Name: "Wardensec-Install-Guard" }] : []),
        ],
      };
    },
    "organizations:ListTagsForResource": () => ({ Tags: [{ Key: "wardensec:install", Value: inv.install_id }] }),
    "organizations:DetachPolicy": (i) => {
      if (o.detach === "refused") return notFound("AccessDeniedException", 400);
      if (o.detach === "lost_unread") guard.unread = true;
      if (o.detach === "lost_unapplied" || o.detach === "lost_unread") throw new Error("socket hang up");
      if (i.PolicyId === "p-install1") guard.attached = false;
      if (o.detach === "lost_replaced") guard.replaced = true;
      if (o.detach === "lost_applied" || o.detach === "lost_replaced") throw new Error("socket hang up");
      deletes.push(`admin detach ${String(i.PolicyId)}`);
      return {};
    },
  };
  for (const [operation, historical] of Object.entries(o.historicalReads ?? {})) {
    const installed = handlers[operation];
    handlers[operation] = (input) => (installed && stacks.has("wardensec-hub") ? installed(input) : historical(input));
  }
  const { loader: base, calls } = sdkLoader(handlers, administrator);
  const policy = uninstallBucketPolicies(HUB.account, inv.install_id, () => stacks.has("wardensec-hub"));
  const guarded = policy.sdk(base);
  const loader = (pkg: string): Promise<unknown> =>
    pkg === CREDENTIALS_PKG
      ? Promise.resolve({
          fromNodeProviderChain: () => () =>
            Promise.resolve({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" }),
        })
      : guarded(pkg);

  // The gate's own retire functions over the model: its stacks port, and the kube half behind it.
  const state = async () => ({
    decommissions: folded().install_records.decommissions.map((d) => ({
      ...d,
      recordedMs: folded().decisions.find((v) => v.body_sha256 === d.body_sha256)?.lm,
    })),
    running_release_sha256: ADOPTED,
    commitments: { genesis: null, recovery: null },
  });
  const kinds = {
    ...KUBE_KINDS,
    ReplicaSet: { apiVersion: "apps/v1", plural: "replicasets", namespaced: true },
    Job: { apiVersion: "batch/v1", plural: "jobs", namespaced: true },
    Pod: { apiVersion: "v1", plural: "pods", namespaced: true },
  };
  const terminating = new Set<string>();
  const frozen = new Set<string>();
  const serviceDesired = new Map<string, number>();
  const deleter = new KubeDeleter({
    host: "fixture.eks.amazonaws.com",
    token: async () => "fixture-token",
    transport: async (request) => {
      await Promise.resolve();
      const groups = [...new Set(Object.values(kinds).map((k) => k.apiVersion))];
      if (request.path === "/apis")
        return jsonAnswer({
          groups: groups
            .filter((v) => v.includes("/"))
            .map((groupVersion) => {
              const [name, version] = groupVersion.split("/");
              return { name, versions: [{ groupVersion, version }] };
            }),
        });
      for (const version of groups) {
        const root = version.includes("/") ? `/apis/${version}` : `/api/${version}`;
        const specs = Object.entries(kinds).filter(([, spec]) => spec.apiVersion === version);
        if (request.path === root)
          return jsonAnswer({
            resources: specs.map(([, spec]) => ({ name: spec.plural, namespaced: spec.namespaced, verbs: ["list"] })),
          });
        for (const [kind, spec] of specs) {
          const collection = `${root}${spec.namespaced ? "/namespaces/wardensec" : ""}/${spec.plural}`;
          const body = (name: string) => {
            const key = `${kind}/${name}`;
            const owner = kind === "ReplicaSet" ? "Deployment/wardensec-console" : kind === "Pod" ? replica : undefined;
            return {
              apiVersion: version,
              kind,
              ...(kind === "Deployment" ? { spec: { replicas: frozen.has(key) ? 0 : 1 } } : {}),
              ...(kind === "CronJob" ? { spec: { suspend: frozen.has(key) } } : {}),
              metadata: {
                name,
                uid: uidFor(key),
                resourceVersion: "1",
                creationTimestamp: o.creationTimestamp
                  ? o.creationTimestamp(key, decisionMs)
                  : iso(kubeUids.has(key) ? estate.clock() : decisionMs - 1000),
                ...(spec.namespaced ? { namespace: "wardensec" } : {}),
                ...(terminating.has(key) ? { deletionTimestamp: iso(estate.clock()) } : {}),
                ...(owner ? { ownerReferences: [{ kind: owner.split("/")[0], uid: uidFor(owner) }] } : {}),
                labels: { "wardensec.ai/install-id": inv.install_id, "app.kubernetes.io/part-of": "wardensec" },
              },
            };
          };
          if (request.path === collection && request.method === "GET") {
            if (o.kubeUnread) return jsonAnswer({}, 403);
            const items = [...kube]
              .filter((key) => key.startsWith(`${kind}/`))
              .map((key) => body(key.slice(kind.length + 1)));
            return jsonAnswer({
              apiVersion: "meta.k8s.io/v1",
              kind: "PartialObjectMetadataList",
              metadata: { resourceVersion: "17" },
              items: items.length ? items : null,
            });
          }
          if (!request.path.startsWith(`${collection}/`)) continue;
          const scale = kind === "Deployment" && request.path.endsWith("/scale");
          const name = request.path.slice(collection.length + 1, scale ? -"/scale".length : undefined);
          if (name.includes("/")) continue;
          const key = kind === "Namespace" ? "Namespace" : `${kind}/${name}`;
          if (!kube.has(key))
            return (
              o.missingKubeAnswer?.(key) ??
              jsonAnswer(
                {
                  kind: "Status",
                  reason: "NotFound",
                  details: {
                    name,
                    kind: spec.plural,
                    ...(version.includes("/") ? { group: version.split("/")[0] } : {}),
                  },
                },
                404,
              )
            );
          if (request.method === "GET") return jsonAnswer(body(name));
          if (request.method === "PATCH" && (scale || kind === "CronJob")) {
            frozen.add(key);
            if (kube.has(replica) || kube.has(pod)) dependantPoll = 1;
            return jsonAnswer(body(name));
          }
          if (key === o.refusedKubeDelete) return jsonAnswer({ kind: "Status", reason: "ServiceUnavailable" }, 503);
          const { propagationPolicy, preconditions } = JSON.parse(request.body.toString("utf8"));
          kubePolicies.push(propagationPolicy);
          otherWrites.push({ service: "kube", action: "DeleteObject", input: { key, uid: preconditions.uid } });
          if (preconditions.uid !== uidFor(key) || preconditions.resourceVersion !== "1") return jsonAnswer({}, 409);
          if (kind === "Deployment" && propagationPolicy === "Foreground") {
            terminating.add(key);
            dependantPoll = 1;
          } else kube.delete(key);
          deletes.push(`retire kube ${kind} ${name}`);
          return jsonAnswer(body(name), 200);
        }
      }
      throw new Error("Unexpected Kubernetes request");
    },
  });
  const retireKube = createRetireKube({
    now: () => estate.clock(),
    install: inv.install_id,
    cluster: "prod",
    clusterArn,
    state,
    chartRefs: async (installed) => {
      if (!renderStore.has(CLUSTER_KEY)) await render();
      const when = new Date("2026-10-20T08:00:00Z");
      return appliedChartRefs(
        {
          getObject(bucket, key) {
            const bytes = renderStore.get(key);
            if (bucket !== releaseBucket || bytes === undefined) throw new Error("unexpected read");
            return Promise.resolve({
              body: Buffer.from(bytes),
              etag: "render",
              versionId: null,
              lastModified: when,
              storageClass: "STANDARD",
              contentType: "application/json",
              checksumSha256: null,
              objectLockMode: null,
              objectLockRetainUntil: null,
              date: when,
            });
          },
        },
        releaseBucket,
        clusterArn,
        installed,
      );
    },
    sleep: async () => {
      await Promise.resolve();
      if (dependantPoll === 0) return;
      dependantPoll++;
      if (dependantPoll < 7) return;
      for (const key of terminating) kube.delete(key);
      terminating.clear();
      if (o.keepDependants) return;
      const key = kube.has(replica) ? replica : pod;
      if (kube.delete(key)) deletes.push(`kube controller removed ${key}`);
    },
    kube: deleter,
  });
  const kubeLambda = lambdaClient({
    region: HUB.region,
    credentials: () => ({ accessKeyId: "ASIAEXAMPLE", secretAccessKey: "example-secret", sessionToken: "t" }),
    transport: async (request) => {
      if (
        request.path !== "/2015-03-31/functions/wardensec-gate-retire-kube/invocations" ||
        request.queryString !== "Qualifier=live"
      )
        throw new Error("unexpected retire-kube Invoke");
      return jsonAnswer(await retireKube(JSON.parse(request.body.toString("utf8"))), 200, "application/json");
    },
  });
  const invokeKube = (payload: string) =>
    kubeLambda.invoke("wardensec-gate-retire-kube", "live", JSON.parse(payload) as Record<string, unknown>);
  const stackOps: RetireStacks = {
    async exists(name) {
      await Promise.resolve();
      return stacks.has(name);
    },
    async delete(name) {
      await Promise.resolve();
      recordGateSubmission(name);
      // A Fargate interface, or the hub's checks function and security group, still holds the VPC: CloudFormation's
      // delete fails until it is gone.
      if (name === "wardensec-ecs" && (interfaces > 0 || stacks.has("wardensec-hub"))) {
        otherWrites.push({ service: "cloudformation", action: "DeleteStack", input: { StackName: stackIdOf(name) } });
        deletes.push(`retire stack ${name} failed`);
        ecsDeleteFailed = true;
        return false;
      }
      const slow = o.slowDelete;
      const ms = slow?.ms[name];
      if (slow && ms !== undefined) {
        const since = deletingSince.get(name);
        if (since === undefined) {
          otherWrites.push({ service: "cloudformation", action: "DeleteStack", input: { StackName: stackIdOf(name) } });
          deletes.push(`retire stack ${name}`);
          deletingSince.set(name, estate.clock());
        }
        const left = (since ?? estate.clock()) + ms - estate.clock();
        const watch = Math.max(0, invokedAt + RETIRE_WATCH_MS - estate.clock());
        if (left > watch) {
          slow.advance(watch);
          return "pending";
        }
        slow.advance(Math.max(0, left));
        settle();
        return !deleteFailed.has(name);
      }
      otherWrites.push({ service: "cloudformation", action: "DeleteStack", input: { StackName: stackIdOf(name) } });
      deletes.push(`retire stack ${name}`);
      ecsDeleteFailed = false;
      completeDeletion(name);
      o.afterRetireDelete?.(name);
      if (name === "wardensec-hub" && o.cutAfterHub) throw new Error("cut after hub removal");
      return true;
    },
  };
  const retire = createRetire({
    async verifyAttempt(run, ref, id, confirmed) {
      await freezeAttempts(
        {
          getObject: (_bucket, key) => Promise.resolve(attemptObjects.get(key)),
          putUninstallProgress: () => Promise.reject(new Error("read only")),
        },
        STATE_BUCKET,
        inv.install_id,
        run,
        ref,
        () => estate.clock(),
        () => undefined,
      ).require(id, confirmed);
    },
    state: () =>
      deletingSince.has("wardensec-hub") || deleteFailed.has("wardensec-hub") ? Promise.resolve(null) : state(),
    now: () => estate.clock(),
    stacks: stackOps,
    bindStacks: async (targets, evidence, beforeWrite, ref, objects, cluster, inspect) => {
      if (!targets || !evidence || retirementManifestKey(ref) !== pinnedKey) throw new Error("unapproved retirement");
      if (!storedManifest && o.pinned) storedManifest = await pinnedText();
      if (!storedManifest) {
        const kept = await inspect(objects ?? []);
        beforeWrite();
        storedManifest = JSON.stringify({
          targets,
          evidence,
          ...pinDecision(kubernetesApproval(cluster ?? null, objects ?? []), kept),
        });
      }
      const stored = readPinDecision(
        storedManifest,
        { ...HUB, partition: "aws", install: inv.install_id },
        RETIRE_STACK_ORDER,
      );
      return { ...stackOps, ...stored.pins };
    },
    // ECS hosting: the gate stack makes no kube half (wardensec-gate.yaml, HOSTING=ecs).
    invokeKube: o.ecs === undefined ? invokeKube : null,
  });

  const previews: { at: number; targets: string; release: string }[] = [];
  const uninstall = retireUninstallFixture({
    previews,
    now: () => estate.clock(),
    account: HUB.account,
    releaseBucket,
    inventory: written,
    install: inv.install_id,
    progress,
    attemptVersions,
    writes: otherWrites,
    receipts,
    policy,
    state: () =>
      stacks.has("wardensec-hub") && !deletingSince.has("wardensec-hub") && !deleteFailed.has("wardensec-hub")
        ? state()
        : Promise.resolve(null),
    ...(o.ecs === undefined ? { invokeKube } : {}),
    ...(o.olderHub === undefined ? {} : { olderHub: o.olderHub }),
    ...(o.denyRead === undefined ? {} : { denyRead: o.denyRead }),
    ...(o.interruptReceiptDrain === undefined ? {} : { interruptReceiptDrain: o.interruptReceiptDrain }),
  });
  const target = (req: HttpRequest): string => req.headers["x-amz-target"] ?? "";
  const retryStore = new S3Bucket(STATE_BUCKET, HUB.region);
  const disabledRules = new Set<string>();
  const gateSchedules = new Set<string>();
  const transport: Transport = async (req): Promise<HttpResponse> => {
    tickScanner();
    if (req.host === "events.us-east-1.amazonaws.com") {
      const action = target(req).split(".")[1] ?? "";
      const input = JSON.parse(req.body.toString("utf8"));
      if (action === "DescribeEventBus" && input.Name === "wardensec-trail")
        return jsonAnswer({
          Arn: `arn:aws:events:${HUB.region}:${HUB.account}:event-bus/wardensec-trail`,
          Policy: JSON.stringify({ Statement: [{ Sid: `WardensecTrailForward${inv.install_id}` }] }),
        });
      const ruleName = input.Name ?? input.Rule;
      const row = inv.rows.find((r) => r.kind === "AWS::Events::Rule" && r.id === ruleName);
      if (!row) return jsonAnswer({ __type: "ResourceNotFoundException" }, 400);
      const bus = writerProperties.get(`${row.origin}/${row.name}`)?.EventBusName ? "wardensec-trail" : "default";
      if (input.EventBusName !== bus) return jsonAnswer({ __type: "ResourceNotFoundException" }, 400);
      if (action === "ListTargetsByRule") return jsonAnswer({ Targets: [] });
      if (action === "DisableRule") {
        disabledRules.add(String(input.Name));
        otherWrites.push({ service: "events", action, input });
        return jsonAnswer({});
      }
      const path = bus === "default" ? String(input.Name) : `${bus}/${input.Name}`;
      return jsonAnswer({
        Name: input.Name,
        Arn: `arn:aws:events:us-east-1:${HUB.account}:rule/${path}`,
        State: disabledRules.has(String(input.Name)) ? "DISABLED" : "ENABLED",
      });
    }
    if (req.host === "scheduler.us-east-1.amazonaws.com" && req.path.startsWith("/schedules/wardensec-gate-")) {
      const Name = req.path.split("/").at(-1) ?? "";
      const GroupName = Name.endsWith("-sweep") ? "wardensec-gate" : "wardensec-gate-bell";
      const Arn = `arn:aws:scheduler:us-east-1:${HUB.account}:schedule/${GroupName}/${Name}`;
      if (req.method === "PUT") {
        const input = JSON.parse(req.body.toString("utf8"));
        gateSchedules.add(Name);
        otherWrites.push({ service: "scheduler", action: "UpdateSchedule", input });
        return jsonAnswer({ ScheduleArn: Arn });
      }
      return jsonAnswer({
        Arn,
        Name,
        GroupName,
        State: gateSchedules.has(Name) ? "DISABLED" : "ENABLED",
        ScheduleExpression: "rate(15 minutes)",
        FlexibleTimeWindow: { Mode: "OFF" },
        Target: {
          Arn: `arn:aws:lambda:us-east-1:${HUB.account}:function:wardensec-gate:live`,
          RoleArn: `arn:aws:iam::${HUB.account}:role/Wardensec-Gate-Scheduler`,
        },
      });
    }
    if (req.host === "scheduler.us-east-1.amazonaws.com" && req.path === "/schedules/wardensec-scanner") {
      const Arn = `arn:aws:scheduler:${HUB.region}:${HUB.account}:schedule/wardensec-ecs/wardensec-scanner`;
      if (req.method === "GET" && req.queryString === "groupName=wardensec-ecs")
        return jsonAnswer({
          Arn,
          Name: "wardensec-scanner",
          GroupName: "wardensec-ecs",
          State: scheduleState,
          ScheduleExpression: "rate(5 minutes)",
          FlexibleTimeWindow: { Mode: "OFF" },
          Target: {
            Arn: scanner?.changedTarget ? `${ecsArn}-other` : ecsArn,
            RoleArn: `arn:aws:iam::${HUB.account}:role/Wardensec-Ecs-Schedule`,
            EcsParameters: { TaskDefinitionArn: scannerDef },
          },
        });
      const input = JSON.parse(req.body.toString());
      if (
        req.method === "PUT" &&
        input.GroupName === "wardensec-ecs" &&
        input.State === "DISABLED" &&
        input.Target?.EcsParameters?.TaskDefinitionArn === scannerDef
      ) {
        otherWrites.push({ service: "scheduler", action: "UpdateSchedule", input });
        if (!scanner?.stillEnabled) scheduleState = "DISABLED";
        return jsonAnswer({ ScheduleArn: Arn });
      }
      return jsonAnswer({}, 400);
    }
    if (req.host === `${STATE_BUCKET}.s3.${HUB.region}.amazonaws.com` && req.path.includes("/uninstall/retry-")) {
      if (req.method === "PUT")
        otherWrites.push({
          service: "s3",
          action: "PutObject",
          input: {
            Bucket: STATE_BUCKET,
            Key: decodeURIComponent(req.path.slice(1)),
            Body: req.body.toString("utf8"),
            ...(req.headers["if-match"]
              ? { IfMatch: req.headers["if-match"] }
              : { IfNoneMatch: req.headers["if-none-match"] }),
          },
        });
      return retryStore.transport(req);
    }
    if (req.host === "sts.us-east-1.amazonaws.com")
      return assumeUninstallInstaller(HUB.account, new URLSearchParams(req.body.toString("utf8")));
    if (req.host === "lambda.us-east-1.amazonaws.com") {
      const path = "/2015-03-31/functions/wardensec-gate-retire";
      if (req.path !== `${path}/invocations`)
        return jsonAnswer({ message: "no such function" }, 404, "application/json");
      const payload = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
      const qualifier = "uninstall";
      if (!req.headers.authorization?.includes(`Credential=${INSTALLER_KEY}/`))
        return jsonAnswer({ message: "OnlyNamedInvokeRetire" }, 403);
      if (!req.queryString.includes(`Qualifier=${qualifier}`)) return jsonAnswer({ message: "no alias" }, 404);
      if (typeof payload.op === "string") {
        const { token: _secret, ...observable } = payload;
        uninstallCalls.push(observable);
        const reply = o.olderGate === true ? await retire(payload) : await uninstall(payload);
        return jsonAnswer(reply, 200, "application/json");
      }
      retireCalls.push(payload);
      invokedAt = estate.clock();
      return jsonAnswer(await retire(payload), 200, "application/json");
    }
    const t = target(req);
    const body = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, string>;
    if (t === "ResourceGroupsTaggingAPI_20170126.GetResources") {
      if (Array.isArray(body.ResourceARNList)) {
        const spoolArn = `arn:aws:s3:::${spool}`;
        if (body.ResourceARNList.includes(spoolArn))
          return jsonAnswer({
            ResourceTagMappingList: buckets.has(spool)
              ? [{ ResourceARN: spoolArn, Tags: [{ Key: "wardensec:install", Value: inv.install_id }] }]
              : [],
          });
        if (o.ecs?.denyTaskTags === true) return jsonAnswer({ __type: "AccessDeniedException" }, 403);
        return jsonAnswer({
          ResourceTagMappingList: body.ResourceARNList.filter(
            (arn, index) => taskDefinitions.has(arn) && (!o.ecs?.omitTaskTag || index !== 0),
          ).map((ResourceARN) => ({
            ResourceARN,
            Tags: [{ Key: "wardensec:install", Value: ResourceARN === otherRevision ? "aaaaaaaa" : inv.install_id }],
          })),
        });
      }
      if (body.ResourceTypeFilters?.includes("ecs:task-definition"))
        return jsonAnswer({
          ResourceTagMappingList: [...taskDefinitions.keys()]
            .filter((arn) => arn !== otherRevision)
            .map((ResourceARN) => ({ ResourceARN, Tags: [{ Key: "wardensec:install", Value: inv.install_id }] })),
        });
      const provisioning = Array.isArray(body.TagFilters) && body.TagFilters[0]?.Key === "wardensec:install";
      if (provisioning && o.provisioningTag === "denied") return jsonAnswer({ __type: "AccessDeniedException" }, 403);
      const left = [
        ...(o.historicalTags ?? []),
        ...(provisioning && o.provisioningTag === "stray" ? [`arn:aws:iam::${HUB.account}:role/stray`] : []),
        ...(o.boundStorage ? [STATE_BUCKET, authorityBucket] : RETAINED_LEDGER).map((b) => `arn:aws:s3:::${b}`),
        ...[...buckets.keys()].map((b) => `arn:aws:s3:::${b}`),
        ...[...stacks].map((s) => `arn:aws:cloudformation:us-east-1:${HUB.account}:stack/${s}/0`),
        ...(o.pendingAliasTarget ? [`arn:aws:kms:us-east-1:${HUB.account}:key/${o.pendingAliasTarget}`] : []),
        ...(keyDeletionDate === undefined ? [] : [`arn:aws:kms:us-east-1:${HUB.account}:key/${keyId}`]),
        ...[...kms].map((k) => `arn:aws:kms:us-east-1:${HUB.account}:key/${k}`),
        ...[...logs].map((g) => `arn:aws:logs:us-east-1:${HUB.account}:log-group:${g}`),
        // ECS: the tagging index keeps listing these after they are gone, or kept by AWS (the alpha.3 spike).
        ...(o.ecs === undefined
          ? []
          : [
              `arn:aws:ecs:us-east-1:${HUB.account}:cluster/wardensec`,
              ...[...taskDefinitions.keys()].filter((arn) => arn !== otherRevision),
              `arn:aws:ec2:us-east-1:${HUB.account}:vpc-endpoint/vpce-0a1b2c3d4e5f60718`,
              `arn:aws:secretsmanager:us-east-1:${HUB.account}:secret:wardensec/${inv.install_id}/scanner-AbCdEf`,
            ]),
      ];
      return jsonAnswer({ ResourceTagMappingList: left.map((ResourceARN) => ({ ResourceARN, Tags: [] })) });
    }
    if (t === "TrentService.DescribeKey") {
      const listed = o.historicalKeys?.[body.KeyId ?? ""];
      if (listed === "denied") return jsonAnswer({ __type: "AccessDeniedException" }, 400);
      if (listed !== undefined) return jsonAnswer({ KeyMetadata: { KeyId: body.KeyId, Arn: body.KeyId, ...listed } });
      // The ledger key the install keeps: enabled, as AWS describes it.
      const ledger = inv.rows.find((r) => r.kind === "AWS::KMS::Key" && r.uninstall === "retained_ledger")?.id;
      if (ledger !== undefined && body.KeyId === `arn:aws:kms:us-east-1:${HUB.account}:key/${ledger}`)
        return jsonAnswer({ KeyMetadata: { KeyId: ledger, Arn: body.KeyId, KeyState: "Enabled" } });
      if (o.pendingAliasTarget) {
        const arn = `arn:aws:kms:us-east-1:${HUB.account}:key/${o.pendingAliasTarget}`;
        if (body.KeyId === arn || (body.KeyId === "wd-SecretsKeyAlias" && kms.has("wd-SecretsKeyAlias")))
          return jsonAnswer({
            KeyMetadata: {
              KeyId: o.pendingAliasTarget,
              Arn: arn,
              KeyState: "PendingDeletion",
              DeletionDate: (estate.clock() + 10 * DAY) / 1000,
            },
          });
      }
      if (
        ![
          "wd-SecretsKey",
          ...(kms.has("wd-SecretsKeyAlias") ? ["wd-SecretsKeyAlias"] : []),
          keyId,
          `arn:aws:kms:us-east-1:${HUB.account}:key/${keyId}`,
        ].includes(body.KeyId ?? "") ||
        (!kms.has("wd-SecretsKey") && keyDeletionDate === undefined)
      )
        return jsonAnswer({ __type: "NotFoundException" }, 400);
      return jsonAnswer({
        KeyMetadata: {
          KeyId: keyId,
          Arn: `arn:aws:kms:us-east-1:${HUB.account}:key/${keyId}`,
          KeyState: keyDeletionDate === undefined ? "Enabled" : "PendingDeletion",
          DeletionDate: keyDeletionDate,
        },
      });
    }
    if (t === "TrentService.ListResourceTags") {
      return jsonAnswer({ Truncated: false, Tags: [{ TagKey: "wardensec:install", TagValue: inv.install_id }] });
    }
    if (t === "Logs_20140328.DescribeLogGroups") {
      const name = body.logGroupNamePrefix ?? "";
      return jsonAnswer({
        logGroups: logs.has(name)
          ? [
              {
                logGroupName: name,
                logGroupArn: `arn:aws:logs:us-east-1:${HUB.account}:log-group:${name}`,
                creationTime: 1793000000000,
              },
            ]
          : [],
      });
    }
    if (t === "Logs_20140328.ListTagsForResource") {
      return jsonAnswer({ tags: { "wardensec:install": inv.install_id } });
    }
    if (t === "TrentService.ScheduleKeyDeletion" || t === "TrentService.DeleteAlias") {
      otherWrites.push({ service: "kms", action: t.slice(t.indexOf(".") + 1), input: body });
      const id = t === "TrentService.ScheduleKeyDeletion" ? "wd-SecretsKey" : (body.AliasName ?? "");
      if (t === "TrentService.ScheduleKeyDeletion" && keyDeletionDate !== undefined)
        return jsonAnswer({ __type: "KMSInvalidStateException" }, 400);
      kms.delete(id);
      deletes.push(`admin kms ${id}`);
      // The saved tag-history fixture also models the scheduled key's lingering index row.
      if (t === "TrentService.ScheduleKeyDeletion" && (o.historicalTags || o.lostKeyReply))
        keyDeletionDate = (estate.clock() + 30 * DAY + 10 * MIN) / 1000;
      if (t === "TrentService.ScheduleKeyDeletion" && o.lostKeyReply) throw new Error("lost scheduling reply");
      return jsonAnswer({ KeyId: id });
    }
    if (t.startsWith("AmazonEC2ContainerServiceV20141113.")) {
      const op = t.slice(t.indexOf(".") + 1);
      const raw = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, unknown>;
      if (scanner?.departed) pendingTasks.clear();
      if (op === "DescribeServices" && raw.cluster === ecsArn) {
        const [serviceArn] = raw.services as string[];
        const desiredCount = serviceDesired.get(serviceArn ?? "") ?? 1;
        return jsonAnswer({
          services: [{ serviceArn, clusterArn: ecsArn, desiredCount, runningCount: desiredCount, pendingCount: 0 }],
        });
      }
      if (op === "UpdateService" && raw.cluster === ecsArn && raw.desiredCount === 0) {
        serviceDesired.set(String(raw.service), 0);
        otherWrites.push({ service: "ecs", action: op, input: raw });
        if (scanner?.service === "owned" && !scanner.stuck) pendingTasks.clear();
        return jsonAnswer({});
      }
      if (op === "ListTasks" && raw.cluster === ecsArn)
        return jsonAnswer({
          taskArns:
            raw.desiredStatus === "RUNNING" && (!raw.serviceName || scanner?.service === "owned")
              ? [...pendingTasks]
              : [],
        });
      if (op === "DescribeTasks" && raw.cluster === ecsArn)
        return jsonAnswer({
          tasks: (raw.tasks as string[]).map((taskArn) => ({
            taskArn,
            clusterArn: ecsArn,
            taskDefinitionArn: scanner?.service
              ? scannerDef?.replace("scanner", "console")
              : scanner?.foreign
                ? scannerDef?.replace("wardensec-scanner", "customer")
                : scannerDef,
            group: scanner?.service ? "service:wardensec-console" : "family:wardensec-scanner",
            startedBy: scanner?.service ? "ecs-svc/123" : "chronos-schedule/wardensec-scanner",
            lastStatus: "PENDING",
            desiredStatus: "RUNNING",
          })),
        });
      if (op === "StopTask" && raw.cluster === ecsArn && pendingTasks.has(String(raw.task))) {
        otherWrites.push({ service: "ecs", action: op, input: raw });
        if (!scanner?.stuck) pendingTasks.delete(String(raw.task));
        return jsonAnswer({ task: { taskArn: raw.task } });
      }
      if (op === "ListTaskDefinitions") {
        const arns = [...taskDefinitions].filter(([, st]) => st === raw.status).map(([arn]) => arn);
        if (o.ecs?.denyTaskSecondPage === true) {
          if (raw.nextToken !== undefined) return jsonAnswer({ __type: "AccessDeniedException" }, 403);
          if (arns.length > 1) return jsonAnswer({ taskDefinitionArns: arns.slice(0, 1), nextToken: "page-2" });
        }
        return jsonAnswer({ taskDefinitionArns: arns });
      }
      if (op === "DeregisterTaskDefinition") {
        const arn = String(raw.taskDefinition);
        if (taskDefinitions.get(arn) !== "ACTIVE") return jsonAnswer({ __type: "ClientException" }, 400);
        otherWrites.push({ service: "ecs", action: op, input: raw });
        taskDefinitions.set(arn, "INACTIVE");
        return jsonAnswer({ taskDefinition: { taskDefinitionArn: arn, status: "INACTIVE" } });
      }
      if (op === "DeleteTaskDefinitions") {
        otherWrites.push({ service: "ecs", action: op, input: raw });
        const failures: { arn: string; reason: string }[] = [];
        const accepted: { taskDefinitionArn: string }[] = [];
        for (const [index, arn] of (raw.taskDefinitions as string[]).entries()) {
          if (taskDefinitions.get(arn) !== "INACTIVE" || (o.ecs?.partialTaskDeletes === true && index === 1))
            failures.push({ arn, reason: "The specified task definition is not inactive" });
          else {
            accepted.push({ taskDefinitionArn: arn });
            taskDefinitions.delete(arn);
            deletes.push(`admin task definition ${arn.slice(arn.lastIndexOf("/") + 1)}`);
          }
        }
        return jsonAnswer({ taskDefinitions: accepted, failures });
      }
      if (op === "DescribeClusters")
        return jsonAnswer({
          clusters: [
            {
              clusterArn: (raw.clusters as string[])[0],
              status: stacks.has("wardensec-ecs") ? "ACTIVE" : "INACTIVE",
              runningTasksCount: 0,
              pendingTasksCount: 0,
              activeServicesCount: 0,
            },
          ],
        });
      if (op === "DescribeTaskDefinition") {
        const st = taskDefinitions.get(String(raw.taskDefinition));
        return st === undefined
          ? jsonAnswer({ __type: "ClientException", message: "Unable to describe task definition." }, 400)
          : jsonAnswer({ taskDefinition: { status: st } });
      }
      return jsonAnswer({ __type: "AccessDeniedException" }, 400);
    }
    if (t === "secretsmanager.DescribeSecret") {
      if (body.SecretId === `wardensec/${inv.install_id}/embers`) {
        const answer = o.decoyRegistry?.() ?? {
          Description: INITIAL_EMBERS_DESCRIPTION,
          VersionIdsToStages: { "00000000-0000-4000-8000-000000000003": ["AWSCURRENT"] },
        };
        if (answer === "denied") return jsonAnswer({ __type: "AccessDeniedException" }, 400);
        if (answer === "missing") return jsonAnswer({ __type: "ResourceNotFoundException" }, 400);
        return jsonAnswer({ Name: body.SecretId, ...answer });
      }
      // Deleted with the hub: in its recovery window.
      return jsonAnswer(
        stacks.has("wardensec-hub") ? { Name: "scanner" } : { Name: "scanner", DeletedDate: 1793000000 },
      );
    }
    if (t === "Logs_20140328.PutLogGroupDeletionProtection") {
      otherWrites.push({ service: "logs", action: "PutLogGroupDeletionProtection", input: body });
      return jsonAnswer({});
    }
    if (t === "Logs_20140328.DeleteLogGroup") {
      otherWrites.push({ service: "logs", action: "DeleteLogGroup", input: body });
      logs.delete(body.logGroupName ?? "");
      deletes.push(`admin logs ${body.logGroupName ?? ""}`);
      return jsonAnswer({});
    }
    return jsonAnswer({ __type: "AccessDeniedException" }, 400);
  };

  const estate: UninstallEstate = {
    clock: () => Date.parse("2026-10-23T10:00:00Z"),
    inventory: inv,
    stacks,
    protectedOn,
    buckets,
    repositories,
    kube,
    kms,
    logs,
    zones,
    pools,
    deletes,
    attemptVersions,
    progress,
    stackStatus: (name) => {
      settle();
      return deletingSince.has(name)
        ? "DELETE_IN_PROGRESS"
        : deleteFailed.has(name)
          ? "DELETE_FAILED"
          : stacks.has(name)
            ? "STANDS"
            : undefined;
    },
    mails,
    manifest: () => storedManifest,
    retireCalls,
    kubeUids,
    kubePolicies,
    uninstallCalls,
    previews,
    receipts,
    taskDefinitions,
    interfaceReads,
    stackIdOf,
    decommissionRef: tokenRef,
    otherWrites,
    initialStackIds,
    initialKube,
    ownedRevisions,
    retiringChange,
    completeDeletion,
    recordGateSubmission,
    guard,
    windows,
    loader,
    transport,
    calls,
    fold: () => {
      const state = folded();
      const policy = o.decoyRegistration && { ...state.policy, "assets.embers": o.decoyRegistration };
      return Promise.resolve({ state: policy ? { ...state, policy } : state });
    },
  };
  return estate;
}

// An EKS estate: every stack the retire deletes but the ECS one.
export const RETIRED_IN_ORDER: readonly string[] = RETIRE_STACK_ORDER.filter(
  (n) => n !== "wardensec-ecs" && n !== "wardensec-member-defend",
);
