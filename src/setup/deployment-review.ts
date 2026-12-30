import { randomBytes } from "node:crypto";
import { z } from "zod";
import { canon } from "../authority/kernel/canon.js";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { EDGE_FILE, replacementShape } from "../gate/edge-transition-cfn.js";
import { keeperReleaseDeployment } from "../gate/keeper-deployments.js";
import { inRegion, isAccessDenied } from "../install/aws.js";
import { type AwsCaller, callAllListed, callAllPages } from "../install/aws-call.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import {
  type AccountRole,
  APPLIER_MANAGED_STACKS,
  applierStackScope,
  bindAccountRole,
  type DeploymentIntent,
  deploymentIntentSha256,
  deploymentTemplateFile,
  HUB_DEPLOYMENT_ARCHIVES,
  intentAccountRole,
  readDeploymentIntent,
} from "../install/deployment-intent.js";
import {
  buildDeploymentReview,
  changedEdgeParams,
  type DeploymentReview,
  deploymentReviewPrefix,
  EDGE_PHASES,
  edgeCutover,
  loadDeploymentReview,
  MEMBER_REVIEW_BYTES,
} from "../install/deployment-review.js";
import { type StartingState, startingStateSha256 } from "../install/deployment-state.js";
import type { SigningEvidence } from "../install/signing-evidence.js";
import { deploymentRulesHold, validDeploymentParameters } from "../install/template-parameters.js";
import { Email, sha256Hex } from "../model/primitives.js";
import { canonTemplate, type Json, parseTemplateStrict } from "../release/canon.js";
import { type CfnObject, evaluateConditions } from "../release/cfn-values.js";
import { fileMatches } from "../release/files.js";
import type { VerifiedRelease } from "../release/verify.js";
import { isPushStagedArn, legacyFounderParameter } from "../runtime/ecs-runtime-inputs.js";
import { founderStockKey, snapshotPin } from "../runtime/ecs-snapshot.js";
import type { LocalRelease } from "./gate-client.js";
import { installKeyArn, logKeyUpgradeRequired } from "./log-key-upgrade.js";
import { readHubPlacement } from "./org/org-entry.js";
import { type Described, describeEachResource, describeOneStack } from "./stack-reads.js";

export type RepairTarget = { readonly name: string; readonly region: string };

/** A rolled-back update can receive a new approval against its current, still verifiable starting state. */
export async function repairableStack(
  aws: AwsCaller,
  account: string,
  installId: string,
  target: RepairTarget,
): Promise<(RepairTarget & { readonly reason: string }) | null> {
  const { name, region } = target;
  const read = await describeOneStack(inRegion(aws, region), name, true).catch(() => null);
  const stackId = `arn:aws:cloudformation:${region}:${account}:stack/${name}/`;
  return read?.StackStatus === "UPDATE_ROLLBACK_COMPLETE" &&
    read.StackId?.startsWith(stackId) &&
    read.Parameters?.some(
      ({ ParameterKey, ParameterValue }) => ParameterKey === "InstallId" && ParameterValue === installId,
    )
    ? { name, region, reason: read.StackStatusReason ?? "" }
    : null;
}

type StackScope = Pick<DeploymentIntent, "account" | "region" | "target">;

export const DEPLOYMENT_REVIEW_READ_ACTIONS = [
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackResources"],
  ["cloudformation", "GetTemplate"],
  ["cloudformation", "ListStacks"],
] as const;

const StackSummaries = z.object({
  StackSummaries: z.array(z.object({ StackName: z.string(), StackStatus: z.string() })).optional(),
});

/** Discover only the regional stack families in the confirmed install's enabled Regions. */
export async function discoverRegionalDeployments(
  aws: AwsCaller,
  account: string,
  homeRegion: string,
  regions: readonly string[],
  closed?: (region: string) => void,
): Promise<StackScope[]> {
  const scopes: StackScope[] = [];
  for (const region of regions) {
    const pages = await callAllPages(aws, "cloudformation", "ListStacks", {}, StackSummaries, { region }).catch(
      (error: unknown) => {
        // An organization policy that closes a Region refuses every caller of the account, so no stack can change there.
        if (
          closed === undefined ||
          region === homeRegion ||
          region === "us-east-1" ||
          !isAccessDenied(error) ||
          error.deniedBy !== "service control policy"
        )
          throw error;
        closed(region);
        return [];
      },
    );
    for (const { StackSummaries: stacks = [] } of pages) {
      for (const { StackName: name, StackStatus: status } of stacks) {
        const target = { kind: "stack", name } as const;
        if (status === "DELETE_COMPLETE" || APPLIER_MANAGED_STACKS.has(name)) continue;
        if (applierStackScope(target, region, homeRegion)) scopes.push({ account, region, target });
      }
    }
  }
  return scopes;
}

const HUB_VERSIONS = {
  NotaryCodeVersion: "wardensec-notary.zip",
  ChecksCodeVersion: "wardensec-checks.zip",
  AdvisoriesCodeVersion: "wardensec-advisories.zip",
};

const asObject = (value: Json | undefined): CfnObject =>
  value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};

type ObserveOutputs = (outputs: Described["Outputs"], template: Uint8Array) => void;

export async function readUpgradeStartingState(
  aws: AwsCaller,
  scope: StackScope,
  observe?: ObserveOutputs,
): Promise<StartingState | null> {
  if (scope.target.kind !== "stack") return null;
  const {
    account,
    region,
    target: { name },
  } = scope;
  const reads = inRegion(aws, region);
  const stack = await describeOneStack(reads, name, true);
  if (stack === null) return { stack_id: null, name, account, region };
  if (
    !stack.StackId?.startsWith(`arn:aws:cloudformation:${region}:${account}:stack/${name}/`) ||
    !["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(stack.StackStatus ?? "")
  )
    return null;
  const parameters = new Map<string, string>();
  for (const { ParameterKey: key, ParameterValue: value } of stack.Parameters ?? []) {
    if (key === undefined || value === undefined || parameters.has(key)) return null;
    parameters.set(key, value);
  }
  if (
    name === STACK_NAMES.defend &&
    parameters.get("DeploymentStage") === "prepare" &&
    stack.StackStatus === "UPDATE_ROLLBACK_COMPLETE"
  )
    return null;
  const template = await reads.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stack.StackId, TemplateStage: "Original" },
    z.object({ TemplateBody: z.string() }),
  );
  // Outputs inform the next deployment but are not part of the signed starting state.
  observe?.(stack.Outputs, Buffer.from(template.TemplateBody));
  return {
    stack_id: stack.StackId,
    template_sha256: sha256Hex(canonTemplate(Buffer.from(template.TemplateBody))),
    parameters: Object.fromEntries(parameters),
  };
}

function hasBillingParameter(release: VerifiedRelease, read: (name: string) => Uint8Array | null) {
  const name = "wardensec-hub.yaml";
  const entry = release.text.files.find((f) => f.name === name);
  if (!entry) return false;
  const bytes = read(name);
  if (!bytes || !fileMatches(name, bytes, entry)) return null;
  return Object.hasOwn(asObject(asObject(parseTemplateStrict(bytes)).Parameters), "ManagementAccount");
}

export async function upgradeBillingScope(
  aws: AwsCaller,
  account: string,
  release: LocalRelease,
): Promise<{ value?: AccountRole } | { unread: string }> {
  const billing = hasBillingParameter(release.verified, release.read);
  if (billing === null) return { unread: "The hub template could not be verified." };
  if (!billing) return {};
  // Both the preliminary check and the signed upgrade review use the same installed billing scope.
  const placement = await readHubPlacement(aws, account);
  return placement.kind === "unread" ? { unread: placement.why } : { value: placement.kind };
}

type ReviewLocation = { bucket: string; owner: string; installId: string; region: string };

async function storedReview(aws: AwsCaller, at: ReviewLocation, release: string, commitment?: string) {
  const scope = { Bucket: at.bucket, ExpectedBucketOwner: at.owner };
  try {
    const list = await callAllListed(
      aws,
      "s3",
      "ListObjectsV2",
      { ...scope, Prefix: deploymentReviewPrefix(release) },
      z.object({ Contents: z.array(z.object({ Key: z.string() })).optional(), KeyCount: z.number().optional() }),
      "Contents",
    );
    const keys = list.Contents?.map((x) => x.Key) ?? [];
    if (!keys.length) return list.KeyCount ? null : false;
    const review = await loadDeploymentReview(
      {
        list: async () => keys,
        async get(key) {
          const got = await aws.call(
            "s3",
            "GetObject",
            { ...scope, Key: key },
            z.object({ ContentLength: z.number().int().min(1).max(MEMBER_REVIEW_BYTES), Body: z.unknown() }),
          );
          const body = got.Body as { transformToByteArray(): Promise<Uint8Array> };
          const bytes = await body.transformToByteArray();
          return bytes.length === got.ContentLength ? bytes : null;
        },
      },
      release,
      commitment,
    );
    if (!review || review.intents.some((i) => i.account !== at.owner || i.install_id !== at.installId)) return null;
    return review;
  } catch {
    return null;
  }
}

export async function signedAccountRole(
  aws: AwsCaller,
  at: ReviewLocation,
  release: string,
  snapshot: Promise<{ state: FoldState; snapshot: { input: FoldInput } } | { unread: string }>,
) {
  const read = await snapshot;
  const signed = "state" in read && keeperReleaseDeployment(read.state, read.snapshot.input);
  if (!signed || signed.releaseSha256 !== release) return null;
  const review = await storedReview(aws, at, release, signed.commitment);
  if (!review || typeof review !== "object") return null;
  const role = intentAccountRole(review.intents[0]);
  return review.intents.every((i) => intentAccountRole(i) === role) ? (role ?? "unrecorded") : null;
}

// A release approval cannot activate the network. Only an explicit, unambiguous
// preparation may be left for a later Defend approval.
function upgradeDefendStage(
  before: Extract<StartingState, { stack_id: string }>,
  installId: string,
  outputs: Described["Outputs"],
) {
  const p = before.parameters;
  if (p.InstallId !== installId) return null;
  if (p.DeploymentStage === "active") return "active";
  if (
    p.DeploymentStage !== "prepare" ||
    p.VerifierSignedKey ||
    p.VerifierSignedVersion ||
    p.VerifierCodeSha256 ||
    outputs?.some(
      ({ OutputKey }) => !OutputKey || ["VerifierRoleArn", "VerifierAliasArn", "TrailQueueArn"].includes(OutputKey),
    )
  )
    return null;
  return "prepare";
}

function conflictsWithPreparation({ target, parameters }: Pick<DeploymentIntent, "target" | "parameters">): boolean {
  if (target.kind === "member-instances") return parameters.DefendEnabled !== "no";
  if (target.name === STACK_NAMES.hub || target.name === STACK_NAMES.cluster) return parameters.DefendEnabled !== "no";
  return target.name === STACK_NAMES.memberDefend || target.name.startsWith("wardensec-defend-cluster-");
}

export async function reviewMatchesBillingScope(
  aws: AwsCaller,
  at: ReviewLocation,
  release: string,
  management: AccountRole | undefined,
  repair = false,
): Promise<boolean | null> {
  try {
    const review = await storedReview(aws, at, release);
    if (!review) return review;
    if (!!review.repair !== repair) return false;
    if (review.intents.some((i) => intentAccountRole(i) !== management)) return false;
    if (management !== undefined) {
      const hub = review.intents.find(
        (i) => i.target.kind === "stack" && i.target.name === STACK_NAMES.hub && i.region === at.region,
      );
      if (!hub || hub.parameters.ManagementAccount !== String(management === "management")) return false;
    }
    let current = true;
    const transfer = edgeCutover(review.intents);
    for (const intent of review.intents) {
      // Later phases start from the signed result of the previous phase.
      if (transfer?.includes(intent) && intent !== transfer[0]) continue;
      // StackSet instances have their own state reader in the approved administrator session.
      if (intent.target.kind !== "stack") continue;
      if (!applierStackScope(intent.target, intent.region, at.region)) return null;
      const live = await readUpgradeStartingState(aws, intent);
      if (
        !live ||
        live.stack_id === null ||
        (live.parameters.InstallId !== undefined && live.parameters.InstallId !== at.installId)
      )
        return null;
      // Discard an older review that tried to update a prepared network, even
      // when its starting hash still matches the live stack.
      if (
        intent.target.name === STACK_NAMES.defend &&
        (live.parameters.DeploymentStage !== "active" || intent.parameters.DeploymentStage !== "active")
      )
        return false;
      if (intent.before_sha256 !== startingStateSha256(live)) current = false;
    }
    if (!repair && !review.intents.some(({ target }) => target.name === STACK_NAMES.defend)) {
      // An omitted stack has no before hash. It may have activated since this review was built.
      let outputs: Described["Outputs"];
      const live = await readUpgradeStartingState(
        aws,
        {
          account: at.owner,
          region: at.region,
          target: { kind: "stack", name: STACK_NAMES.defend },
        },
        (seen) => {
          outputs = seen;
        },
      );
      if (!live) return null;
      if (live.stack_id !== null) {
        const stage = upgradeDefendStage(live, at.installId, outputs);
        if (!stage) return null;
        if (stage === "active" || review.intents.some(conflictsWithPreparation)) return false;
        if (await describeOneStack(inRegion(aws, at.region), STACK_NAMES.memberDefend, true)) return false;
      }
    }
    return current;
  } catch {
    return null;
  }
}

// Older hubs already own the staged secret. Resolve its physical ID before signing an upgrade
// without reading its value or creating a stack import that would block hub-first removal.
export async function readPushStagedArn(aws: AwsCaller) {
  const row = z.object({
    LogicalResourceId: z.literal("PushStagedSecret"),
    ResourceType: z.literal("AWS::SecretsManager::Secret"),
    PhysicalResourceId: z.string(),
  });
  const [result] = await describeEachResource(
    aws,
    [{ stack: STACK_NAMES.hub, logicalId: "PushStagedSecret" }],
    z.object({ StackResources: z.tuple([row]) }),
  );
  if (!result) throw new Error("The staged notification secret could not be identified.");
  return result.StackResources[0].PhysicalResourceId;
}

/** Earlier dedicated networks created this group without exporting its ID. Pin the lookup to
 * the same physical stack whose starting state the release review signs. */
export async function readEcsEndpointGroupId(aws: AwsCaller, stackId: string) {
  const row = z.object({
    StackId: z.literal(stackId),
    LogicalResourceId: z.literal("EndpointsGroup"),
    ResourceType: z.literal("AWS::EC2::SecurityGroup"),
    ResourceStatus: z.enum(["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"]),
    PhysicalResourceId: z.string().regex(/^sg-[0-9a-f]{8,17}$/),
  });
  const [result] = await describeEachResource(
    aws,
    [{ stack: stackId, logicalId: "EndpointsGroup" }],
    z.object({ StackResources: z.tuple([row]) }),
  );
  return result?.StackResources[0].PhysicalResourceId;
}

interface UpgradeReviewInput {
  readonly installedEdgeTemplate?: () => Uint8Array | undefined;
  readonly installedEdgeRelease?: () => Promise<VerifiedRelease | null>;
  readonly pushStagedArn?: () => Promise<string>;
  readonly ecsEndpointGroupId?: (stackId: string) => Promise<string | undefined>;
  readonly account: string;
  readonly region: string;
  readonly installId: string;
  readonly release: VerifiedRelease;
  readonly template: (file: string) => Uint8Array | null;
  readonly current: (target: StackScope, observe?: ObserveOutputs) => Promise<StartingState | null>;
  readonly hubPlacement?: () => Promise<{ kind: "member" | "management" | "standalone" | "unread" }>;
  readonly regional?: readonly StackScope[];
  readonly activeMembers?: boolean;
  readonly logSettings?: () => Promise<{ key: string; auditor: string } | undefined>;
  readonly stockFounder?: (key: string, bytes: Uint8Array) => Promise<string | undefined>;
  readonly refuse?: (detail: string) => void;
  readonly codeVersion: (sha256: string) => Promise<string | null>;
  readonly signing: Readonly<Record<string, SigningEvidence>>;
}

/** Build the exact next deployment from the verified release and read-only live starting state. */
export async function reviewUpgradeDeployments(input: UpgradeReviewInput): Promise<DeploymentReview | null> {
  const { account, installId, release } = input;
  const digests = new Map(release.text.files.map(({ name, sha256 }) => [name, sha256]));
  const approved: DeploymentIntent[] = [];
  const billing = hasBillingParameter(release, input.template);
  if (billing === null) return null;
  const placement = billing ? await input.hubPlacement?.() : undefined;
  if ((billing && !placement) || placement?.kind === "unread") return null;
  const role = placement?.kind;
  let logSettings: ReturnType<NonNullable<UpgradeReviewInput["logSettings"]>> | undefined;
  const signIn = () => (logSettings ??= input.logSettings?.() ?? Promise.resolve(undefined));
  const fixed: StackScope[] = Array.from(APPLIER_MANAGED_STACKS, (name) => ({
    account,
    region: name === STACK_NAMES.hubGlobal ? "us-east-1" : input.region,
    target: { kind: "stack", name },
  }));
  const regions = input.regional ?? [];
  if (
    regions.some(
      ({ account: owner, region, target }) =>
        owner !== account ||
        APPLIER_MANAGED_STACKS.has(target.name) ||
        !applierStackScope(target, region, input.region),
    )
  )
    return null;
  // Read the two producers before their consumers. Use the same observations that pin their starting states.
  const defendOutputs: NonNullable<Described["Outputs"]> = [];
  const runtimeOutputs: NonNullable<Described["Outputs"]> = [];
  let runtimeId: string | undefined;
  let prepared = false;
  const producer = (scope: StackScope) =>
    scope.target.name === STACK_NAMES.defend || scope.target.name === STACK_NAMES.runtime;
  fixed.sort((a, b) => Number(producer(b)) - Number(producer(a)));
  for (const scope of [...fixed, ...regions]) {
    const { target, region } = scope;
    const { name } = target;
    const observed =
      name === STACK_NAMES.defend ? defendOutputs : name === STACK_NAMES.runtime ? runtimeOutputs : undefined;
    const before = await input.current(scope, observed ? (outputs) => observed.push(...(outputs ?? [])) : undefined);
    if (before === null) return null;
    if (before.stack_id === null) continue;
    const heldInstall = before.parameters.InstallId;
    if (!APPLIER_MANAGED_STACKS.has(name) && heldInstall !== installId) continue;
    if (heldInstall !== undefined && heldInstall !== installId) return null;
    if (name === STACK_NAMES.defend) {
      const stage = upgradeDefendStage(before, installId, defendOutputs);
      if (!stage) return null;
      if (stage === "prepare") {
        if (input.activeMembers) return null;
        prepared = true;
        continue;
      }
    }
    if (prepared && conflictsWithPreparation({ target, parameters: before.parameters })) return null;
    if (name === STACK_NAMES.runtime && heldInstall === installId) runtimeId = before.stack_id;
    const file = deploymentTemplateFile(target, region);
    if (file === null) return null;
    const line = release.text.files.find((row) => row.name === file);
    const bytes = input.template(file);
    if (!line || bytes === null || !fileMatches(file, bytes, line)) return null;
    const root = asObject(parseTemplateStrict(bytes));
    const parameters: Record<string, string> = {};
    const declarations = asObject(root.Parameters);
    for (const [key, raw] of Object.entries(declarations)) {
      const def = asObject(raw).Default;
      const value =
        before.parameters[key] ?? (typeof def === "string" || typeof def === "number" ? String(def) : undefined);
      if (value === undefined) continue;
      if (value === "****") return null;
      parameters[key] = value;
    }
    if (
      name === STACK_NAMES.memberDefend &&
      Object.hasOwn(declarations, "DefendS3Vpce") &&
      !before.parameters.DefendS3Vpce
    ) {
      const endpoints = defendOutputs.filter(
        ({ OutputKey }) => OutputKey === "DefendS3Vpce" || OutputKey === "S3Endpoint",
      );
      if (endpoints.length > 0) {
        const id = endpoints[0]?.OutputValue;
        if (!id || !/^vpce-[0-9a-f]{8,17}$/.test(id) || endpoints.some((e) => e.OutputValue !== id)) return null;
        parameters.DefendS3Vpce = id;
      }
    }
    if (Object.hasOwn(declarations, "Release")) parameters.Release = release.text.release;
    if (Object.hasOwn(declarations, "ReleaseSha256")) parameters.ReleaseSha256 = release.release_sha256;
    if (Object.hasOwn(declarations, "ReleaseSeq")) parameters.ReleaseSeq = String(release.text.seq);
    if (Object.hasOwn(declarations, "ReleaseVersion"))
      parameters.ReleaseVersion = release.text.release.replace(/^v/, "");
    if (Object.hasOwn(declarations, "KernelSha256")) {
      const kernel = digests.get("authority-kernel.js");
      if (kernel === undefined) return null;
      parameters.KernelSha256 = kernel;
    }
    if (name === STACK_NAMES.gate) {
      if (Object.hasOwn(declarations, "LogsKeyArn")) {
        const key = installKeyArn((await signIn())?.key, before.stack_id);
        if (key === undefined) {
          input.refuse?.(logKeyUpgradeRequired(release.text.release));
          return null;
        }
        parameters.LogsKeyArn = key;
      }
      const sha = digests.get("wardensec-gate.zip");
      const version = sha === undefined ? null : await input.codeVersion(sha);
      if (sha === undefined || !isPinnedS3Version(version)) return null;
      Object.assign(parameters, {
        GateBootstrap: "no",
        GateZipSha256: sha,
        GateZipKey: "stock",
        GateZipVersion: version,
      });
    }
    if (name === STACK_NAMES.hub) {
      if (parameters.Hosting === "ecs") {
        if (Object.hasOwn(declarations, "EcsChecksSubnetId") && !parameters.EcsChecksSubnetId) {
          const subnets = runtimeOutputs.filter((o) => o.OutputKey === "ProxySubnetId");
          const subnet = subnets[0]?.OutputValue;
          if (!runtimeId || subnets.length !== 1 || !subnet || !/^subnet-[0-9a-f]{8,17}$/.test(subnet)) return null;
          parameters.EcsChecksSubnetId = subnet;
        }
        if (Object.hasOwn(declarations, "EcsEndpointSecurityGroupId") && !parameters.EcsEndpointSecurityGroupId) {
          const groups = runtimeOutputs.filter((o) => o.OutputKey === "EndpointSecurityGroupId");
          if (!runtimeId || groups.length > 1) return null;
          const group = groups.length
            ? groups[0]?.OutputValue
            : await input.ecsEndpointGroupId?.(runtimeId).catch(() => undefined);
          if (!group || !/^sg-[0-9a-f]{8,17}$/.test(group)) return null;
          parameters.EcsEndpointSecurityGroupId = group;
        }
      }
      if (Object.hasOwn(declarations, "AuditorRoleName")) {
        const settings = await signIn();
        if (!settings) {
          input.refuse?.(logKeyUpgradeRequired(release.text.release));
          return null;
        }
        parameters.AuditorRoleName = settings.auditor;
      }
      if (role) parameters.ManagementAccount = String(role === "management");
      for (const [key, filename] of Object.entries(HUB_VERSIONS)) {
        const sha = digests.get(filename);
        const version = sha === undefined ? null : await input.codeVersion(sha);
        if (!isPinnedS3Version(version)) return null;
        parameters[key] = version;
      }
    }
    if (name === STACK_NAMES.runtime) {
      parameters.ImageDigest = release.text.image.index;
      if (parameters.Workload === "on" && Object.hasOwn(declarations, "PushStagedSecretArn")) {
        const arn = await input.pushStagedArn?.().catch(() => undefined);
        if (!isPushStagedArn(arn, region, account, installId)) return null;
        parameters.PushStagedSecretArn = arn;
      }
      if (
        parameters.Workload === "on" &&
        Object.hasOwn(declarations, "FounderEmail") &&
        !legacyFounderParameter(root)
      ) {
        const founder = before.parameters.FounderEmail ?? "";
        if (snapshotPin(founder, true) === null) {
          const address = Email.safeParse(founder.toLowerCase());
          if (!address.success || heldInstall !== installId) return null;
          const bytes = Buffer.from(address.data);
          const sha256 = sha256Hex(bytes);
          const key = founderStockKey(sha256);
          const version = await input.stockFounder?.(key, bytes);
          if (!isPinnedS3Version(version)) return null;
          parameters.FounderEmail = JSON.stringify({ key, version, sha256 });
        }
      }
    }
    if (name === STACK_NAMES.defend && parameters.DeploymentStage !== "active") return null;
    const signed =
      name === STACK_NAMES.edge
        ? ["wardensec-signer.zip", "SignerSignedKey", "SignerCodeVersion", "SignerCodeSha256"]
        : name === STACK_NAMES.defend
          ? ["wardensec-verifier.zip", "VerifierSignedKey", "VerifierSignedVersion", "VerifierCodeSha256"]
          : name === STACK_NAMES.memberDefend
            ? [
                "wardensec-fence-writer.zip",
                "FenceWriterSignedKey",
                "FenceWriterSignedVersion",
                "FenceWriterCodeSha256",
              ]
            : null;
    if (signed !== null) {
      const [filename, key, version, digest] = signed as [string, string, string, string];
      const evidence = input.signing[filename];
      if (
        evidence === undefined ||
        evidence.input_sha256 !== digests.get(filename) ||
        !isPinnedS3Version(evidence.output.version)
      )
        return null;
      parameters[key] = evidence.output.key;
      parameters[version] = evidence.output.version;
      parameters[digest] = Buffer.from(evidence.output.sha256, "hex").toString("base64");
    }
    if (
      !validDeploymentParameters(root, parameters) ||
      (name === STACK_NAMES.runtime && !deploymentRulesHold(root, parameters))
    )
      return null;
    const refs = Object.fromEntries(
      Object.entries(parameters).map(([key, value]) => [
        key,
        asObject(declarations[key]).Type === "CommaDelimitedList" ? value.split(",") : value,
      ]),
    );
    const conditions = evaluateConditions(root, {
      refs,
      getAtts: {},
      pseudo: {
        "AWS::Partition": "aws",
        "AWS::AccountId": account,
        "AWS::Region": region,
        "AWS::URLSuffix": "amazonaws.com",
      },
    });
    const code: Record<string, string> = {};
    for (const [id, raw] of Object.entries(asObject(root.Resources))) {
      const resource = asObject(raw);
      if (typeof resource.Condition === "string" && conditions[resource.Condition] === false) continue;
      if (resource.Type === "AWS::ECS::TaskDefinition") {
        if (name !== STACK_NAMES.runtime || !/^sha256:[0-9a-f]{64}$/.test(release.text.image.index)) return null;
        code[id] = release.text.image.index.slice(7);
      }
      if (resource.Type !== "AWS::Lambda::Function") continue;
      const archive =
        name === STACK_NAMES.gate
          ? "wardensec-gate.zip"
          : name === STACK_NAMES.edge
            ? "wardensec-signer.zip"
            : name === STACK_NAMES.defend
              ? "wardensec-verifier.zip"
              : name === STACK_NAMES.memberDefend
                ? "wardensec-fence-writer.zip"
                : (HUB_DEPLOYMENT_ARCHIVES as Readonly<Record<string, string>>)[id];
      const sha = archive === undefined ? undefined : digests.get(archive);
      if (sha === undefined) return null;
      code[id] = sha;
    }
    const intent = readDeploymentIntent(
      canon({
        v: 2,
        account,
        region,
        install_id: installId,
        target,
        release_sha256: release.release_sha256,
        template_sha256: line.sha256,
        parameters,
        code,
        before_sha256: startingStateSha256(before),
        nonce: randomBytes(32).toString("hex"),
      }),
    );
    if (intent === null) return null;
    const edgeTemplate = name === STACK_NAMES.edge ? input.installedEdgeTemplate?.() : undefined;
    if (edgeTemplate && sha256Hex(canonTemplate(edgeTemplate)) !== before.template_sha256) return null;
    if (edgeTemplate && replacementShape(edgeTemplate, before.parameters) !== replacementShape(bytes, parameters)) {
      const prior = await input.installedEdgeRelease?.();
      const phases = prior && reviewEdgeCutover(before, prior, intent, sha256Hex(canonTemplate(bytes)));
      if (!phases) return null;
      approved.push(...phases);
    } else approved.push(intent);
  }
  if (prepared && approved.some(conflictsWithPreparation)) return null;
  return inUpgradeOrder(role ? approved.map((intent) => bindAccountRole(intent, role)) : approved);
}

/**
 * What the Regions that an organization policy closes mean for the plan. `hub` is the hub's live parameters, or null
 * when it was not read: then nothing says that a closed Region holds no stack of this install, and the plan stops.
 */
export function closedRegions(
  closed: readonly string[],
  hub: Readonly<Record<string, string>> | null,
): { readonly stop: string } | { readonly note: string } | null {
  if (closed.length === 0) return null;
  const denied = (names: readonly string[]) => `an organization policy denies CloudFormation in ${names.join(", ")}`;
  if (hub === null) return { stop: `${denied(closed)}, and the hub was not read` };
  const audited = (hub.RegionalAuditRegions ?? "").split(",").map((name) => name.trim());
  const lost = closed.filter((name) => audited.includes(name));
  if (lost.length > 0) return { stop: `${denied(lost)}, where this install has a stack` };
  return {
    note: `An organization policy denies CloudFormation in ${closed.join(", ")}. The hub lists no audit stack there, so the plan leaves these Regions out. If a stack of this install is still there, this upgrade does not change it.`,
  };
}

const UPGRADE_ORDER: readonly string[] = [STACK_NAMES.gate, STACK_NAMES.hubGlobal, STACK_NAMES.hub, STACK_NAMES.defend];
const NONCE_DRAWS = 4096;

/**
 * A plan lists its stacks by hash, and the install service applies them in that order. So draw each nonce again until
 * the hashes keep this order: the install service first, so that the new code carries out the rest, then the hub, then
 * Defend, which starts no new action until its own stack has the adopted release, then the others. A nonce stays random.
 * Without a nonce for each place there is no plan, because a person must not sign another order.
 */
export function inUpgradeOrder(approved: readonly DeploymentIntent[]): DeploymentReview | null {
  const role = intentAccountRole(approved[0]);
  const rank = ({ target }: DeploymentIntent) => {
    const at = target.kind === "stack" ? UPGRADE_ORDER.indexOf(target.name) : -1;
    return at < 0 ? UPGRADE_ORDER.length : at;
  };
  const wanted = [...approved].sort((a, b) => rank(a) - rank(b));
  const share = 2 ** 32 / wanted.length;
  const placed = (intent: DeploymentIntent, i: number) =>
    Math.floor(Number.parseInt(deploymentIntentSha256(intent).slice(0, 8), 16) / share) === i;
  const ordered: DeploymentIntent[] = [];
  for (const [i, intent] of wanted.entries()) {
    let drawn = intent;
    for (let draws = 0; draws < NONCE_DRAWS && !placed(drawn, i); draws++) {
      const fresh = { ...intent, nonce: randomBytes(32).toString("hex") };
      drawn = role ? bindAccountRole(fresh, role) : fresh;
    }
    if (!placed(drawn, i)) return null;
    ordered.push(drawn);
  }
  return buildDeploymentReview(ordered);
}

/** Protect the two in-place changes with the installed release. The replacement is the
 * first step which can move the template, signer and release parameters. */
export function reviewEdgeCutover(
  before: Extract<StartingState, { stack_id: string }>,
  prior: VerifiedRelease,
  target: DeploymentIntent,
  targetCanon: string,
): DeploymentIntent[] | null {
  const old = prior.text.files.find((f) => f.name === EDGE_FILE);
  const signer = prior.text.files.find((f) => f.name === "wardensec-signer.zip");
  const from = Number(before.parameters.EdgeGeneration);
  if (
    !old ||
    !signer ||
    prior.text.canon.find((f) => f.name === EDGE_FILE)?.sha256 !== before.template_sha256 ||
    before.parameters.Release !== prior.text.release ||
    before.parameters.EdgeTraffic !== "active" ||
    before.parameters.EdgeDeletionProtection !== "on" ||
    !/^[1-9][0-9]{0,11}$/.test(before.parameters.EdgeGeneration ?? "") ||
    from >= 999_999_999_999
  )
    return null;
  let state = before;
  return EDGE_PHASES.map((phase) => {
    const installed = phase === "unprotect" || phase === "release";
    const parameters = {
      ...(installed ? before.parameters : target.parameters),
      ...changedEdgeParams(phase, from, from + 1),
    };
    const intent = {
      ...target,
      parameters,
      before_sha256: startingStateSha256(state),
      template_sha256: installed ? old.sha256 : target.template_sha256,
      code: installed ? { SignerFunction: signer.sha256 } : target.code,
      nonce: randomBytes(32).toString("hex"),
    };
    state = {
      stack_id: before.stack_id,
      template_sha256: installed ? before.template_sha256 : targetCanon,
      parameters,
    };
    return intent;
  });
}

export function includeMemberIntents(
  review: DeploymentReview,
  members: readonly DeploymentIntent[],
  repair?: RepairTarget | "all",
) {
  const role = intentAccountRole(review.intents[0]);
  const intents = [...review.intents, ...members.map((i) => (role ? bindAccountRole(i, role) : i))];
  if (repair === undefined || repair === "all") return intents;
  return intents.filter(
    ({ target, region }) => target.kind === "stack" && target.name === repair.name && region === repair.region,
  );
}
