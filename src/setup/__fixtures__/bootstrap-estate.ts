import { createHash } from "node:crypto";
import { parseTemplate } from "../../../tools/cfn.js";
import { TransportError } from "../../awslite/http.js";
import { AwsCallError } from "../../install/aws-call.js";
import { memberAuditRegion } from "../../install/regional-audit.js";
import { templateResources } from "../template-intent.js";
import gatePreview from "./change-rows/gate-preview.json" with { type: "json" };
import taggedGatePreview from "./change-rows/gate-tagged.json" with { type: "json" };
import { capturedChanges, capturedCreateRows, providerRows } from "./provider-rows.js";
import { NETWORK_CREATE } from "./runtime-rows.js";
import { recordingAws } from "./verified.js";

/** One Pod Identity association as EKS answers for it, beside the sign-in output that records it. */
export interface PodIdentityRow {
  output: string;
  clusterName: string;
  namespace: string;
  serviceAccount: string;
  roleArn: string;
  targetRoleArn?: string;
  associationId: string;
  associationArn: string;
}

// Test-only: an account as the bootstrap tree sees it. CloudFormation stacks made from executed change sets (created
// and settled at once), and one release bucket with versioned, add-only objects. Enough state that a second run of
// A02 meets what the first one left; `installer` is A03's door to the same bucket.
//
// The release store's seal runs as AWS runs it: an update that empties BootstrapPrincipalArn with no service
// role runs as the caller, whom the sealed bucket policy does not admit, so the rollback's PutBucketPolicy is refused
// by the policy S3 already applied: UPDATE_ROLLBACK_FAILED. Under Wardensec-Deploy, the store's service role from its
// create on, it completes. `sealRollsBack` makes the next n seals fail and roll back cleanly, for any other reason a
// handler can fail. DeleteStack removes a stack at once.

export type FakeStack = {
  status: string;
  changeSetId?: string;
  parameters: Record<string, string>;
  outputs: Record<string, string>;
  template?: string;
  role?: string;
  /** The stack's tags (DescribeStacks Tags). */
  tags?: Record<string, string>;
  /** What the stack kept or holds, by logical id (DescribeStackResource). */
  resources?: Record<string, { type: string; physical: string; status?: string }>;
  /** When CloudFormation created it (DescribeStacks CreationTime); an hour before ESTATE_NOW when absent. */
  created?: Date;
  /** A change set a review shell holds from an earlier run, found by its name (DescribeChangeSet StackName). */
  staleChangeSet?: { name: string; executionStatus?: string };
  /** DescribeStacks reads left before a stack in DELETE_IN_PROGRESS is gone. */
  deleting?: number;
};
export type FakeEvent = {
  StackId?: string;
  LogicalResourceId: string;
  ResourceType: string;
  ResourceStatus: string;
  ResourceStatusReason?: string;
  ClientRequestToken?: string;
  // Real events carry the operation that wrote them and, on some resource events, a detailed status (as a live
  // page of them read back); the review record's first event carries neither.
  OperationId?: string;
  DetailedStatus?: string;
};

/** An operation's id as CloudFormation shows it on each of its events: one per request token. */
const operationOf = (token: string) => {
  const h = createHash("sha256").update(token).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
export type FakeObject = {
  bytes: Uint8Array;
  checksum: string;
  version: string;
  modified?: Date;
  storageClass?: string;
  sse?: string;
};

const ACCOUNT = "111122223333";
export const ESTATE_ACCOUNT = ACCOUNT;
export const ESTATE_BUCKET = `wardensec-release-${ACCOUNT}-abcd2345`;

/** What AWS's change list for an update of the release store names, by the values it changes. */
function storeChanges(was: Record<string, string>, now: Record<string, string>): string[][] {
  const changed = (k: string) => (was[k] ?? "") !== (now[k] ?? "");
  const rows: string[][] = [];
  if (changed("NodeRoleArn")) {
    rows.push(["ChartRepository", "AWS::ECR::Repository"], ["ImageRepository", "AWS::ECR::Repository"]);
  }
  if (changed("Retiring")) {
    rows.push(["ChartRepository", "AWS::ECR::Repository"], ["ImageRepository", "AWS::ECR::Repository"]);
  }
  if (changed("BootstrapPrincipalArn")) {
    rows.push(["ReleaseBucketPolicy", "AWS::S3::BucketPolicy"]);
  }
  return rows;
}
/** The second the estate's tests run at (the base update's clock). */
export const ESTATE_NOW = 1_793_000_000_000;
const DEPLOY_ARN = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;

export function bootstrapEstate(
  o: {
    installId?: string;
    stacks?: Record<string, FakeStack>;
    objects?: Record<string, FakeObject>;
    journalClock?: () => number;
    /** What IAM's simulation answers for the caller passing Wardensec-Deploy to CloudFormation. */
    passRole?: "allowed" | "implicitDeny" | "explicitDeny";
    simulatePassRole?(input: Record<string, unknown>): unknown;
    contextKeys?: string[];
    beforeCreate?(input: Record<string, unknown>): void;
    gateOutputs?: Record<string, string>;
    lambdaQuota?: number;
    independentProvider?: true;
    invalidParameters?(stack: string, violations: readonly string[]): void;
    providerHosting?: "ecs" | "eks";
    lambdaQuotaUnread?(): boolean;
    // Account-wide roles another install holds while this Region has no wardensec-base.
    heldRoles?: readonly string[];
    heldPolicies?: readonly string[];
    beforeExecute?(stack: string, input: Record<string, unknown>): void;
    afterExecute?(stack: string, input: Record<string, unknown>): void;
    beforeEventRead?(target: string): void;
    sealRollsBack?: number;
    /** The release store's repositories hold images. */
    images?: boolean;
    /** What EKS holds for the administrator's Pod Identity associations, changed from what the sign-in stack made. */
    podIdentity?(made: PodIdentityRow[]): PodIdentityRow[];
    eksAudit?: boolean;
    eksAuditWire?: "full" | "arn-only" | "arn-and-stack";
    eksChangeSetRedactsValues?: boolean;
    /**
     * Stacks whose CREATE change set CloudFormation fails (by stack name, with its StatusReason): the stack stays an
     * empty REVIEW_IN_PROGRESS shell holding the failed change set, as AWS leaves it.
     */
    failChangeSets?: Record<string, string>;
    /**
     * A CREATE change set makes its stack an empty REVIEW_IN_PROGRESS shell holding it, under the role it names, until it
     * executes, as AWS does; another CREATE of the same name on that stack is AlreadyExistsException while it stays.
     */
    reviewShells?: true;
    /** A deleted review shell shows DELETE_IN_PROGRESS for this many reads, as CloudFormation does; or its delete fails. */
    slowDelete?: number | "fails";
    /** Authority buckets by name: position 0 written, or its read refused. Any other bucket does not exist. */
    authority?: Record<string, "present" | "denied">;
    /**
     * A sample release without the applier: DeploymentArtifacts stands from the gate's create on, where a shipped
     * release's applier (which every build carries) has already made it. Before the gate, it does not exist.
     */
    artifactsAtGate?: true;
  } = {},
) {
  const releaseBucket = o.installId ? `wardensec-release-${ACCOUNT}-${o.installId}` : ESTATE_BUCKET;
  const stacks = new Map<string, FakeStack>(Object.entries(o.stacks ?? {}));
  const objects = new Map<string, FakeObject>(Object.entries(o.objects ?? {}));
  const deploymentArtifacts = new Map<string, FakeObject>();
  /** Oldest first, per stack; DescribeStackEvents answers newest first, as CloudFormation does. */
  const events = new Map<string, FakeEvent[]>();
  const event = (stack: string, e: FakeEvent) => events.set(stack, [...(events.get(stack) ?? []), e]);
  let sealRollsBack = o.sealRollsBack ?? 0;
  const changeSets = new Map<
    string,
    {
      stack: string;
      stackId: string;
      name: string;
      clientToken?: string;
      description?: string;
      parameters: Record<string, string>;
      tags?: Record<string, string>;
      capabilities?: string[];
      role?: string;
      template: string;
      update?: boolean;
      failed?: string;
    }
  >();
  // The applier's create adds what its template makes without an archive version; its activation adds only what the
  // version turns on. Both are read from the template the change set carries, as CloudFormation would plan it.
  const applierRows = (cs: { template: string; parameters: Record<string, string>; name: string }) => {
    const scope = { account: ESTATE_ACCOUNT, region: "us-east-1", partition: "aws" };
    const bytes = Buffer.from(cs.template);
    const held = cs.name.startsWith("wd-applier-activate-")
      ? new Set(templateResources(bytes, { ...cs.parameters, ApplierZipVersion: "" }, scope).map((r) => r.logicalId))
      : new Set<string>();
    return templateResources(bytes, cs.parameters, scope)
      .filter((r) => !held.has(r.logicalId))
      .map((r) => ({
        Type: "Resource",
        ResourceChange: { Action: "Add", LogicalResourceId: r.logicalId, ResourceType: r.type, Scope: [], Details: [] },
      }));
  };
  let n = 0;
  const executed = new Set<string>();
  const appliedChangeSets = new Set<string>();
  const fetchTemplate = (url: string): string => {
    const u = new URL(url);
    const key = decodeURIComponent(u.pathname.slice(1));
    const version = u.searchParams.get("versionId");
    const deployment = stacks.get("wardensec-applier")?.outputs.DeploymentArtifactBucketName;
    const isProtected = deployment !== undefined && u.hostname.startsWith(`${deployment}.s3.`);
    const ob = (isProtected ? deploymentArtifacts : objects).get(key);
    if (
      (isProtected ? version === null : !u.hostname.startsWith(`${releaseBucket}.s3.`)) ||
      ob === undefined ||
      (version !== null && ob.version !== version)
    ) {
      throw new AwsCallError("cloudformation", "CreateChangeSet", "ValidationError", 400);
    }
    return Buffer.from(ob.bytes).toString("utf8");
  };
  const previousWindowVersions = new Set<string>();
  const fuseLocks = new Map<string, { bytes: Uint8Array; version: string; etag: string; modified: Date }>();
  let fuseLockSeq = 0;
  // DeploymentArtifacts is wardensec-applier's own bucket: until that stack is made, S3 answers NoSuchBucket for it, as
  // it does on a fresh account when A02 opens its first deploy window.
  const made = (name: string) => {
    const stack = stacks.get(name);
    return stack !== undefined && stack.status !== "REVIEW_IN_PROGRESS";
  };
  const applierMade = () => made("wardensec-applier") || (o.artifactsAtGate === true && made("wardensec-gate"));
  const isTemplatesBucket = (bucket: unknown) => {
    const install = stacks.get("wardensec-base")?.parameters.InstallId;
    return (
      typeof bucket === "string" &&
      (bucket === stacks.get("wardensec-applier")?.outputs.DeploymentArtifactBucketName ||
        (install !== undefined && bucket === `wardensec-templates-${ACCOUNT}-${homeRegion}-${install}`))
    );
  };
  const isFuseLockBucket = (bucket: unknown) => applierMade() && isTemplatesBucket(bucket);
  const templatesBucketAbsent = (bucket: unknown) => !applierMade() && isTemplatesBucket(bucket);
  const isFuseLockKey = (key: string) => key === "fuse-lock/eks.json" || key === "fuse-lock/ecs.json";
  const put = (input: Record<string, unknown>, asBootstrap: boolean) => {
    const key = String(input.Key);
    if (templatesBucketAbsent(input.Bucket)) throw new AwsCallError("s3", "PutObject", "NoSuchBucket", 404);
    if (isFuseLockKey(key) && isFuseLockBucket(input.Bucket)) {
      if (input.ExpectedBucketOwner !== ACCOUNT || !asBootstrap)
        throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
      const prior = fuseLocks.get(key);
      if (input.IfNoneMatch === "*") {
        if (prior !== undefined) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      } else if (typeof input.IfMatch === "string") {
        if (prior === undefined || input.IfMatch !== prior.etag)
          throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      } else {
        throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
      }
      const bytes = Buffer.from(input.Body as Uint8Array);
      const seq = ++fuseLockSeq;
      const version = `lock-${seq}`;
      const etag = `"lock-${seq}"`;
      fuseLocks.set(key, { bytes, version, etag, modified: new Date(o.journalClock?.() ?? Date.now()) });
      return { VersionId: version, ETag: etag };
    }
    const protectedBucket = stacks.get("wardensec-applier")?.outputs.DeploymentArtifactBucketName;
    const protectedWrite = protectedBucket !== undefined && input.Bucket === protectedBucket;
    if (
      input.ExpectedBucketOwner !== ACCOUNT ||
      (!protectedWrite && input.Bucket !== releaseBucket) ||
      (protectedWrite && (!asBootstrap || input.IfNoneMatch !== "*"))
    ) {
      throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
    }
    // The release store's bucket policy: the bootstrap puts the gate's two keys alone, and nothing once removed.
    const store = stacks.get("wardensec-release")?.parameters;
    if (key === "deploy-window.json" && !protectedWrite && stacks.has("wardensec-release")) {
      const prior = objects.get(key);
      if (prior ? input.IfMatch !== `"${prior.checksum}"` : input.IfNoneMatch !== "*")
        throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      const bytes = input.Body as Uint8Array;
      const checksum = createHash("sha256").update(bytes).digest("base64");
      const version = `journal-${checksum}`;
      if (prior) previousWindowVersions.add(prior.version);
      objects.set(key, {
        bytes,
        checksum,
        version,
        modified: new Date(o.journalClock?.() ?? Date.now()),
        sse: "AES256",
      });
      return { VersionId: version, ETag: `"${checksum}"` };
    }
    if (asBootstrap && !protectedWrite) {
      if (store === undefined) throw new AwsCallError("s3", "PutObject", "NoSuchBucket", 404);
      const keys = [`sha256/${store.GateZipSha256 ?? ""}`, `sha256/${store.GateTemplateSha256 ?? ""}`];
      if (store.BootstrapPrincipalArn === "" || !keys.includes(key)) {
        throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
      }
    }
    const destination = protectedWrite ? deploymentArtifacts : objects;
    if (destination.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
    const bytes = input.Body as Uint8Array;
    const checksum = createHash("sha256").update(bytes).digest("base64");
    if (checksum !== input.ChecksumSHA256) throw new AwsCallError("s3", "PutObject", "BadDigest", 400);
    const version = `v${destination.size + 1}`;
    destination.set(key, { bytes, checksum, version, sse: "AES256" });
    return { VersionId: version };
  };
  const head = (input: Record<string, unknown>) => {
    const protectedBucket = stacks.get("wardensec-applier")?.outputs.DeploymentArtifactBucketName;
    const source = protectedBucket !== undefined && input.Bucket === protectedBucket ? deploymentArtifacts : objects;
    const ob = source.get(String(input.Key));
    if (ob === undefined || (input.VersionId !== undefined && input.VersionId !== ob.version))
      throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
    return {
      ChecksumSHA256: ob.checksum,
      ContentLength: ob.bytes.length,
      VersionId: ob.version,
      ...(ob.storageClass === undefined ? {} : { StorageClass: ob.storageClass }),
      ...(ob.sse === undefined ? {} : { ServerSideEncryption: ob.sse }),
    };
  };
  const authority = new Map(Object.entries(o.authority ?? {}));
  let homeRegion = "us-east-1";
  const audit: Record<string, unknown>[] = [];
  const registryImages = new Set<string>();
  const stackUuids = new Map<string, string>();
  const deleted = new Map<string, NonNullable<ReturnType<typeof stacks.get>>>();
  const stackNameOf = (selector: unknown) => String(selector).split("/").at(1) ?? String(selector);
  const stackRegion = (name: string) =>
    name === "wardensec-hub-global" ? "us-east-1" : (memberAuditRegion(name) ?? homeRegion);
  const stackIdOf = (name: string) =>
    `arn:aws:cloudformation:${stackRegion(name)}:${ACCOUNT}:stack/${name}/${stackUuids.get(name) ?? "00000000-0000-0000-0000-000000000001"}`;
  const applierConcurrency = () => {
    const stack = stacks.get("wardensec-applier");
    const params = stack?.parameters;
    if (!params?.ApplierZipVersion || params.ApplierReserveConcurrency !== "yes") return 0;
    return stack?.template?.includes("FuseClockFunction:") ? 2 : 1;
  };
  const addAudit = (eventName: string, requestParameters: Record<string, unknown>, responseElements: unknown) => {
    if (o.eksAudit !== true) return;
    const redact = o.eksAuditWire === "arn-only" || o.eksAuditWire === "arn-and-stack";
    const req = { ...requestParameters };
    let response = responseElements;
    if (redact && eventName === "CreateChangeSet") {
      delete req.changeSetType;
      delete req.roleARN;
      delete req.clientToken;
      req.parameters = (req.parameters as { parameterKey: string }[]).map(({ parameterKey }) => ({ parameterKey }));
      response = { id: (responseElements as { id: string }).id };
    } else if (redact && eventName === "ExecuteChangeSet") {
      delete req.clientRequestToken;
      if (o.eksAuditWire === "arn-only") delete req.stackName;
    }
    audit.push({
      eventSource: "cloudformation.amazonaws.com",
      eventName,
      awsRegion: homeRegion,
      recipientAccountId: ACCOUNT,
      eventTime: new Date(ESTATE_NOW - 30_000).toISOString(),
      userIdentity: {
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/creator`,
        principalId: "fixture:creator",
        sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCOUNT}:role/Admin` } },
      },
      requestParameters: req,
      responseElements: response,
    });
  };
  let poolConfig: Record<string, unknown> = {
    DeletionProtection: "INACTIVE",
    AutoVerifiedAttributes: ["email"],
    MfaConfiguration: "ON",
    Policies: { PasswordPolicy: { MinimumLength: 16 }, SignInPolicy: { AllowedFirstAuthFactors: ["PASSWORD"] } },
  };
  const PUBLIC_ZONE_NS = ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"];
  let publicZoneTtl = 172800;
  let publicZoneServers = [...PUBLIC_ZONE_NS];
  const madeAssociations = (cluster: string): (PodIdentityRow & { logicalId: string })[] =>
    [
      [
        "ScannerPodIdentity",
        "ScannerAssociationArn",
        "wardensec",
        "wardensec-pod-scanner",
        "Wardensec-Hub-ReadOnly",
        "a-0123456789abcdef0",
      ],
      [
        "ConsolePodIdentity",
        "ConsoleAssociationArn",
        "wardensec-console",
        "wardensec-pod-console",
        "Wardensec-Console",
        "a-0123456789abcdef1",
      ],
    ].map(([logicalId, output, serviceAccount, podRole, role, id]) => ({
      logicalId: logicalId as string,
      output: output as string,
      clusterName: cluster,
      namespace: "wardensec",
      serviceAccount: serviceAccount as string,
      roleArn: `arn:aws:iam::${ACCOUNT}:role/${podRole}`,
      targetRoleArn: `arn:aws:iam::${ACCOUNT}:role/${role}`,
      associationId: id as string,
      associationArn: `arn:aws:eks:${homeRegion}:${ACCOUNT}:podidentityassociation/${cluster}/${id}`,
    }));
  const associations = (): PodIdentityRow[] => {
    const signIn = stacks.get("wardensec-base-sign-in");
    const made =
      signIn?.parameters.Hosting === "eks" && !["DELETE_COMPLETE", "ROLLBACK_COMPLETE"].includes(String(signIn.status))
        ? madeAssociations(signIn.parameters.ClusterName ?? "").map(({ logicalId: _, ...rest }) => rest)
        : [];
    return o.podIdentity?.(made) ?? made;
  };

  const aws = recordingAws({
    "lambda:GetAccountSettings": () => {
      if (o.lambdaQuotaUnread?.()) throw new TransportError("network", "Lambda quota read failed");
      return {
        AccountLimit: {
          ConcurrentExecutions: o.lambdaQuota ?? 10,
          UnreservedConcurrentExecutions: (o.lambdaQuota ?? 10) - applierConcurrency(),
        },
      };
    },
    "cognito-idp:DescribeUserPool": (input) => {
      const base = stacks.get("wardensec-base");
      if (!base || input.UserPoolId !== base.outputs.EdgeUserPoolId) throw new Error("unknown pool");
      return {
        UserPool: {
          ...poolConfig,
          Id: input.UserPoolId,
          Arn: base.outputs.EdgeUserPoolArn,
          Name: `wardensec-edge-${base.parameters.InstallId}`,
          UserPoolTags: { "wardensec:install": base.parameters.InstallId },
        },
      };
    },
    "cognito-idp:UpdateUserPool": (input) => {
      const { UserPoolId, PoolName, ...config } = input;
      if (UserPoolId !== stacks.get("wardensec-base")?.outputs.EdgeUserPoolId || !PoolName)
        throw new Error("unknown pool");
      poolConfig = config;
      return {};
    },
    "route53:ListResourceRecordSets": (input) => {
      const base = stacks.get("wardensec-base");
      const name = base?.parameters.PublicZoneName ?? "";
      if (!base || name === "" || input.HostedZoneId !== base.outputs.CreatedPublicZoneId) {
        throw new AwsCallError("route53", "ListResourceRecordSets", "NoSuchHostedZone", 404);
      }
      const fqdn = `${name.replace(/\.$/, "")}.`;
      return {
        ResourceRecordSets: [
          {
            Name: fqdn,
            Type: "NS",
            TTL: publicZoneTtl,
            ResourceRecords: publicZoneServers.map((Value) => ({ Value })),
          },
          {
            Name: fqdn,
            Type: "SOA",
            TTL: 900,
            ResourceRecords: [
              { Value: `${PUBLIC_ZONE_NS[0]}. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400` },
            ],
          },
        ],
        IsTruncated: false,
      };
    },
    "route53:GetChange": ({ Id }) => ({ ChangeInfo: { Id, Status: "INSYNC" } }),
    "route53:ChangeResourceRecordSets": (input) => {
      const base = stacks.get("wardensec-base");
      const name = base?.parameters.PublicZoneName ?? "";
      if (!base || name === "" || input.HostedZoneId !== base.outputs.CreatedPublicZoneId) {
        throw new AwsCallError("route53", "ChangeResourceRecordSets", "NoSuchHostedZone", 404);
      }
      const batch = input.ChangeBatch as
        | {
            Changes?: {
              Action?: string;
              ResourceRecordSet?: {
                Name?: string;
                Type?: string;
                TTL?: number;
                ResourceRecords?: { Value: string }[];
              };
            }[];
          }
        | undefined;
      let live: { ttl: number; servers: string[] } | undefined = { ttl: publicZoneTtl, servers: publicZoneServers };
      const invalid = () => new AwsCallError("route53", "ChangeResourceRecordSets", "InvalidChangeBatch", 400);
      for (const change of batch?.Changes ?? []) {
        const rr = change.ResourceRecordSet;
        if (
          rr?.Type !== "NS" ||
          rr.Name !== `${name.replace(/\.$/, "")}.` ||
          rr.TTL === undefined ||
          !rr.ResourceRecords
        )
          throw invalid();
        const servers = rr.ResourceRecords.map((r) => r.Value);
        if (change.Action === "DELETE") {
          if (live?.ttl !== rr.TTL || [...live.servers].sort().join(",") !== [...servers].sort().join(","))
            throw invalid();
          live = undefined;
        } else if (change.Action === "UPSERT" || (change.Action === "CREATE" && !live)) {
          live = { ttl: rr.TTL, servers };
        } else throw invalid();
      }
      if (!live) throw invalid();
      publicZoneTtl = live.ttl;
      publicZoneServers = live.servers;
      return { ChangeInfo: { Id: "/change/C1", Status: "INSYNC" } };
    },
    "s3:ListBuckets": () => ({
      Buckets: stacks.has("wardensec-release") ? [{ Name: releaseBucket, CreationDate: new Date(ESTATE_NOW) }] : [],
    }),
    "ecr:DescribeRepositories": (input) => {
      const repositoryName = (input.repositoryNames as string[])[0];
      return {
        repositories: [
          {
            repositoryName,
            registryId: ACCOUNT,
            repositoryArn: `arn:aws:ecr:${homeRegion}:${ACCOUNT}:repository/${repositoryName}`,
            createdAt: new Date(ESTATE_NOW),
          },
        ],
      };
    },
    "ecr:ListTagsForResource": () => ({
      tags: [{ Key: "wardensec:install", Value: stacks.get("wardensec-release")?.parameters.InstallId ?? "other" }],
    }),
    "s3:GetBucketTagging": () => ({
      TagSet: [{ Key: "wardensec:install", Value: stacks.get("wardensec-release")?.parameters.InstallId ?? "other" }],
    }),
    "s3:HeadBucket": (input) => {
      if (input.Bucket === releaseBucket && (stacks.has("wardensec-release") || objects.size > 0)) return {};
      throw new AwsCallError("s3", "HeadBucket", "NotFound", 404);
    },
    "cloudtrail:LookupEvents": (input) => {
      const name = (input.LookupAttributes as { AttributeValue: string }[])[0]?.AttributeValue;
      return { Events: audit.filter((e) => e.eventName === name).map((e) => ({ CloudTrailEvent: JSON.stringify(e) })) };
    },
    "cloudformation:ListStacks": () => ({
      StackSummaries: [...stacks, ...deleted].map(([name, row]) => ({
        StackName: name,
        StackId: stackIdOf(name),
        StackStatus: row.status,
        CreationTime: row.created ?? new Date(ESTATE_NOW - 30_000),
      })),
    }),
    "ecr:ListImages": (input) => ({
      imageIds:
        o.images === true
          ? [{ imageDigest: "fixture" }]
          : String(input.repositoryName).endsWith("/charts/wardensec")
            ? []
            : [...registryImages].map((imageDigest) => ({ imageDigest })),
    }),
    "logs:DescribeResourcePolicies": () => ({
      resourcePolicies:
        stacks.get("wardensec-boundaries")?.outputs.DeliveryPolicyName === "wardensec-log-delivery"
          ? [{ policyName: "wardensec-log-delivery", policyScope: "ACCOUNT" }]
          : [],
    }),
    "eks:DescribePodIdentityAssociation": (input) => {
      const a = associations().find(
        (x) => x.associationId === input.associationId && x.clusterName === input.clusterName,
      );
      if (!a) throw new AwsCallError("eks", "DescribePodIdentityAssociation", "ResourceNotFoundException", 404);
      const { output: _, ...association } = a;
      return { association };
    },
    "eks:ListPodIdentityAssociations": (input) => ({
      associations: associations().filter(
        (x) =>
          x.clusterName === input.clusterName &&
          x.namespace === input.namespace &&
          x.serviceAccount === input.serviceAccount,
      ),
    }),
    "cloudformation:DescribeStacks": (input) => {
      const name = stackNameOf(input.StackName);
      const exact = String(input.StackName).startsWith("arn:");
      if (exact && input.StackName !== stackIdOf(name))
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
      const s = exact ? (stacks.get(name) ?? deleted.get(name)) : stacks.get(name);
      if (s === undefined)
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      if (s.status === "DELETE_IN_PROGRESS") {
        if ((s.deleting ?? 0) <= 0) {
          stacks.delete(name);
          throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400);
        }
        s.deleting = (s.deleting ?? 0) - 1;
      }
      return {
        Stacks: [
          {
            StackId: stackIdOf(name),
            StackName: name,
            StackStatus: s.status,
            CreationTime: s.created ?? new Date(ESTATE_NOW - 60 * 60 * 1000),
            ...(s.changeSetId === undefined ? {} : { ChangeSetId: s.changeSetId }),
            ...(s.role === undefined ? {} : { RoleARN: s.role }),
            Parameters: Object.entries(s.parameters).map(([k, v]) => ({ ParameterKey: k, ParameterValue: v })),
            // The associations live in the stack's own Region, which a test may move the estate to.
            Outputs: Object.entries({
              ...s.outputs,
              ...(name === "wardensec-base-sign-in" &&
              s.parameters.Hosting === "eks" &&
              "ScannerAssociationArn" in s.outputs
                ? Object.fromEntries(
                    madeAssociations(s.parameters.ClusterName ?? "").map((a) => [a.output, a.associationArn]),
                  )
                : {}),
            }).map(([k, v]) => ({ OutputKey: k, OutputValue: v })),
            ...(s.tags === undefined ? {} : { Tags: Object.entries(s.tags).map(([Key, Value]) => ({ Key, Value })) }),
          },
        ],
      };
    },
    "cloudformation:ListStackResources": (input) => {
      const name = stackNameOf(input.StackName);
      const stack =
        input.StackName === stackIdOf(name)
          ? (stacks.get(name) ?? deleted.get(name))
          : stacks.get(String(input.StackName));
      if (stack === undefined) throw new AwsCallError("cloudformation", "ListStackResources", "ValidationError", 400);
      if (
        o.independentProvider &&
        name === "wardensec-ecs" &&
        stack.template &&
        stack.status !== "REVIEW_IN_PROGRESS"
      ) {
        return {
          StackResourceSummaries: providerRows(name, stack.parameters, o.providerHosting).map(
            ({ logicalId, type }) => ({
              LogicalResourceId: logicalId,
              ResourceType: type,
              ResourceStatus: stack.status,
            }),
          ),
        };
      }
      const podResources =
        name === "wardensec-base-sign-in" &&
        stack.parameters.Hosting === "eks" &&
        "ScannerAssociationArn" in stack.outputs
          ? Object.fromEntries(
              madeAssociations(stack.parameters.ClusterName ?? "").map((a) => [
                a.logicalId,
                { type: "AWS::EKS::PodIdentityAssociation", physical: a.associationArn, status: "CREATE_COMPLETE" },
              ]),
            )
          : {};
      return {
        StackResourceSummaries: Object.entries({ ...podResources, ...stack.resources }).map(
          ([LogicalResourceId, resource]) => ({
            LogicalResourceId,
            ResourceType: resource.type,
            PhysicalResourceId: resource.physical,
            ...(resource.status === undefined ? {} : { ResourceStatus: resource.status }),
          }),
        ),
      };
    },
    "cloudformation:DescribeStackResource": (input) => {
      const r = stacks.get(stackNameOf(input.StackName))?.resources?.[String(input.LogicalResourceId)];
      if (r === undefined) throw new AwsCallError("cloudformation", "DescribeStackResource", "ValidationError", 400);
      return {
        StackResourceDetail: {
          StackId: stackIdOf(stackNameOf(input.StackName)),
          LogicalResourceId: String(input.LogicalResourceId),
          ResourceType: r.type,
          PhysicalResourceId: r.physical,
        },
      };
    },
    "cloudformation:GetTemplate": (input) => {
      if (input.ChangeSetName !== undefined) {
        const cs = changeSets.get(String(input.ChangeSetName));
        if (cs === undefined) throw new AwsCallError("cloudformation", "GetTemplate", "ChangeSetNotFound", 404);
        return { TemplateBody: cs.template };
      }
      const name = stackNameOf(input.StackName);
      const s = stacks.get(name) ?? (String(input.StackName).startsWith("arn:") ? deleted.get(name) : undefined);
      if (s === undefined) throw new AwsCallError("cloudformation", "GetTemplate", "ValidationError", 400);
      return s.template === undefined ? {} : { TemplateBody: s.template };
    },
    "cloudformation:CreateChangeSet": (input) => {
      o.beforeCreate?.(input);
      n += 1;
      const stack = stackNameOf(input.StackName);
      // A name that is still being deleted is not free.
      if (stacks.get(stack)?.status === "DELETE_IN_PROGRESS") {
        throw new AwsCallError("cloudformation", "CreateChangeSet", "ValidationError", 400);
      }
      // An executed change set stays on its stack: its name cannot be used again there while the stack exists.
      if (stacks.has(stack) && executed.has(`${stack} ${String(input.ChangeSetName)}`)) {
        throw new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
      }
      const pending =
        input.ChangeSetType === "UPDATE" || o.independentProvider
          ? [...changeSets].find(([, proposal]) => proposal.stack === stack && proposal.name === input.ChangeSetName)
          : undefined;
      if (pending) {
        if (pending[1].clientToken !== undefined && pending[1].clientToken === input.ClientToken)
          return { Id: pending[0], StackId: pending[1].stackId };
        throw new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
      }
      const id =
        o.eksAudit === true
          ? `arn:aws:cloudformation:${stackRegion(stack)}:${ACCOUNT}:changeSet/${String(input.ChangeSetName)}/00000000-0000-0000-0000-${String(n).padStart(12, "0")}`
          : `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:changeSet/${String(input.ChangeSetName)}/${n}`;
      // An UPDATE on the previous template keeps each value named UsePreviousValue.
      const update = input.ChangeSetType === "UPDATE";
      const was = stacks.get(stack);
      if (update && was === undefined)
        throw new AwsCallError("cloudformation", "CreateChangeSet", "ValidationError", 400);
      const parameters: Record<string, string> = {};
      for (const p of input.Parameters as {
        ParameterKey: string;
        ParameterValue?: string;
        UsePreviousValue?: boolean;
      }[]) {
        parameters[p.ParameterKey] =
          p.UsePreviousValue === true ? (was?.parameters[p.ParameterKey] ?? "") : (p.ParameterValue ?? "");
      }
      const template =
        input.UsePreviousTemplate === true
          ? (was?.template ?? "")
          : input.TemplateURL !== undefined
            ? fetchTemplate(String(input.TemplateURL))
            : String(input.TemplateBody ?? "");
      if (o.invalidParameters && template !== "") {
        const violations: string[] = [];
        for (const [name, rule] of Object.entries(parseTemplate(template).Parameters ?? {})) {
          const value = parameters[name] ?? (rule.Default === undefined ? undefined : String(rule.Default));
          if (value === undefined) continue;
          const items =
            String(rule.Type).startsWith("List<") || rule.Type === "CommaDelimitedList"
              ? value.split(",").map((item) => item.trim())
              : [value];
          for (const item of items) {
            if (typeof rule.AllowedPattern === "string" && !new RegExp(`^(?:${rule.AllowedPattern})$`).test(item))
              violations.push(`Parameter '${name}' must match pattern ${rule.AllowedPattern}`);
            if (
              Array.isArray(rule.AllowedValues) &&
              !rule.AllowedValues.some((allowed: unknown) => String(allowed) === item)
            )
              violations.push(`Parameter '${name}' must be one of ${rule.AllowedValues.join(", ")}`);
            for (const [bound, actual] of [
              ["MinLength", item.length],
              ["MaxLength", item.length],
              ["MinValue", Number(item)],
              ["MaxValue", Number(item)],
            ] as const) {
              if (
                rule[bound] !== undefined &&
                (Number.isNaN(actual) ||
                  (bound.startsWith("Min") ? actual < Number(rule[bound]) : actual > Number(rule[bound])))
              )
                violations.push(`Parameter '${name}' violates ${bound} ${String(rule[bound])}`);
            }
          }
        }
        if (violations.length > 0) {
          o.invalidParameters(stack, violations);
          throw new AwsCallError(
            "cloudformation",
            "CreateChangeSet",
            "ValidationError",
            400,
            undefined,
            null,
            null,
            undefined,
            violations.join(". "),
          );
        }
      }
      const failed = update ? undefined : o.failChangeSets?.[stack];
      if (
        !update &&
        o.reviewShells &&
        stacks.get(stack)?.status === "REVIEW_IN_PROGRESS" &&
        [...changeSets.values()].some((c) => c.stack === stack && c.name === input.ChangeSetName)
      )
        throw new AwsCallError("cloudformation", "CreateChangeSet", "AlreadyExistsException", 400);
      if (!update && o.reviewShells && failed === undefined && (stacks.get(stack) ?? null) === null) {
        stacks.set(stack, {
          status: "REVIEW_IN_PROGRESS",
          changeSetId: id,
          parameters: {},
          outputs: {},
          ...(input.RoleARN === undefined ? {} : { role: String(input.RoleARN) }),
        });
      }
      if (failed !== undefined || (!update && o.independentProvider)) {
        stacks.set(stack, {
          status: "REVIEW_IN_PROGRESS",
          changeSetId: id,
          parameters: {},
          outputs: {},
          ...(input.RoleARN === undefined ? {} : { role: String(input.RoleARN) }),
          ...(Array.isArray(input.Tags)
            ? {
                tags: Object.fromEntries(
                  (input.Tags as { Key: string; Value: string }[]).map(({ Key, Value }) => [Key, Value]),
                ),
              }
            : {}),
        });
      }
      changeSets.set(id, {
        stack,
        stackId: stackIdOf(stack),
        ...(typeof input.Description === "string" ? { description: input.Description } : {}),
        name: String(input.ChangeSetName),
        ...(typeof input.ClientToken === "string" ? { clientToken: input.ClientToken } : {}),
        ...(Array.isArray(input.Capabilities) ? { capabilities: (input.Capabilities as string[]).map(String) } : {}),
        parameters,
        ...(Array.isArray(input.Tags)
          ? {
              tags: Object.fromEntries(
                (input.Tags as { Key: string; Value: string }[]).map(({ Key, Value }) => [Key, Value]),
              ),
            }
          : {}),
        ...(failed === undefined ? {} : { failed }),
        ...(update ? { update: true } : {}),
        template,
        ...(input.RoleARN === undefined ? {} : { role: String(input.RoleARN) }),
      });
      addAudit(
        "CreateChangeSet",
        {
          stackName: stack,
          changeSetName: input.ChangeSetName,
          changeSetType: input.ChangeSetType,
          clientToken: input.ClientToken,
          description: input.Description,
          roleARN: input.RoleARN,
          parameters: Object.entries(parameters).map(([parameterKey, parameterValue]) => ({
            parameterKey,
            parameterValue,
          })),
        },
        { id, stackId: stackIdOf(stack) },
      );
      return { Id: id, StackId: stackIdOf(stack) };
    },
    "cloudformation:DescribeChangeSet": (input) => {
      // By exact ARN, a StackName beside it must be that change set's own stack.
      if (input.StackName !== undefined && String(input.ChangeSetName).startsWith("arn:")) {
        const held = changeSets.get(String(input.ChangeSetName));
        if (held !== undefined && held.stackId !== input.StackName && held.stack !== input.StackName)
          throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
      }
      if (input.StackName !== undefined && !String(input.ChangeSetName).startsWith("arn:")) {
        // By stack and name: the change set this run made, or one a review shell kept from an earlier run.
        const name = String(input.ChangeSetName);
        if (name.startsWith("wd-applier-activate-")) {
          const pending = [...changeSets].find(
            ([id, c]) => c.stackId === input.StackName && c.name === name && !appliedChangeSets.has(id),
          );
          if (!pending) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
          return { ChangeSetId: pending[0] };
        }
        const made = [...changeSets.values()].find(
          (c) => (c.stack === input.StackName || c.stackId === input.StackName) && c.name === name,
        );
        const kept = stacks.get(String(input.StackName))?.staleChangeSet;
        if (made === undefined && kept?.name !== name) {
          throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
        }
        const madeId = [...changeSets].find(([, c]) => c === made)?.[0];
        if (o.reviewShells && made !== undefined && madeId !== undefined && made.failed === undefined)
          return {
            Status: "CREATE_COMPLETE",
            ExecutionStatus: appliedChangeSets.has(madeId) ? "EXECUTE_COMPLETE" : "AVAILABLE",
            ChangeSetName: name,
            ChangeSetId: madeId,
            StackId: made.stackId,
            StackName: made.stack,
          };
        return {
          Status: "FAILED",
          ExecutionStatus: made === undefined ? (kept?.executionStatus ?? "UNAVAILABLE") : "UNAVAILABLE",
          ChangeSetName: name,
          ...(made === undefined || madeId === undefined ? {} : { ChangeSetId: madeId, StackId: made.stackId }),
        };
      }
      const cs = changeSets.get(String(input.ChangeSetName));
      if (!cs && String(input.ChangeSetName).startsWith("arn:")) {
        throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
      }
      if (cs?.failed !== undefined) {
        return { Status: "FAILED", StatusReason: cs.failed, ExecutionStatus: "UNAVAILABLE", ChangeSetName: cs.name };
      }
      if (
        o.independentProvider &&
        cs?.stack === "wardensec-hub" &&
        input.NextToken !== undefined &&
        input.NextToken !== "fixture-hub-page-2"
      )
        throw new AwsCallError("cloudformation", "DescribeChangeSet", "InvalidNextToken", 400);
      const provider =
        o.independentProvider && cs?.update !== true && cs?.template !== undefined && cs.stack !== "wardensec-applier"
          ? capturedCreateRows(cs.stack, providerRows(cs.stack, cs.parameters, o.providerHosting))
          : undefined;
      const hubPaged = cs?.stack === "wardensec-hub" && provider !== undefined && provider.length > 100;
      const rows = hubPaged
        ? provider.slice(input.NextToken === undefined ? 0 : 100, input.NextToken === undefined ? 100 : undefined)
        : provider;
      return {
        Status: "CREATE_COMPLETE",
        ExecutionStatus: appliedChangeSets.has(String(input.ChangeSetName)) ? "EXECUTE_COMPLETE" : "AVAILABLE",
        ChangeSetName: cs?.name,
        ...(hubPaged && input.NextToken === undefined ? { NextToken: "fixture-hub-page-2" } : {}),
        ...(cs === undefined
          ? {}
          : {
              ChangeSetId: String(input.ChangeSetName),
              StackId: cs.stackId,
              StackName: cs.stack,
              ...(cs.description === undefined ? {} : { Description: cs.description }),
              ...(cs.capabilities === undefined ? {} : { Capabilities: cs.capabilities }),
              ...(cs.tags === undefined
                ? {}
                : { Tags: Object.entries(cs.tags).map(([Key, Value]) => ({ Key, Value })) }),
              NotificationARNs: [],
              IncludeNestedStacks: false,
              // Some retained change sets return their original values independently of redacted CloudTrail.
              ...(cs.name.startsWith("wd-retiring-") ||
              cs.name.startsWith("wd-applier-create-") ||
              cs.stack === "wardensec-applier" ||
              (o.eksAudit === true && !o.eksChangeSetRedactsValues)
                ? {
                    Parameters: Object.entries(cs.parameters).map(([ParameterKey, ParameterValue]) => ({
                      ParameterKey,
                      ParameterValue,
                    })),
                  }
                : {}),
            }),
        // An update on the previous template modifies, for the release store, the policies that read the values it
        // changes; for the deploy role's policies, the documents that name the node role; for the base, its roles.
        Changes:
          rows ??
          (o.independentProvider && cs?.name.startsWith("wd-applier-create-")
            ? capturedChanges("applier-create")
            : o.independentProvider && cs?.name.startsWith("wd-applier-activate-")
              ? capturedChanges("applier-activate")
              : o.independentProvider &&
                  cs?.name.startsWith("wd-bootstrap-seal-") &&
                  cs.parameters.BootstrapPrincipalArn === ""
                ? capturedChanges("release-seal")
                : cs?.name.startsWith("wd-applier-create-") ||
                    (cs?.update === true && cs.name.startsWith("wd-applier-activate-"))
                  ? applierRows(cs)
                  : cs?.update === true && cs.stack === "wardensec-applier"
                    ? [
                        {
                          Type: "Resource",
                          ResourceChange: {
                            LogicalResourceId: "ApplierFunction",
                            ResourceType: "AWS::Lambda::Function",
                            Details: [],
                            Action: "Modify",
                            Scope: ["Properties"],
                            Replacement: "False",
                          },
                        },
                      ]
                    : cs?.update === true && cs.stack === "wardensec-gate"
                      ? o.independentProvider && o.providerHosting === "ecs" && cs.name.includes("wardensec-a06c-")
                        ? (cs.tags === undefined ? gatePreview : taggedGatePreview).Changes
                        : [
                            ["GateFunction", "AWS::Lambda::Function", "False"],
                            ["GateVersion", "AWS::Lambda::Version", "True"],
                            ["GateAlias", "AWS::Lambda::Alias", "False"],
                          ].map(([id, type, replacement]) => ({
                            Type: "Resource",
                            ResourceChange: {
                              Action: "Modify",
                              Scope: ["Properties"],
                              PhysicalResourceId: `fixture-${id}`,
                              ...(replacement === "True"
                                ? {
                                    PolicyAction: "ReplaceAndDelete",
                                    Details: [
                                      {
                                        ChangeSource: "DirectModification",
                                        Evaluation: "Static",
                                        Target: {
                                          Attribute: "Properties",
                                          Name: "Description",
                                          RequiresRecreation: "Always",
                                        },
                                      },
                                    ],
                                  }
                                : { Details: [] }),
                              LogicalResourceId: id,
                              ResourceType: type,
                              Replacement: replacement,
                            },
                          }))
                      : cs?.update === true
                        ? (cs.stack === "wardensec-base-deploy"
                            ? [["DeployPolicy1", "AWS::IAM::ManagedPolicy"]]
                            : cs.stack === "wardensec-release"
                              ? storeChanges(stacks.get(cs.stack)?.parameters ?? {}, cs.parameters)
                              : [["InstallerRole", "AWS::IAM::Role"]]
                          ).map(([id, type]) => ({
                            Type: "Resource",
                            ResourceChange: {
                              Action: "Modify",
                              Scope: ["Properties"],
                              Details: [],
                              LogicalResourceId: id,
                              ResourceType: type,
                              Replacement: "False",
                            },
                          }))
                        : o.independentProvider && cs?.stack === "wardensec-ecs" && cs.parameters.Workload !== "on"
                          ? NETWORK_CREATE.Changes
                          : cs?.template === undefined
                            ? []
                            : (o.independentProvider
                                ? providerRows(cs.stack, cs.parameters, o.providerHosting)
                                : templateResources(Buffer.from(cs.template), cs.parameters, {
                                    account: ESTATE_ACCOUNT,
                                    region: "us-east-1",
                                    partition: "aws",
                                  })
                              ).map((r) => ({
                                Type: "Resource",
                                ResourceChange: {
                                  Action: "Add",
                                  LogicalResourceId: r.logicalId,
                                  ResourceType: r.type,
                                  Scope: [],
                                  Details: [],
                                },
                              }))),
      };
    },
    "cloudformation:ListChangeSets": (input) => ({
      Summaries: [...changeSets]
        .filter(([, change]) => change.stackId === input.StackName)
        .map(([id, change]) => ({
          StackId: change.stackId,
          ChangeSetId: id,
          ExecutionStatus: appliedChangeSets.has(id) ? "EXECUTE_COMPLETE" : "AVAILABLE",
        })),
    }),
    "cloudformation:DeleteChangeSet": (input) => {
      const id = String(input.ChangeSetName);
      const held = changeSets.get(id);
      if (!held || input.StackName !== held.stackId || appliedChangeSets.has(id))
        throw new AwsCallError("cloudformation", "DeleteChangeSet", "ChangeSetNotFound", 404);
      changeSets.delete(id);
      return {};
    },
    "cloudformation:ExecuteChangeSet": (input) => {
      const id = String(input.ChangeSetName);
      const cs = changeSets.get(id);
      if (cs === undefined) throw new AwsCallError("cloudformation", "ExecuteChangeSet", "ChangeSetNotFound", 404);
      o.beforeExecute?.(cs.stack, input);
      executed.add(`${cs.stack} ${cs.name}`);
      appliedChangeSets.add(id);
      const outputs: Record<string, string> =
        cs.stack === "wardensec-release-foundation"
          ? {
              // The fresh release foundation's own bucket, by the install it admits (protocol 3).
              ReleaseBucketName: `wardensec-release-${ACCOUNT}-${cs.parameters.InstallId ?? ""}`,
              DeployWindowProtocol: "3",
            }
          : cs.stack === "wardensec-base"
            ? {
                InstallId: cs.parameters.InstallId ?? "",
                ImageRepositoryUri: `${ACCOUNT}.dkr.ecr.${homeRegion}.amazonaws.com/wardensec/${cs.parameters.InstallId}/wardensec`,
                ReleaseBucketName: releaseBucket,
                ...(cs.parameters.Hosting === "ecs" ? { OwnVpcId: "vpc-0123456789abcdef0" } : {}),
                DefendProduct: cs.parameters.DefendProduct ?? "watch",
                EdgeUserPoolId: `${homeRegion}_Example123`,
                EdgeUserPoolArn: `arn:aws:cognito-idp:${homeRegion}:${ACCOUNT}:userpool/${homeRegion}_Example123`,
                EdgeClientId: "abc123456def",
                EdgeDomain: `wardensec-edge-${cs.parameters.InstallId}`,
                ...(cs.parameters.SbomSourceAccount
                  ? {
                      SbomSourceAccount: cs.parameters.SbomSourceAccount,
                      SbomKeyArn: `arn:aws:kms:${homeRegion}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000003`,
                    }
                  : {}),
                SecretsKeyArn: `arn:aws:kms:${homeRegion}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000004`,
                LedgerKeyArn: `arn:aws:kms:${homeRegion}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
                DeployWindowProtocol: "1",
                DeployRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
                InstallerRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Installer`,
                ...(cs.parameters.PublicZoneName
                  ? {
                      PublicZoneName: cs.parameters.PublicZoneName,
                      CreatedPublicZoneId: "Z0ESTATEPUBLICZONE1",
                      ApprovedPublicZoneId: "Z0ESTATEPUBLICZONE1",
                      PublicZoneNameServers: PUBLIC_ZONE_NS.join(","),
                    }
                  : {}),
              }
            : cs.stack === "wardensec-base-sign-in"
              ? {
                  EdgeWebAclArn: `arn:aws:wafv2:${homeRegion}:${ACCOUNT}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000002`,
                  LogsKeyArn: `arn:aws:kms:${homeRegion}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000006`,
                  ...(cs.parameters.OperatorRoles === "create"
                    ? { AuditorRoleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-auditor` }
                    : {}),
                  ...(cs.parameters.Hosting === "eks"
                    ? Object.fromEntries(
                        madeAssociations(cs.parameters.ClusterName ?? "").map((a) => [a.output, a.associationArn]),
                      )
                    : {}),
                }
              : cs.stack === "wardensec-boundaries"
                ? {
                    EdgeWebAclArn: cs.parameters.EdgeWebAclArn ?? "",
                    ...(cs.parameters.DefendProduct === "defend"
                      ? {
                          ConfirmKeyArn: `arn:aws:kms:${homeRegion}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000005`,
                        }
                      : {}),
                  }
                : cs.stack === "wardensec-release"
                  ? { ReleaseBucketName: releaseBucket, DeployWindowProtocol: "1" }
                  : cs.stack === "wardensec-applier"
                    ? {
                        DeploymentArtifactBucketName: `wardensec-templates-${ACCOUNT}-${homeRegion}-${cs.parameters.InstallId}`,
                      }
                    : cs.stack === "wardensec-base-deploy"
                      ? {}
                      : {
                          DeployWindowProtocol: "1",
                          GateFunctionArn: `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-gate`,
                          ...o.gateOutputs,
                        };
      const was = stacks.get(cs.stack);
      const role = cs.role ?? was?.role;
      const token =
        input.ClientRequestToken === undefined ? {} : { ClientRequestToken: String(input.ClientRequestToken) };
      // The seal: emptying BootstrapPrincipalArn rewrites the bucket policy that named the bootstrap.
      const seal =
        cs.update === true &&
        cs.stack === "wardensec-release" &&
        cs.parameters.BootstrapPrincipalArn === "" &&
        was?.parameters.BootstrapPrincipalArn !== "";
      if (seal && was !== undefined && (role !== DEPLOY_ARN || sealRollsBack > 0)) {
        const asCaller = role !== DEPLOY_ARN;
        if (!asCaller) sealRollsBack -= 1;
        event(cs.stack, {
          LogicalResourceId: cs.stack,
          ResourceType: "AWS::CloudFormation::Stack",
          ResourceStatus: "UPDATE_IN_PROGRESS",
          ...token,
        });
        event(cs.stack, {
          LogicalResourceId: "ReleaseBucketPolicy",
          ResourceType: "AWS::S3::BucketPolicy",
          ResourceStatus: "UPDATE_FAILED",
          ResourceStatusReason: asCaller
            ? "User is not authorized to perform: s3:PutBucketPolicy with an explicit deny in a resource-based policy"
            : "Rate exceeded",
          ...token,
        });
        stacks.set(cs.stack, {
          ...was,
          status: asCaller ? "UPDATE_ROLLBACK_FAILED" : "UPDATE_ROLLBACK_COMPLETE",
          changeSetId: id,
          ...(role === undefined ? {} : { role }),
        });
        return {};
      }
      stacks.set(cs.stack, {
        status: cs.update === true ? "UPDATE_COMPLETE" : "CREATE_COMPLETE",
        changeSetId: id,
        parameters: cs.parameters,
        outputs: cs.update === true ? (was?.outputs ?? outputs) : outputs,
        template: cs.template,
        ...(cs.tags === undefined && was?.tags === undefined ? {} : { tags: { ...was?.tags, ...cs.tags } }),
        ...(cs.stack === "wardensec-release"
          ? {
              resources: {
                ReleaseBucket: { type: "AWS::S3::Bucket", physical: releaseBucket },
                ImageRepository: {
                  type: "AWS::ECR::Repository",
                  physical: `wardensec/${cs.parameters.InstallId}/wardensec`,
                },
                ChartRepository: {
                  type: "AWS::ECR::Repository",
                  physical: `wardensec/${cs.parameters.InstallId}/charts/wardensec`,
                },
              },
            }
          : {}),
        ...(role === undefined ? {} : { role }),
      });
      if (o.eksAudit === true) {
        addAudit(
          "ExecuteChangeSet",
          { stackName: input.StackName, changeSetName: id, clientRequestToken: input.ClientRequestToken },
          null,
        );
        event(cs.stack, {
          LogicalResourceId: cs.stack,
          ResourceType: "AWS::CloudFormation::Stack",
          ResourceStatus: cs.update === true ? "UPDATE_COMPLETE" : "CREATE_COMPLETE",
          ...token,
        });
      }
      o.afterExecute?.(cs.stack, input);
      return {};
    },
    "cloudformation:DeleteStack": (input) => {
      const name = stackNameOf(input.StackName);
      // The release store's repositories hold images and are not emptied on delete until it is retiring; its bucket
      // holds objects until they are deleted.
      const s = stacks.get(name);
      const full =
        name === "wardensec-release" &&
        s !== undefined &&
        (((o.images === true || registryImages.size > 0) && s.parameters.Retiring !== "yes") ||
          (s.parameters.DeployRoleSuffix !== "V2" && objects.size > 0));
      if (full && s !== undefined) {
        event(name, {
          LogicalResourceId: objects.size > 0 ? "ReleaseBucket" : "ImageRepository",
          ResourceType: objects.size > 0 ? "AWS::S3::Bucket" : "AWS::ECR::Repository",
          ResourceStatus: "DELETE_FAILED",
          ResourceStatusReason:
            objects.size > 0 ? "The bucket you tried to delete is not empty" : "RepositoryNotEmptyException",
          ...(input.ClientRequestToken === undefined ? {} : { ClientRequestToken: String(input.ClientRequestToken) }),
        });
        stacks.set(name, { ...s, status: "DELETE_FAILED" });
        return {};
      }
      if (s !== undefined && s.status === "REVIEW_IN_PROGRESS" && o.slowDelete !== undefined) {
        stacks.set(
          name,
          o.slowDelete === "fails"
            ? { ...s, status: "DELETE_FAILED" }
            : { ...s, status: "DELETE_IN_PROGRESS", deleting: o.slowDelete },
        );
        return {};
      }
      if (s !== undefined && String(input.StackName).startsWith("arn:")) {
        deleted.set(name, { ...s, status: "DELETE_COMPLETE" });
        event(name, {
          LogicalResourceId: name,
          ResourceType: "AWS::CloudFormation::Stack",
          ResourceStatus: "DELETE_COMPLETE",
          ResourceStatusReason: "",
          ClientRequestToken: String(input.ClientRequestToken ?? ""),
        });
      }
      if (name === "wardensec-release") registryImages.clear();
      stacks.delete(name);
      for (const k of [...executed]) if (k.startsWith(`${name} `)) executed.delete(k);
      return {};
    },
    "cloudformation:DescribeStackEvents": (input) => {
      o.beforeEventRead?.(String(input.StackName));
      const name = stackNameOf(input.StackName);
      if (!stacks.has(name) && (!String(input.StackName).startsWith("arn:") || !deleted.has(name)))
        throw new AwsCallError("cloudformation", "DescribeStackEvents", "ValidationError", 400);
      return {
        StackEvents: [...(events.get(name) ?? [])].reverse().map((e) => ({
          StackId: stackIdOf(name),
          StackName: name,
          ...(e.ResourceType === "AWS::CloudFormation::Stack" ? { PhysicalResourceId: stackIdOf(name) } : {}),
          ...(e.ClientRequestToken === undefined ? {} : { OperationId: operationOf(e.ClientRequestToken) }),
          ...e,
        })),
      };
    },
    "cloudformation:ContinueUpdateRollback": (input) => {
      const name = stackNameOf(input.StackName);
      const s = stacks.get(name);
      if (s === undefined || s.status !== "UPDATE_ROLLBACK_FAILED") {
        throw new AwsCallError("cloudformation", "ContinueUpdateRollback", "ValidationError", 400);
      }
      const role = input.RoleARN === undefined ? s.role : String(input.RoleARN);
      // As the caller the rollback's PutBucketPolicy is refused again; as Wardensec-Deploy it is admitted.
      if (role !== DEPLOY_ARN) return {};
      stacks.set(name, { ...s, status: "UPDATE_ROLLBACK_COMPLETE", role });
      return {};
    },
    "iam:SimulatePrincipalPolicy": (input) =>
      o.simulatePassRole?.(input) ?? {
        EvaluationResults: [
          { EvalActionName: "iam:PassRole", EvalResourceName: DEPLOY_ARN, EvalDecision: o.passRole ?? "allowed" },
        ],
      },
    "iam:GetContextKeysForPrincipalPolicy": () => ({ ContextKeyNames: o.contextKeys ?? [] }),
    "iam:ListPolicies": () => ({
      Policies: (o.heldPolicies ?? []).map((PolicyName) => ({ PolicyName })),
      IsTruncated: false,
    }),
    "iam:GetRole": (input) => {
      const name = String(input.RoleName);
      const base = stacks.get("wardensec-base");
      if ((base === undefined || base.status === "REVIEW_IN_PROGRESS") && !(o.heldRoles ?? []).includes(name))
        throw new AwsCallError("iam", "GetRole", "NoSuchEntity", 404);
      // The fuse clock's role is wardensec-applier's own resource. Real @aws-sdk/client-iam throws NoSuchEntityException.
      if (name === "Wardensec-Applier-Fuse" && !applierMade() && !(o.heldRoles ?? []).includes(name))
        throw new AwsCallError("iam", "GetRole", "NoSuchEntityException", 404);
      return { Role: { RoleName: name, Arn: `arn:aws:iam::${ACCOUNT}:role/${name}` } };
    },
    "s3:PutObject": (input) => put(input, true),
    "s3:HeadObject": head,
    "s3:GetObject": (input) => {
      if (input.ExpectedBucketOwner !== ACCOUNT) throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
      const bucket = String(input.Bucket);
      const key = String(input.Key);
      if (templatesBucketAbsent(bucket)) throw new AwsCallError("s3", "GetObject", "NoSuchBucket", 404);
      if (isFuseLockKey(key) && isFuseLockBucket(bucket)) {
        const hit = fuseLocks.get(key);
        if (hit === undefined) throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
        return {
          VersionId: hit.version,
          LastModified: hit.modified,
          ETag: hit.etag,
          ContentLength: hit.bytes.length,
          Body: { transformToByteArray: () => Promise.resolve(hit.bytes) },
        };
      }
      if (bucket !== releaseBucket) {
        const held = authority.get(bucket);
        if (held === undefined) throw new AwsCallError("s3", "GetObject", "NoSuchBucket", 404);
        if (held === "denied") throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
        if (input.Key !== "r/000000000000.json") throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
        return { Body: { transformToByteArray: async () => new TextEncoder().encode("{}") } };
      }
      const ob = objects.get(String(input.Key));
      if (ob === undefined) throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
      return {
        VersionId: ob.version,
        LastModified: ob.modified,
        ETag: `"${ob.checksum}"`,
        ContentLength: ob.bytes.length,
        Body: { transformToByteArray: async () => ob.bytes },
      };
    },
    "s3:ListObjectsV2": (input) => {
      if (input.Bucket !== releaseBucket || input.ExpectedBucketOwner !== ACCOUNT) {
        throw new AwsCallError("s3", "ListObjectsV2", "AccessDenied", 403);
      }
      const prefix = String(input.Prefix ?? "");
      return { Contents: [...objects.keys()].filter((k) => k.startsWith(prefix)).map((Key) => ({ Key })) };
    },
    "s3:GetBucketVersioning": () => ({ Status: "Enabled" }),
    "s3:GetObjectLockConfiguration": () => {
      throw new AwsCallError("s3", "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError", 404);
    },
    "s3:ListObjectVersions": (input) => {
      if (input.Bucket !== releaseBucket || input.ExpectedBucketOwner !== ACCOUNT) {
        throw new AwsCallError("s3", "ListObjectVersions", "AccessDenied", 403);
      }
      return {
        Versions: [
          ...[...objects].map(([Key, ob]) => ({ Key, VersionId: ob.version })),
          ...[...previousWindowVersions].map((VersionId) => ({ Key: "deploy-window.json", VersionId })),
        ],
        IsTruncated: false,
      };
    },
    "s3:DeleteObjects": (input) => {
      const Deleted = (input.Delete as { Objects: { Key: string; VersionId: string }[] }).Objects;
      for (const ob of Deleted) {
        if (objects.get(ob.Key)?.version === ob.VersionId) objects.delete(ob.Key);
        if (ob.Key === "deploy-window.json") previousWindowVersions.delete(ob.VersionId);
      }
      return { Deleted };
    },
    "cloudformation:UpdateTerminationProtection": (i) => ({ StackId: stackIdOf(stackNameOf(i.StackName)) }),
  });
  const installer = recordingAws({ "s3:PutObject": (input) => put(input, false), "s3:HeadObject": head });
  return {
    aws,
    installer,
    stacks,
    objects,
    deploymentArtifacts,
    deploymentStore: { put: (input: Record<string, unknown>) => put(input, true), head },
    changeSets,
    events,
    authority,
    audit,
    registryImages,
    stackUuids,
    stackIdOf,
    applierConcurrency,
    publicZoneTtl: () => publicZoneTtl,
    setPublicZoneTtl: (ttl: number) => {
      publicZoneTtl = ttl;
    },
    setPublicZoneServers: (servers: string[]) => {
      publicZoneServers = [...servers];
    },
    home: (region: string) => {
      homeRegion = region;
    },
  };
}
