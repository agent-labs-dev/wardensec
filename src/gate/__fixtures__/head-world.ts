import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { paramsJson } from "../../../tools/param-class.js";
import { packChart } from "../../../tools/release/chart-pack.js";
import { pinEdgeTemplate, pinGateTemplate } from "../../../tools/release/tree.js";
import { deploymentRetired } from "../../applier/approval.js";
import { runFuseClock } from "../../applier/fuse-clock.js";
import { derivedBytes } from "../../authority/__fixtures__/trust-release.js";
import { fold } from "../../authority/kernel/fold.js";
import { setupCommitment } from "../../authority/kernel/genesis.js";
import { A17_READBACK_TAG } from "../../authority/kernel/genesiscarry.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError, type HttpRequest, type HttpResponse, headerObject } from "../../awslite/http.js";
import { cloudFormationClient as evidenceCloudFormation } from "../../awslite/svc/cloudformation.js";
import { signedScopeBody } from "../../install/approval-scopes.js";
import { STACK_NAMES } from "../../install/contract.js";
import {
  DEPLOY_POLICY_NAMES,
  FUSE_POLICY_NAMES,
  FUSE_TEMPLATE_DEADLINE_S,
  fuseDocumentText,
} from "../../install/deploy-window.js";
import { deploymentCodeLocation } from "../../install/deployment-intent.js";
import { gateArchiveStore } from "../../install/gate-archive.js";
import { carriesInInstallSnapshot } from "../../install/params-snapshot.js";
import { sampleManifest } from "../../release/__fixtures__/release.js";
import { canonTemplate, parseTemplateStrict } from "../../release/canon.js";
import { isTemplate } from "../../release/files.js";
import { INDEX_NAMESPACE } from "../../release/index.js";
import { CATALOGUE_FIELDS, INLINE_TEMPLATE_MAX, manifestText } from "../../release/manifest.js";
import { releaseText } from "../../release/text.js";
import { Bucket as S3Bucket, type Stored, s3Error } from "../../testing/__fixtures__/awslite-bucket.js";
import { REQUEST_ID, SERVER_DATE } from "../../testing/__fixtures__/awslite-fake.js";
import { type Key, keeperId, Ledger, newKey, type Placed, SETUP_CODE } from "../../testing/authority-ledger.js";
import { defendTestLicense, testLicense } from "../../testing/license-keys.js";
import { GATE_STACK_NAMES, type GateStack } from "../api.js";
import { administratorSignInConfiguration, signedSignInConfiguration } from "../cognito-settings.js";
import { EvidenceEstate } from "./evidence-estate.js";
import { A, B, indexText, Bucket as StockBucket, stock } from "./stocked.js";

// Test-only: one install's AWS as the gate head's production composition (src/gate/head-wiring.ts) reaches it, over a
// recording awslite transport. The release bucket and the authority bucket are versioned fake S3 buckets; IAM answers
// the hub role's commitment tags; CloudFormation holds the live stacks and runs the change sets the gate creates;
// Cognito, Secrets Manager and Account answer the door, the people key, the push step's secret and the enabled
// regions. The release is signed under the committed test root and carries the repository's own templates and their
// params.json, so the gate plans the real templates. Nothing here is built into the product.

export const ACCOUNT = "111122223333";
export const CLUSTER_VERSION = "1.33";
export const INSTALL = "abcd2345";
export const REGION = process.env.WD_TRANSITION_HOME_REGION === "us-east-1" ? "us-east-1" : "eu-west-1";
export const RELEASE_BUCKET = `wardensec-release-${ACCOUNT}-${INSTALL}`;
export const POOL = `${REGION}_AbCdEf123`;
export const PEOPLE_KEY = "07".repeat(32);
/** the hub's signed-code bucket, where A17's signing jobs write the signed verifier and fence-writer zips. */
export const SIGNED_BUCKET = `wardensec-signed-${ACCOUNT}-${INSTALL}`;
export const RUNTIME_ARN = `arn:aws:lambda:${REGION}::runtime:${"9".repeat(64)}`;
const ROOT = join(import.meta.dirname, "..", "..", "..");
const sha = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

export const ENV = {
  GENESIS_HASH: "",
  RELEASE_BUCKET,
  AUTHORITY_BUCKET: `wardensec-authority-${ACCOUNT}-${INSTALL}-g01`,
  CLUSTER_ARN: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod-eks`,
  INSTALL_ID: INSTALL,
  HOME_REGION: REGION,
  OWNER_EMAIL: "owner@example.com",
  AWS_REGION: REGION,
  AWS_ACCESS_KEY_ID: "WDSTEXAMPLEEXAMPLE01",
  AWS_SECRET_ACCESS_KEY: "secretsecretsecretsecretsecretsecretsecr",
  AWS_SESSION_TOKEN: "sessiontokensessiontoken",
} as const;

export const CONTEXT = {
  functionName: "wardensec-gate",
  invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate:live`,
  getRemainingTimeInMillis: () => 890_000,
};

const TEMPLATES = Object.fromEntries(
  [
    "hub",
    "gate",
    "edge",
    "address",
    "org",
    "base",
    "cluster",
    "hub-global",
    "member-defend",
    "ecs",
    "defend",
    "defend-cluster",
  ]
    .filter((n) => {
      try {
        readFileSync(join(ROOT, "infra", "cloudformation", `wardensec-${n}.yaml`));
        return true;
      } catch {
        return false;
      }
    })
    .map((n) => {
      const name = `wardensec-${n}.yaml`;
      const bytes = readFileSync(join(ROOT, "infra", "cloudformation", name));
      return [name, new Uint8Array(n === "edge" ? pinEdgeTemplate(bytes) : bytes)];
    }),
) as Record<string, Uint8Array>;

const PARSED_TEMPLATES = Object.fromEntries(
  Object.entries(TEMPLATES).map(([file, bytes]) => [file, parseTemplateStrict(bytes)]),
);
const LEGACY_TEMPLATES = Object.fromEntries(
  Object.entries(TEMPLATES).filter(([name]) => name !== "wardensec-ecs.yaml"),
);
const DEFAULT_PARAMS = new Uint8Array(
  paramsJson(Object.entries(LEGACY_TEMPLATES).map(([name, bytes]) => ({ name, bytes }))),
);
const CANON_HASHES = new Map(Object.values(TEMPLATES).map((bytes) => [bytes, sha(canonTemplate(bytes))]));

/** the repository's chart, packed as the release packs it, so an adoption renders the real templates. */
const CHART = packChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)), 1_700_000_000);

/** A release of the repository's templates, their params.json and its chart, signed under the test root's keys. */
/** `gateTemplateSuffix`: text appended to the gate template, a template-only change that keeps the gate zip. */
export function headRelease(
  o: {
    seq?: number;
    release?: string;
    salt?: string;
    gateTemplateSuffix?: string;
    chart?: Uint8Array;
    ecs?: boolean;
    minLauncher?: number;
    gateZip?: Uint8Array;
    legacyGateArchive?: boolean;
    files?: Readonly<Record<string, Uint8Array>>;
    image?: ReturnType<typeof sampleManifest>["image"];
    schema?: ReturnType<typeof sampleManifest>["schema"];
  } = {},
) {
  const m = sampleManifest({ seq: o.seq ?? 15, ...(o.salt === undefined ? {} : { salt: o.salt }) });
  if (o.release !== undefined) m.release = o.release;
  if (o.minLauncher !== undefined) m.min_launcher = o.minLauncher;
  if (o.schema !== undefined) m.schema = o.schema;
  const templates: Record<string, Uint8Array> = { ...(o.ecs ? TEMPLATES : LEGACY_TEMPLATES) };
  const gate = templates["wardensec-gate.yaml"];
  if (o.gateTemplateSuffix !== undefined && gate !== undefined) {
    templates["wardensec-gate.yaml"] = new Uint8Array(Buffer.concat([gate, Buffer.from(o.gateTemplateSuffix)]));
  }
  if (o.gateZip !== undefined && gate !== undefined && o.legacyGateArchive !== true) {
    templates["wardensec-gate.yaml"] = pinGateTemplate(gate, sha(o.gateZip));
  }
  const params =
    o.gateTemplateSuffix === undefined && o.gateZip === undefined && !o.ecs
      ? DEFAULT_PARAMS
      : new Uint8Array(paramsJson(Object.entries(templates).map(([name, bytes]) => ({ name, bytes }))));
  const chartFile = `warden-${m.chart.version}.tgz`;
  const contents = new Map<string, Uint8Array>([
    ...Object.entries(templates),
    ["params.json", params],
    [chartFile, o.chart ?? new Uint8Array(CHART.tgz)],
    ...Object.entries(o.files ?? {}),
  ]);
  if (o.gateZip !== undefined) contents.set("wardensec-gate.zip", o.gateZip);
  for (const [name, bytes] of contents) {
    const f = m.files[name];
    if (f === undefined) continue;
    m.files[name] = {
      ...f,
      sha256: sha(bytes),
      bytes: bytes.length,
      ...(isTemplate(name) ? { canon_sha256: CANON_HASHES.get(bytes) ?? sha(canonTemplate(bytes)) } : {}),
      // A template larger than the inline cap is delivered from the release bucket (the gate's own copy).
      ...(isTemplate(name) && bytes.length > INLINE_TEMPLATE_MAX ? { delivery: ["bucket" as const] } : {}),
    };
  }
  if (o.image !== undefined) m.image = o.image;
  m.chart = { ...m.chart, tgz_sha256: sha(contents.get(chartFile) as Uint8Array) };
  for (const [field, file] of Object.entries(CATALOGUE_FIELDS)) {
    (m as unknown as Record<string, string>)[field] = (m.files[file] as { sha256: string }).sha256;
  }
  const json = Buffer.from(JSON.stringify(m));
  const text = Buffer.from(releaseText(manifestText(m)), "latin1");
  return { m, json, text, sha: sha(text), contents };
}

/** A template's parameters and their defaults. */
export function templateParams(stack: GateStack): Map<string, string | null> {
  const t = PARSED_TEMPLATES[`${GATE_STACK_NAMES[stack]}.yaml`] as {
    Parameters: Record<string, { Default?: unknown }>;
  };
  return new Map(
    Object.entries(t.Parameters).map(([k, v]) => [k, v.Default === undefined ? null : String(v.Default)] as const),
  );
}

/** One resource the template declares, by logical id and type (a change set's change must name a declared one). */
function declaredResource(stackName: string): { id: string; type: string } {
  // One Defend cluster stack per cluster, each of the one template.
  const file = stackName.startsWith("wardensec-defend-cluster-") ? "wardensec-defend-cluster" : stackName;
  const t = PARSED_TEMPLATES[`${file}.yaml`] as {
    Resources: Record<string, { Type: string }>;
  };
  const [id, r] =
    Object.entries(t.Resources).find(([, r]) => r.Type === "AWS::Logs::LogGroup") ??
    (Object.entries(t.Resources)[0] as [string, { Type: string }]);
  return { id, type: r.Type };
}

// Live values for parameters with no default, shaped as their templates take them.
const NO_DEFAULT: Readonly<Record<string, string>> = {
  InstallId: INSTALL,
  ClusterName: "prod-eks",
  TrailLogGroupName: "aws-cloudtrail-logs",
  ClusterAuditLogGroup: "/aws/eks/prod-eks/cluster",
  DeployRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`,
  InstallerRoleArn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Installer`,
  OidcProviderArn: `arn:aws:iam::${ACCOUNT}:oidc-provider/oidc.eks.${REGION}.amazonaws.com/id/ABCDEF0123456789`,
  OidcIssuerHost: `oidc.eks.${REGION}.amazonaws.com/id/ABCDEF0123456789`,
  VpcId: "vpc-0123456789abcdef0",
  EndpointSubnetIds: "subnet-0123456789abcdef0,subnet-0123456789abcdef1",
  // No S3 gateway endpoint of the hub's own: the gate judges a named table on every hub plan, against this world's VPC.
  RouteTableIds: "",
  EndpointIngressCidr: "10.0.0.0/16",
  NatEgressCidrs: "203.0.113.10/32",
  WardensecSourceAddressPrefix: "10.0.0.0/16",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  PrivateSubnetIds: "subnet-0123456789abcdef0,subnet-0123456789abcdef1",
  S3PrefixListId: "pl-6da54004",
  GateZipKey: "stock",
  GateZipVersion: "v0001",
  GateZipSha256: "6".repeat(64),
  ReleaseBucket: RELEASE_BUCKET,
  ManagementAccount: "false",
  LedgerKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000001`,
  SecretsKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000002`,
  LogsKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000003`,
  EdgeWebAclArn: `arn:aws:wafv2:${REGION}:${ACCOUNT}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000005`,
  ZoneName: "wd.example.test",
  ZoneId: "ZFIXTURE",
  WhereDnsLives: "route53-here",
  ConsoleHostname: "console.wd.example.test",
  SigningHostname: "sign.wd.example.test",
  InternetGatewayId: "igw-0123456789abcdef0",
  CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`,
  SignedCodeBucket: SIGNED_BUCKET,
  SignerCodeSha256: Buffer.from(sha("signed archive fixture"), "hex").toString("base64"),
  FirstOperatorEmail: ENV.OWNER_EMAIL,
};

/** A stack's starting live values: the template's defaults, else the values above. */
export function startingValues(stack: GateStack, over: Readonly<Record<string, string>> = {}): Record<string, string> {
  const out: Record<string, string> = {};
  // Setup sets the genesis commitment on the hub at A06: the hash of the setup code the founder holds. It sets the owner
  // address on the hub and the gate too, never empty: genesis refuses an empty one (param_owner_required).
  const set: Record<string, string> = {
    GenesisCommitment: setupCommitment(SETUP_CODE) as string,
    OwnerEmail: ENV.OWNER_EMAIL,
    ...(stack === "edge"
      ? {
          EdgeUserPoolId: POOL,
          EdgeUserPoolArn: `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${POOL}`,
          EdgeClientId: "1example23456789abcdefghij",
          EdgeDomain: `wardensec-edge-${INSTALL}`,
        }
      : {}),
  };
  for (const [name, d] of templateParams(stack)) out[name] = over[name] ?? set[name] ?? d ?? NO_DEFAULT[name] ?? "";
  return out;
}

interface ChangeSet {
  readonly requestedRole?: string;
  arn: string;
  name: string;
  stack: string;
  stackId: string;
  status?: string;
  params: Record<string, string>;
  tags?: { Key: string; Value: string }[];
  capabilities: string[];
  description: string;
  template: string;
  executed: boolean;
  /** A CREATE change set: its change is an Add. */
  create?: boolean;
}

interface LiveStack {
  id: string;
  template?: string;
  processedTemplate?: string;
  status: string;
  params: Record<string, string>;
  outputs: Record<string, string>;
  /** When CloudFormation created it (DescribeStacks CreationTime). */
  created?: string;
  /** The region it lives in. */
  region?: string;
  /** When CloudFormation last updated it (DescribeStacks LastUpdatedTime). */
  updated?: string;
  /** The ClientRequestToken of its last operation, which its newest event carries (DescribeStackEvents). */
  token?: string;
  role?: string;
  changeSetId?: string;
  tags?: Record<string, string>;
  reviewOperations?: { id: string; token: string; at: string }[];
  resources?: { id: string; type: string; physical?: string; status: string }[];
  /**
   * The stack's own events, newest first, as DescribeStackEvents lists them (ResourceType AWS::CloudFormation::Stack).
   * The resources' events sit between the operation's late events and its creation events: the list is cut at its
   * first (newest) CREATE_IN_PROGRESS or REVIEW_IN_PROGRESS, which and what follows are the oldest.
   */
  events?: { status: string; reason?: string; token?: string }[];
  /** DescribeStacks reads left before a delete in progress settles (see HeadWorld.deleteTakes). */
  deleting?: number;
}

export interface KeptBucket {
  tags: Record<string, string> | null;
  versions: number;
}
/** A user pool a rolled-back create kept (DeletionPolicy Retain), as DescribeUserPool and ListUsers answer for it. */
export interface KeptPool {
  tags: Record<string, string>;
  protection: "ACTIVE" | "INACTIVE";
  users: { name: string; status: string }[];
  /** When the pool was made (ms). */
  created: number;
  /** DescribeUserPool's EstimatedNumberOfUsers; absent when the pool does not say. */
  estimated?: number;
}
/** What UpdateUserPool needs re-sent for a pool the edge template made (live, Run 23): its e-mail verification. */
const POOL_VERIFIES = {
  AutoVerifiedAttributes: ["email"],
  UserAttributeUpdateSettings: { AttributesRequireVerificationBeforeUpdate: ["email"] },
};
export interface KeptKey {
  state: string;
  created: string;
  tags: Record<string, string>;
  grants: number;
  deletionDays?: number;
}

const xmlEscape = (s: string) =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function answer(status: number, body: string, contentType: string): HttpResponse {
  return {
    status,
    headers: headerObject(["Date", SERVER_DATE, "x-amzn-RequestId", REQUEST_ID, "content-type", contentType]),
    body: Buffer.from(body, "utf8"),
  };
}
const cfnXml = (op: string, result: string) =>
  answer(
    200,
    `<${op}Response xmlns="http://cloudformation.amazonaws.com/doc/2010-05-15/"><${op}Result>${result}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`,
    "text/xml",
  );
const queryError = (status: number, code: string, message = "chosen by someone else") =>
  answer(
    status,
    `<ErrorResponse><Error><Type>Sender</Type><Code>${code}</Code><Message>${message}</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
    "text/xml",
  );
const json = (body: unknown, status = 200) => answer(status, JSON.stringify(body), "application/x-amz-json-1.1");
const jsonError = (status: number, code: string) =>
  answer(status, JSON.stringify({ __type: code, message: "chosen by someone else" }), "application/x-amz-json-1.1");

/** The members of a query list, `Name.member.N.Field`. */
function queryList(form: URLSearchParams, name: string, fields: readonly string[]): Record<string, string>[] {
  const out: Record<string, string>[] = [];
  for (let n = 1; ; n++) {
    const one: Record<string, string> = {};
    let any = false;
    for (const f of fields) {
      const v = form.get(`${name}.member.${n}.${f}`);
      if (v !== null) {
        one[f] = v;
        any = true;
      }
    }
    if (!any) return out;
    out.push(one);
  }
}
function queryStrings(form: URLSearchParams, name: string): string[] {
  const out: string[] = [];
  for (let n = 1; form.get(`${name}.member.${n}`) !== null; n++) out.push(form.get(`${name}.member.${n}`) as string);
  return out;
}

/** The install's AWS. */
export class HeadWorld {
  loseOriginalCreateResponse = false;
  raceOriginalCreate = false;
  /** How DescribeEvents answers: as modelled, refused, or with an event the first-CREATE reader cannot attribute. */
  operationHistory: "read" | "refused" | "unattributed" = "read";
  loseCreateChangeSetResponse = false;
  reviewCreatedAt = "2026-09-02T10:00:00Z";
  readonly release = new S3Bucket(RELEASE_BUCKET, REGION);
  readonly deployment = new S3Bucket(
    deploymentCodeLocation({ account: ACCOUNT, installId: INSTALL, storeRegion: REGION, sha256: "" }).bucket,
    REGION,
  );
  readonly authority = new S3Bucket(ENV.AUTHORITY_BUCKET, REGION);
  readonly signed = new S3Bucket(SIGNED_BUCKET, REGION);
  /** the resident cluster's control plane and its VPC, as EKS and EC2 answer them. */
  vpc = {
    vpcId: "vpc-0123456789abcdef0",
    subnets: { "subnet-0aaaaaaaaaaaaaaa1": "10.0.1.0/24", "subnet-0aaaaaaaaaaaaaaa2": "10.0.2.0/24" } as Record<
      string,
      string
    >,
    tables: [
      { id: "rtb-0aaaaaaaaaaaaaaa1", subnets: ["subnet-0aaaaaaaaaaaaaaa1"], main: false },
      { id: "rtb-0aaaaaaaaaaaaaaa9", subnets: [] as string[], main: true },
    ],
    nats: ["203.0.113.10"],
    routes: [{ destination: "10.0.0.0/16", local: true }] as { destination: string; local: boolean }[],
  };
  /**
   * the interfaces EC2 answers for the gate's network pins (the control plane's two, the STS endpoint's one), the
   * hub's interface endpoint, and the region's S3 prefix list.
   */
  readonly enis = [
    {
      id: "eni-0c0000000000000a1",
      ip: "10.0.1.10",
      d: "Amazon EKS prod-eks",
      t: "interface",
      sub: "subnet-0aaaaaaaaaaaaaaa1",
    },
    {
      id: "eni-0c0000000000000a2",
      ip: "10.0.2.10",
      d: "Amazon EKS prod-eks",
      t: "interface",
      sub: "subnet-0aaaaaaaaaaaaaaa2",
    },
    {
      id: "eni-0e0000000000000b1",
      ip: "10.0.1.20",
      d: "VPC Endpoint Interface vpce-0123456789abcdef1",
      t: "vpc_endpoint",
      sub: "subnet-0aaaaaaaaaaaaaaa1",
    },
  ];
  readonly vpces = [
    { id: "vpce-0123456789abcdef1", service: `com.amazonaws.${REGION}.sts`, enis: ["eni-0e0000000000000b1"] },
  ];
  /** the S3 gateway endpoints of the VPC and the route tables each routes; DescribeVpcEndpoints of the VPC lists them. */
  readonly gateways: { id: string; tables: string[] }[] = [];
  /** the physical id of each stack resource DescribeStackResources answers, by `<stack name>/<logical id>`. */
  readonly stackResources = new Map<string, string>();
  /** Optional paged ListStackResources overrides by stack name. */
  readonly listedStackResources = new Map<
    string,
    readonly {
      readonly items?: readonly {
        readonly logical: string;
        readonly physical?: string | null;
        readonly type: string;
        readonly status?: string;
      }[];
      readonly next?: string | null;
      readonly error?: { readonly status: number; readonly code: string };
    }[]
  >();
  readonly s3PrefixList = { id: "pl-6da54004", cidrs: ["3.5.64.0/21", "52.218.0.0/17"] };
  /** other Lambda functions of the gate the head invokes (the hands), by name; an absent one is not found. */
  readonly functions = new Map<string, (payload: unknown) => Promise<unknown>>();
  liveGate: { template: string; digest: string; version: string } | null = null;
  /** The confirm topic's subscriptions (SNS), by endpoint. */
  readonly subscriptions: { protocol: string; endpoint: string; agent?: string; confirmed?: boolean }[] = [];
  /** The hub's pager topic's subscriptions. */
  readonly pagerSubscriptions: { protocol: string; endpoint: string; agent?: string; confirmed?: boolean }[] = [];
  /** While true, a Publish to the pager topic is refused, as a throttled or denied provider answer is. */
  pagerPublishRefused = false;
  /** SNS refuses every Subscribe while set. */
  subscribeFails = false;
  /** the `wardensec:a17-readback` tag A17 writes on the hub's read-only role; null until written. */
  a17Readback: string | null = null;
  /** The hub role's genesis-commitment tag: the commitment of the world's setup code unless a suite moves it. */
  commitmentTag: string = setupCommitment(SETUP_CODE) as string;
  /** The account's IAM roles and users by unique id, as ListRoles and ListUsers answer. */
  readonly roles: { name: string; id: string; path?: string }[] = [];
  readonly stacks = new Map<string, LiveStack>();
  readonly keptBuckets = new Map<string, KeptBucket>();
  readonly signInWrites: { operation: string; input: Record<string, unknown> }[] = [];
  signInSettings?: { pool: Record<string, unknown>; client: Record<string, unknown>; mfa: Record<string, unknown> };
  readonly keptKeys = new Map<string, KeptKey>();
  readonly keptPools = new Map<string, KeptPool>();
  /** The calls the kept user pools were sent, in order (`<operation> <pool id>`). */
  readonly poolCalls: string[] = [];
  readonly keptAliases = new Map<string, string>();
  readonly keptLogGroups = new Map<string, { streams: number }>();
  readonly deletedStacks: { name: string; role: string; token: string }[] = [];
  /** Calls AWS refuses with AccessDenied: `DeleteStack`, `DeleteBucket` or `DeleteUserPool`. */
  readonly refusedCalls = new Set<string>();
  /**
   * When set, DeleteStack leaves the stack DELETE_IN_PROGRESS for `reads` DescribeStacks, then it is gone
   * (`complete`), DELETE_FAILED (`failed`) or still in progress (`never`).
   */
  deleteTakes: { reads: number; ends: "complete" | "failed" | "never" } | undefined;
  readonly changeSets = new Map<string, ChangeSet>();
  readonly executed: ChangeSet[] = [];
  /** The change sets DeleteChangeSet took, in order. */
  readonly deleted: ChangeSet[] = [];
  readonly users = new Map<string, { address: string; status: string }>();
  readonly secrets = new Map<string, string>([[`wardensec/${INSTALL}/people-key`, PEOPLE_KEY]]);
  readonly requests: HttpRequest[] = [];
  /** role/Wardensec-Deploy's tags and attached policies, the deploy window's state. */
  readonly deployTags = new Map<string, string>();
  readonly deployAttached = new Set<string>();
  /**
   * The window fuse policies' versions by ARN, as the base-deploy stacks create them: each hosting's template
   * document (a deadline in the past) at v1, newest last and the default.
   */
  readonly fuseVersions = new Map<string, { versions: { id: string; text: string }[]; next: number }>(
    Object.values(FUSE_POLICY_NAMES).map((name) => [
      `arn:aws:iam::${ACCOUNT}:policy/${name}`,
      { versions: [{ id: "v1", text: fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S) }], next: 2 },
    ]),
  );
  /** Each stack's stack policy body, by stack name. */
  readonly stackPolicies = new Map<string, string>();
  /** The stacks a ContinueUpdateRollback was asked for, and the status each then reads. */
  readonly continued: string[] = [];
  rollbackTo = "UPDATE_ROLLBACK_COMPLETE";
  /** The stacks whose create fails and rolls back. */
  readonly failCreate = new Set<string>();
  /** When set, an executed change set leaves its stack in progress until settleStack names it. */
  inProgressOnExecute = false;
  private updates = 0;
  /** what eks:DescribeCluster answers for the gate's own cluster; null while it has no endpoint yet. */
  eksLive: { endpoint: string; caData: string } | null = {
    endpoint: `https://ABCDEF0123456789.gr7.${REGION}.eks.amazonaws.com`,
    caData: Buffer.from("-----BEGIN CERTIFICATE-----\nMIIBfakeCA==\n-----END CERTIFICATE-----\n").toString("base64"),
  };
  /** The outputs a stack shows once a CREATE change set of it has executed, by stack name. */
  readonly outputsOnCreate = new Map<string, Record<string, string>>();
  /** the resource changes a stack's change sets report, by stack name; absent, one Add or Modify as before. */
  readonly changesOf = new Map<
    string,
    {
      action: string;
      id: string;
      type: string;
      replacement: string;
      property?: string;
      before?: string;
      after?: string;
    }[]
  >();
  /** fix: the resource changes a change set reports by its template's sha-256, ahead of `changesOf`. */
  readonly changesOfTemplate = new Map<
    string,
    {
      action: string;
      id: string;
      type: string;
      replacement: string;
      property?: string;
      before?: string;
      after?: string;
    }[]
  >();
  regions = ["eu-west-1", "eu-central-1", "us-east-1", "us-west-2"];
  readonly rel: ReturnType<typeof headRelease>;
  readonly L: Ledger;
  readonly k: Key;
  private n = 0;
  /** The index chain a first plan hands the gate. */
  readonly indexChain: string[];

  constructor(release: ReturnType<typeof headRelease> | string = headRelease()) {
    this.release.put(
      "deploy-window.json",
      JSON.stringify({
        protocol: 1,
        revision: "fed542a0-b874-47fa-a0f7-8d0f154ff40e",
        frozen: null,
        pending: null,
        lastWrite: 0,
        emptyAt: null,
      }),
    );

    this.evidence.connect();
    this.rel = typeof release === "string" ? headRelease({ release }) : release;
    this.L = new Ledger(ACCOUNT, INSTALL);
    this.k = newKey(keeperId(1));
    // The release bucket, stocked as setup stocks it, and one index.
    const stocked = new StockBucket();
    for (const bytes of this.rel.contents.values()) stocked.content(bytes);
    const index = indexText({ serial: 1, releases: [this.rel as never] });
    this.indexChain = stock(stocked, this.rel as never, [index]);
    for (const [key, bytes] of stocked.objects) this.putBytes(this.release, key, Buffer.from(bytes));
    this.stockGateArchive(this.rel);
  }

  private stockGateArchive(release: ReturnType<typeof headRelease>): void {
    const body = release.contents.get("wardensec-gate.yaml");
    const zip = release.contents.get("wardensec-gate.zip");
    if (body && zip && gateArchiveStore(parseTemplateStrict(body)) === "deployment") {
      const key = `code/${sha(zip)}`;
      if (!this.deployment.latest(key)) this.putBytes(this.deployment, key, Buffer.from(zip));
    }
  }

  gateCodeVersion(release: ReturnType<typeof headRelease>): string | undefined {
    const digest = release.m.files["wardensec-gate.zip"]?.sha256;
    const body = release.contents.get("wardensec-gate.yaml");
    return body && gateArchiveStore(parseTemplateStrict(body)) === "deployment"
      ? this.deployment.latest(`code/${digest}`)?.versionId
      : this.release.latest(`sha256/${digest}`)?.versionId;
  }

  /**
   * a later release of the same templates and chart (another image), stocked beside the first under a second index
   * that lists both, as setup stocks an upgrade.
   */
  addRelease(o: {
    predecessor?: ReturnType<typeof headRelease>;
    seq: number;
    release: string;
    salt: string;
    gateTemplateSuffix?: string;
    minLauncher?: number;
    chart?: Uint8Array;
    ecs?: boolean;
    gateZip?: Uint8Array;
    legacyGateArchive?: boolean;
    files?: Readonly<Record<string, Uint8Array>>;
    image?: ReturnType<typeof sampleManifest>["image"];
    schema?: ReturnType<typeof sampleManifest>["schema"];
  }): ReturnType<typeof headRelease> {
    const r = headRelease(o);
    const stocked = new StockBucket();
    for (const bytes of r.contents.values()) stocked.content(bytes);
    const first = indexText({ serial: 1, releases: [this.rel as never] });
    const second = indexText({
      serial: 2,
      prev: sha(first),
      releases: [this.rel as never, (o.predecessor ?? r) as never],
    });
    const chain = [first, second];
    if (o.predecessor)
      chain.push(
        indexText({ serial: 3, prev: sha(second), releases: [this.rel as never, o.predecessor as never, r as never] }),
      );
    stock(stocked, r as never, chain);
    for (const [key, bytes] of stocked.objects) {
      if (this.release.latest(key) === undefined) this.putBytes(this.release, key, Buffer.from(bytes));
    }
    this.stockGateArchive(r);
    return r;
  }

  /**
   * Offers the index after the one `addRelease` stocked with the newest of `releases` (the base release first), as a
   * refresh does: signed, listing the same releases, and revoking, withdrawing or outdating some of them.
   */
  offerIndex(
    releases: readonly ReturnType<typeof headRelease>[],
    over: Pick<Parameters<typeof indexText>[0], "revokes" | "withdraws" | "minimum">,
  ): void {
    const listed = releases as never[];
    let prev: string | undefined;
    for (let serial = 1; serial <= listed.length; serial++)
      prev = sha(indexText({ serial, ...(prev ? { prev } : {}), releases: listed.slice(0, serial) }));
    const serial = listed.length + 1;
    const bytes = indexText({ serial, ...(prev ? { prev } : {}), releases: listed, ...over });
    const stocked = new StockBucket();
    const lines = [
      `json sha256:${stocked.content((releases[0] as ReturnType<typeof headRelease>).json)}`,
      `index ${serial} sha256:${stocked.content(bytes)}`,
      ...[A, B].map(
        (k) => `sig index.txt ${k.kid} sha256:${stocked.content(k.sign(bytes, INDEX_NAMESPACE, { counter: serial }))}`,
      ),
    ];
    const manifest = Buffer.from(`${lines.sort().join("\n")}\n`);
    stocked.objects.set(`stock/index/${sha(manifest)}.txt`, manifest);
    for (const [key, body] of stocked.objects)
      if (this.release.latest(key) === undefined) this.putBytes(this.release, key, Buffer.from(body));
  }

  /** The fixture's adoption signs a derivation the release bucket actually holds. */
  putAdoptionDerivation(release: ReturnType<typeof headRelease>): string {
    const { m } = release;
    const base = JSON.parse(Buffer.from(derivedBytes(release.sha)).toString("utf8"));
    const bytes = Buffer.from(
      JSON.stringify({
        ...base,
        declared: {
          capabilities_sha256: m.capabilities_sha256 ?? sha("c"),
          capabilities_defend_sha256: m.capabilities_defend_sha256 ?? sha("d"),
          detection_sha256: m.detection_sha256 ?? sha("e"),
        },
      }),
    );
    const key = `gate/derived/${release.sha}.json`;
    if (this.release.latest(key) === undefined) this.putBytes(this.release, key, bytes);
    return sha(bytes);
  }

  /** Writes bytes as one new version, exactly. */
  putBytes(bucket: S3Bucket, key: string, body: Buffer, lm = "2026-10-01T00:00:01.000Z"): void {
    const s: Stored = {
      kind: "version",
      key,
      versionId: `v${String(bucket.objects.length + 1).padStart(4, "0")}.x_y-z`,
      body,
      checksum: createHash("sha256").update(body).digest("base64"),
      lastModified: lm,
    };
    bucket.objects.push(s);
  }

  /** Genesis: the founder, a licence, the release, and the snapshot of every stack that exists. */
  /** `policy`: the policy changes genesis carries (genesiscarry.ts), such as a first generation's narrowed scope. */
  genesis(
    o: {
      license?: boolean;
      defend?: boolean;
      /** Include signed EKS hub facts. Defaults to true for a Defend installation. */
      hub?: boolean;
      over?: Record<string, Json>;
      policy?: readonly Json[];
      /** The snapshot as the console signs it, from the one read off the live stacks (guards against a stale render). */
      snapshot?: (params: Json[]) => Json[];
    } = {},
  ): Placed {
    let params: Json[] = [];
    for (const [name, s] of this.stacks) {
      const stack = Object.entries(STACK_NAMES).find(([, n]) => n === name)?.[0];
      if (stack === undefined) continue;
      for (const [p, v] of Object.entries(s.params).sort(([a], [b]) => (a < b ? -1 : 1))) {
        if (carriesInInstallSnapshot(stack, p)) params.push({ stack, name: p, value_sha256: sha(v), shown: v });
      }
    }
    params.sort((a, b) => {
      const x = a as { stack: string; name: string };
      const y = b as { stack: string; name: string };
      return x.stack < y.stack ? -1 : x.stack > y.stack ? 1 : x.name < y.name ? -1 : x.name > y.name ? 1 : 0;
    });
    if (o.snapshot !== undefined) params = o.snapshot(params);
    const placed = this.L.genesis([this.k], undefined, {
      install: {
        signing_rp_id: "sign.wd.example.test",
        signing_origin: "https://sign.wd.example.test",
        console_origin: "https://console.wd.example.test",
        authority_bucket: this.L.bucket,
        release: {
          version: this.rel.m.release.replace(/^v/, ""),
          release_sha256: this.rel.sha,
          kernel_sha256: "b".repeat(64),
          seq: 15,
        },
        params,
        accepted_gaps: [],
        // the hub genesis names (its resident cluster is the one the Defend stack peers with).
        ...((o.hub ?? o.defend) === true
          ? { hub: { account_id: ACCOUNT, home_region: REGION, cluster_arn: ENV.CLUSTER_ARN, install_id: INSTALL } }
          : {}),
      },
      // A licence signed with the test key: a suite that signs policy swaps the shipped keys for it (vi.mock).
      ...(o.over ?? {}),
      license:
        o.license === false
          ? null
          : o.defend === true
            ? defendTestLicense(ACCOUNT, this.L.t - 86_400_000)
            : testLicense({
                hub: ACCOUNT,
                issued: this.L.t - 86_400_000,
                expires: this.L.t + 365 * 86_400_000,
                features: ["watch"],
              }),
      ...(o.policy === undefined ? {} : { policy: [...o.policy] }),
    });
    this.syncLedger();
    return placed;
  }

  /** The ledger's records into the authority bucket, each at its own LastModified. */
  syncLedger(): void {
    for (const v of this.L.hub) {
      if (this.authority.objects.some((o) => o.key === v.key)) continue;
      this.putBytes(this.authority, v.key, Buffer.from(v.bytes as Uint8Array), new Date(v.lm).toISOString());
    }
  }

  /** The index the gate stored on an earlier plan, as it stores one. */
  storedIndex(): void {
    const index = this.release.objects.find((o) => o.key === `sha256/${this.indexChain[0]}`)?.body;
    if (index === undefined) throw new Error("the release fixture has no first index");
    if (A === undefined || B === undefined) throw new Error("the release fixture has no index signers");
    const sigs = [A, B].map((signer) => Buffer.from(signer.sign(index, INDEX_NAMESPACE, { counter: 1 })));
    this.putBytes(
      this.release,
      "index/00000001.sigs",
      Buffer.from(JSON.stringify(sigs.map((s) => s.toString("base64")))),
    );
    this.putBytes(this.release, "index/00000001.txt", index);
  }

  stageDefendFoundation(): string {
    const key = `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000008`;
    this.stacks.set("wardensec-boundaries", {
      id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-boundaries/00000000-0000-4000-8000-000000000004`,
      status: "CREATE_COMPLETE",
      region: REGION,
      params: { InstallId: INSTALL, DefendProduct: "defend" },
      outputs: { ConfirmKeyArn: key },
    });
    return key;
  }

  /** The sign-in foundation a deployed gate takes from the base stack: its pool, client and reserved SBOM key. */
  stageSignInFoundation(): void {
    const client = "1example23456789abcdefghij";
    const arn = `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${POOL}`;
    const sbomKeyId = "00000000-0000-4000-8000-000000000004";
    this.keptKeys.set(sbomKeyId, {
      state: "Disabled",
      created: new Date(this.L.t).toISOString(),
      grants: 0,
      tags: { "wardensec:install": INSTALL },
    });
    const pins = {
      SbomKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/${sbomKeyId}`,
      EdgeUserPoolId: POOL,
      EdgeUserPoolArn: arn,
      EdgeClientId: client,
      EdgeDomain: `wardensec-edge-${INSTALL}`,
    };
    Object.assign(this.live("gate"), pins);
    const host = {
      InstallId: INSTALL,
      ConsoleHostname: "console.wd.example.test",
      SigningHostname: "sign.wd.example.test",
    };
    const base = this.stacks.get(GATE_STACK_NAMES.base);
    if (base === undefined) this.stack("base", host, { ...pins, SbomSourceAccount: ACCOUNT });
    else Object.assign(base.outputs, pins, { SbomSourceAccount: ACCOUNT });
    const initial = signedSignInConfiguration(
      {
        arn,
        pool: POOL,
        client,
        host: host.ConsoleHostname,
        signer: host.SigningHostname,
        domain: pins.EdgeDomain,
        region: REGION,
      },
      false,
    );
    const admin = administratorSignInConfiguration(host.ConsoleHostname);
    this.signInSettings = {
      pool: {
        Id: POOL,
        Name: `wardensec-edge-${INSTALL}`,
        Arn: arn,
        ...admin.pool,
        ...initial.pool,
        Policies: { ...(admin.pool.Policies as object), ...(initial.pool.Policies as object) },
        AdminCreateUserConfig: {
          AllowAdminCreateUserOnly: true,
          InviteMessageTemplate: {
            EmailSubject: "Warden console: your first sign-in",
            ...(initial.pool.AdminCreateUserConfig as { InviteMessageTemplate: object }).InviteMessageTemplate,
          },
        },
      },
      client: { UserPoolId: POOL, ClientId: client, ...admin.client, ...initial.client },
      mfa: { ...admin.mfa, ...initial.mfa },
    };
  }

  stack(
    stack: GateStack,
    params: Record<string, string>,
    outputs: Record<string, string> = {},
    created = "2026-09-01T10:00:00Z",
  ): void {
    const name = GATE_STACK_NAMES[stack];
    this.stacks.set(name, {
      id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/${stack === "edge" ? "3f9a1c2e-1111-4222-8333-444455556666" : `0b1c2d3e-4f50-6172-8394-${this.stacks.size.toString(16).padStart(12, "0")}`}`,
      ...(stack === "base" || stack === "gate" ? {} : { tags: { "wardensec:install": INSTALL } }),
      status: "UPDATE_COMPLETE",
      params,
      ...(stack === "edge" ? { role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy` } : {}),
      outputs:
        stack === "edge"
          ? {
              AlbArn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/wardensec-${INSTALL}-e${params.EdgeGeneration ?? "1"}/0123456789abcdef`,
              ConsoleTargetGroupArn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-con-${INSTALL}/0123456789abcdef`,
              SignerTargetGroupArn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:targetgroup/wardensec-edge-sgn/0123456789abcdef`,
              ...outputs,
            }
          : outputs,
      created,
      region: REGION,
    });
  }

  live(stack: GateStack): Record<string, string> {
    return (this.stacks.get(GATE_STACK_NAMES[stack]) as LiveStack).params;
  }

  private evidenceScopeSnapshot = "";
  private readonly evidenceScopeBodies = new Map<string, ReturnType<typeof signedScopeBody>>();

  readonly evidence = new EvidenceEstate(
    ACCOUNT,
    REGION,
    INSTALL,
    (name) => this.stacks.get(name)?.status,
    async () => this.L.now().early,
    async (approval, intent) =>
      deploymentRetired(
        this.L.input({
          trust: {
            models: [],
            release: {
              release_sha256: this.rel.sha,
              kernel_sha256: "b".repeat(64),
              params_sha256: this.rel.m.params_sha256,
            },
          },
        }),
        this.L.now(),
        approval,
        intent,
      ),
    (approval) => {
      const input = this.L.input({
        trust: {
          models: [],
          manifests: new Map([
            [this.rel.m.params_sha256, Buffer.from(this.rel.contents.get("params.json") as Uint8Array)],
          ]),
          release: {
            release_sha256: this.rel.sha,
            kernel_sha256: "b".repeat(64),
            params_sha256: this.rel.m.params_sha256,
          },
        },
      });
      const now = this.L.now();
      // Repeated probes see the same signed body until a ledger, trust or clock input changes.
      const snapshot = JSON.stringify([input, [...(input.trust.manifests ?? [])], now]);
      if (this.evidenceScopeSnapshot !== snapshot) {
        this.evidenceScopeSnapshot = snapshot;
        this.evidenceScopeBodies.clear();
      }
      const cached = this.evidenceScopeBodies.get(approval);
      if (cached !== undefined) return cached;
      const body = signedScopeBody(fold(input, now), input, approval);
      this.evidenceScopeBodies.set(approval, body);
      return body;
    },
    (region) =>
      evidenceCloudFormation({
        region,
        credentials: () => ({ accessKeyId: ENV.AWS_ACCESS_KEY_ID, secretAccessKey: ENV.AWS_SECRET_ACCESS_KEY }),
        transport: this.transport,
      }),
  );

  recordDeployment(approval: string, intent: string) {
    this.evidence.record(approval, intent);
  }

  readonly transport = (req: HttpRequest): Promise<HttpResponse> => {
    this.requests.push(req);
    try {
      return Promise.resolve(this.route(req));
    } catch (e) {
      return Promise.reject(e);
    }
  };

  /** The operations sent, by service, in order (S3 by method and bucket). */
  operations(): string[] {
    return this.requests.map((r) => {
      const target = r.headers["x-amz-target"];
      if (target !== undefined) return target.split(".").pop() ?? "";
      const m = /(?:^|&)Action=([A-Za-z]+)/.exec(r.body.toString("utf8"));
      if (m !== null) return m[1] as string;
      return `${r.method} ${r.host.split(".")[0]}${r.path}`;
    });
  }

  /** Release-bucket keys whose puts the bucket's policy refuses (403), as a drifted policy would. */
  readonly refusedPuts = new Set<string>();

  private route(req: HttpRequest): HttpResponse | Promise<HttpResponse> {
    const kept = this.keptBuckets.get(req.host.slice(0, -`.s3.${REGION}.amazonaws.com`.length));
    if (req.host.endsWith(`.s3.${REGION}.amazonaws.com`) && kept !== undefined) return this.keptBucket(req, kept);
    if (req.host === `${RELEASE_BUCKET}.s3.${REGION}.amazonaws.com`) {
      if (req.method === "PUT" && this.refusedPuts.has(decodeURIComponent(req.path.slice(1))))
        return s3Error(403, "AccessDenied");
      return this.release.transport(req);
    }
    if (req.host === `${this.deployment.name}.s3.${REGION}.amazonaws.com`) return this.deployment.transport(req);
    if (req.host === `${ENV.AUTHORITY_BUCKET}.s3.${REGION}.amazonaws.com`) {
      // The recovery asks a bucket for its tags to learn whose it is; this stand-in for the ledger has none to give.
      if (req.method === "GET" && /(^|&)tagging=/.test(req.queryString)) return s3Error(404, "NoSuchBucket");
      return this.authority.transport(req);
    }
    if (req.host === `${SIGNED_BUCKET}.s3.${REGION}.amazonaws.com`) {
      if (req.method === "GET" && /(^|&)tagging=/.test(req.queryString)) return s3Error(404, "NoSuchBucket");
      return this.signed.transport(req);
    }
    // Any other bucket does not exist in this estate.
    if (req.host.endsWith(`.s3.${REGION}.amazonaws.com`)) return s3Error(404, "NoSuchBucket");
    const form = new URLSearchParams(req.body.toString("utf8"));
    const target = req.headers["x-amz-target"] ?? "";
    if (req.host === `sts.${REGION}.amazonaws.com` && form.get("Action") === "AssumeRole") {
      if (
        this.refusedCalls.has("AssumeRole") ||
        form.get("RoleArn") !== `arn:aws:iam::${ACCOUNT}:role/wardensec/IAM` ||
        form.get("RoleSessionName") !== "wardensec-inventory" ||
        form.get("DurationSeconds") !== "900"
      )
        return queryError(403, "AccessDenied");
      return answer(
        200,
        `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>
        <AssumedRoleUser><Arn>arn:aws:sts::${ACCOUNT}:assumed-role/IAM/wardensec-inventory</Arn><AssumedRoleId>AROAEXAMPLE123456789:wardensec-inventory</AssumedRoleId></AssumedRoleUser>
        <Credentials><AccessKeyId>WDSTMEASUREEXAMPLE01</AccessKeyId><SecretAccessKey>fixtureMeasurementSecret</SecretAccessKey><SessionToken>fixtureMeasurementSession</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>
        </AssumeRoleResult><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></AssumeRoleResponse>`,
        "text/xml",
      );
    }
    const assumed = req.headers.authorization?.includes("Credential=WDSTMEASUREEXAMPLE01/") === true;
    if (req.host === "iam.amazonaws.com") {
      if (assumed !== ["ListRoles", "ListUsers", "SimulatePrincipalPolicy"].includes(form.get("Action") ?? ""))
        return queryError(403, "AccessDenied");
      return this.iam(form);
    }
    if (req.host === `cloudformation.${REGION}.amazonaws.com`) return this.cfn(form, REGION);
    if (req.host === "cloudformation.us-east-1.amazonaws.com") return this.cfn(form, "us-east-1");
    if (req.host === `cognito-idp.${REGION}.amazonaws.com`) return this.cognito(target.split(".").pop() ?? "", req);
    if (req.host === `secretsmanager.${REGION}.amazonaws.com`)
      return this.secretsManager(target.split(".").pop() ?? "", req);
    if (req.host === `kms.${REGION}.amazonaws.com`) return this.kms(target.split(".").pop() ?? "", req);
    if (req.host === `logs.${REGION}.amazonaws.com`) return this.logs(target.split(".").pop() ?? "", req);
    if (req.host === `eks.${REGION}.amazonaws.com`) return this.eks(req);
    if (req.host === `ec2.${REGION}.amazonaws.com`) return assumed ? this.ec2(form) : queryError(403, "AccessDenied");
    if (req.host === `sns.${REGION}.amazonaws.com`) {
      if (assumed !== (form.get("Action") === "ListSubscriptionsByTopic")) return queryError(403, "AccessDenied");
      return this.sns(form, req.headers["user-agent"]);
    }
    const invoked = /^\/2015-03-31\/functions\/([a-z0-9-]+)\/invocations$/.exec(req.path);
    if (req.host === `lambda.${REGION}.amazonaws.com` && req.method === "POST" && invoked !== null) {
      const payload = JSON.parse(req.body.toString("utf8"));
      const applier = invoked[1] === "wardensec-applier";
      const fn = this.functions.get(invoked[1] as string);
      if (fn === undefined && invoked[1] === "wardensec-applier-fuse") {
        const hosting: "eks" | "ecs" = this.deployTags.get("wardensec:hosting") === "ecs" ? "ecs" : "eks";
        const fuseArn = `arn:aws:iam::${ACCOUNT}:policy/${FUSE_POLICY_NAMES[hosting]}`;
        const notFound = (op: string) => new AwsError("iam", op, "client", 404, "NoSuchEntity", REQUEST_ID);
        const iam = {
          getPolicy: (arn: string) => {
            const f = this.fuseVersions.get(arn);
            if (!f) return Promise.reject(notFound("GetPolicy"));
            const def = f.versions.at(-1)?.id ?? "v1";
            return Promise.resolve({
              policyName: arn.slice(arn.lastIndexOf("/") + 1),
              policyId: "ANPAFIXTUREFUSE000001",
              arn,
              path: "/",
              defaultVersionId: def,
              attachmentCount: this.deployAttached.has(arn) ? 1 : 0,
              permissionsBoundaryUsageCount: 0,
              isAttachable: true,
              createDate: new Date("2026-09-01T00:00:00Z"),
              updateDate: new Date("2026-09-01T00:00:00Z"),
            });
          },
          getPolicyVersion: (arn: string, versionId: string) => {
            const f = this.fuseVersions.get(arn);
            const v = f?.versions.find((x) => x.id === versionId);
            if (!f || !v) return Promise.reject(notFound("GetPolicyVersion"));
            return Promise.resolve({
              versionId: v.id,
              isDefaultVersion: v === f.versions.at(-1),
              document: v.text,
              createDate: new Date("2026-09-01T00:00:00Z"),
            });
          },
          listPolicyVersions: (arn: string) => {
            const f = this.fuseVersions.get(arn);
            if (!f) return Promise.reject(notFound("ListPolicyVersions"));
            return Promise.resolve({
              items: f.versions.map((v) => ({
                versionId: v.id,
                isDefaultVersion: v === f.versions.at(-1),
                createDate: new Date("2026-09-01T00:00:00Z"),
              })),
              next: null,
            });
          },
          createPolicyVersion: (arn: string, document: string) => {
            const f = this.fuseVersions.get(arn);
            if (!f) return Promise.reject(notFound("CreatePolicyVersion"));
            if (f.versions.length >= 5)
              return Promise.reject(
                new AwsError("iam", "CreatePolicyVersion", "client", 409, "LimitExceeded", REQUEST_ID),
              );
            const made = { id: `v${f.next++}`, text: document };
            f.versions.push(made);
            return Promise.resolve({ versionId: made.id, isDefaultVersion: true });
          },
          deletePolicyVersion: (arn: string, versionId: string) => {
            const f = this.fuseVersions.get(arn);
            if (!f) return Promise.reject(notFound("DeletePolicyVersion"));
            const at = f.versions.findIndex((v) => v.id === versionId);
            if (at < 0) return Promise.reject(notFound("DeletePolicyVersion"));
            if (at === f.versions.length - 1)
              return Promise.reject(
                new AwsError("iam", "DeletePolicyVersion", "client", 409, "DeleteConflict", REQUEST_ID),
              );
            f.versions.splice(at, 1);
            return Promise.resolve({ requestId: REQUEST_ID });
          },
        };
        const reqS = typeof payload?.requiredDeadlineS === "number" ? payload.requiredDeadlineS : 0;
        const worldNow = this.L.now().early;
        const wallNow = Date.now();
        const clockMs =
          reqS <= 0 || Math.abs(reqS - worldNow / 1000) <= 86_400
            ? worldNow
            : Math.abs(reqS - wallNow / 1000) <= 86_400
              ? wallNow
              : Math.max(0, (reqS - 22_500) * 1000);
        const fuseLocks = new Map<string, { body: string; etag: string }>();
        let lockSeq = 0;
        const lock = {
          get: (h: "eks" | "ecs") => Promise.resolve(fuseLocks.get(h) ?? null),
          putIfAbsent: (h: "eks" | "ecs", body: string) => {
            if (fuseLocks.has(h)) return Promise.resolve({ ok: false as const });
            const etag = `"e${++lockSeq}"`;
            fuseLocks.set(h, { body, etag });
            return Promise.resolve({ ok: true as const, etag });
          },
          putIfMatch: (h: "eks" | "ecs", body: string, expected: string) => {
            const hit = fuseLocks.get(h);
            if (!hit || hit.etag !== expected) return Promise.resolve({ ok: false as const });
            const etag = `"e${++lockSeq}"`;
            fuseLocks.set(h, { body, etag });
            return Promise.resolve({ ok: true as const, etag });
          },
        };
        return runFuseClock(payload, { iam, lock, fuseArn, now: () => clockMs, sleep: () => Promise.resolve() }).then(
          (ans) => json(ans),
        );
      }
      if (fn === undefined) return jsonError(404, "ResourceNotFoundException");
      return fn(payload).then((answer) => {
        if (
          applier &&
          payload.op === "apply" &&
          ((answer as { ok?: boolean })?.ok === true ||
            (answer as { code?: string })?.code === "APPLIER_ALREADY_APPLIED")
        ) {
          this.evidence.index(payload.approval_sha256, payload.intent_hashes, payload.scope_openings);
          this.recordDeployment(payload.approval_sha256, payload.intent);
        }
        return json(answer);
      });
    }
    if (
      this.liveGate !== null &&
      req.host === `lambda.${REGION}.amazonaws.com` &&
      req.method === "GET" &&
      req.path.endsWith("/aliases/live")
    ) {
      const name = req.path.split("/")[3];
      return json({
        AliasArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:${name}:live`,
        Name: "live",
        FunctionVersion: this.liveGate.version,
        RevisionId: "r1",
      });
    }
    if (
      this.liveGate !== null &&
      req.host === `lambda.${REGION}.amazonaws.com` &&
      req.method === "GET" &&
      req.path.endsWith("/versions")
    ) {
      // $LATEST and the published version the alias names, as ListVersionsByFunction lists them.
      const name = req.path.split("/")[3];
      return json({
        Versions: [
          { FunctionName: name, Version: "$LATEST", CodeSha256: Buffer.alloc(32, 1).toString("base64") },
          { FunctionName: name, Version: this.liveGate.version, CodeSha256: this.liveGate.digest },
        ],
      });
    }
    if (req.host === `lambda.${REGION}.amazonaws.com` && req.method === "GET" && req.path.endsWith("/configuration")) {
      const name = decodeURIComponent(req.path.split("/")[3] ?? "");
      return json({
        FunctionName: name,
        FunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:${name}`,
        Runtime: "nodejs22.x",
        Role: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate`,
        CodeSize: 1,
        CodeSha256: this.liveGate?.digest ?? Buffer.alloc(32, 1).toString("base64"),
        Version: this.liveGate?.version ?? "$LATEST",
        LastModified: "2026-10-01T00:00:00.000+0000",
        RuntimeVersionConfig: { RuntimeVersionArn: RUNTIME_ARN },
      });
    }
    if (req.host === "account.us-east-1.amazonaws.com" && req.path === "/listRegions") {
      return json({ Regions: this.regions.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" })) });
    }
    throw new Error(`the fake estate does not answer ${req.method} ${req.host}${req.path}`);
  }

  private keptBucket(req: HttpRequest, b: KeptBucket): HttpResponse | Promise<HttpResponse> {
    const name = req.host.split(".")[0] as string;
    const q = req.queryString;
    const xml = (inner: string) => answer(200, `<?xml version="1.0" encoding="UTF-8"?>${inner}`, "application/xml");
    if (req.method === "DELETE") {
      if (this.refusedCalls.has("DeleteBucket")) return s3Error(403, "AccessDenied");
      if (b.versions > 0) return s3Error(409, "BucketNotEmpty");
      this.keptBuckets.delete(name);
      return answer(204, "", "application/xml");
    }
    if (/(^|&)tagging=/.test(q)) {
      if (b.tags === null) return s3Error(404, "NoSuchTagSet");
      const tags = Object.entries(b.tags).map(([k, v]) => `<Tag><Key>${k}</Key><Value>${xmlEscape(v)}</Value></Tag>`);
      return xml(`<Tagging><TagSet>${tags.join("")}</TagSet></Tagging>`);
    }
    if (/(^|&)versions=/.test(q)) {
      const v = b.versions > 0 ? "<Version><Key>k</Key><VersionId>v1</VersionId></Version>" : "";
      return xml(`<ListVersionsResult><Name>${name}</Name><IsTruncated>false</IsTruncated>${v}</ListVersionsResult>`);
    }
    // The gate lists the first authority generation to tell whether a ledger exists: a kept one is empty.
    if (name === ENV.AUTHORITY_BUCKET && req.method === "GET") return this.authority.transport(req);
    throw new Error(`the fake estate does not answer ${req.method} ${req.host}?${q}`);
  }

  private kms(op: string, req: HttpRequest): HttpResponse {
    const input = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
    const asked = String(input.KeyId ?? input.AliasName ?? "");
    const id = asked.startsWith("alias/")
      ? this.keptAliases.get(asked)
      : asked.startsWith(`arn:aws:kms:${REGION}:${ACCOUNT}:key/`)
        ? asked.split("/")[1]
        : asked;
    const k = id === undefined ? undefined : this.keptKeys.get(id);
    if (op === "DeleteAlias") {
      if (!this.keptAliases.delete(asked)) return jsonError(400, "NotFoundException");
      return json({});
    }
    if (k === undefined || id === undefined) return jsonError(400, "NotFoundException");
    if (op === "DescribeKey") {
      return json({
        KeyMetadata: {
          KeyId: id,
          Arn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`,
          Enabled: k.state === "Enabled",
          KeyState: k.state,
          KeyManager: "CUSTOMER",
          KeyUsage: "ENCRYPT_DECRYPT",
          CreationDate: new Date(k.created).getTime() / 1000,
        },
      });
    }
    if (op === "ListResourceTags") {
      return json({
        Tags: Object.entries(k.tags).map(([TagKey, TagValue]) => ({ TagKey, TagValue })),
        Truncated: false,
      });
    }
    if (op === "ListGrants") {
      return json({ Grants: Array.from({ length: k.grants }, (_, n) => ({ GrantId: `g${n}` })), Truncated: false });
    }
    if (op === "ScheduleKeyDeletion") {
      k.state = "PendingDeletion";
      k.deletionDays = Number(input.PendingWindowInDays);
      return json({ KeyId: id, KeyState: "PendingDeletion", PendingWindowInDays: k.deletionDays });
    }
    return jsonError(400, "UnsupportedOperationException");
  }

  private logs(op: string, req: HttpRequest): HttpResponse {
    const input = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
    const g = this.keptLogGroups.get(String(input.logGroupName ?? ""));
    if (g === undefined) return jsonError(400, "ResourceNotFoundException");
    if (op === "DescribeLogStreams") {
      return json({ logStreams: Array.from({ length: Math.min(g.streams, 1) }, () => ({ logStreamName: "s" })) });
    }
    if (op === "DeleteLogGroup") {
      this.keptLogGroups.delete(String(input.logGroupName));
      return json({});
    }
    return jsonError(400, "UnsupportedOperationException");
  }

  private iam(form: URLSearchParams): HttpResponse {
    const iamXml = (op: string, inner: string) =>
      answer(
        200,
        `<${op}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><${op}Result><IsTruncated>false</IsTruncated>${inner}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`,
        "text/xml",
      );
    if (form.get("Action") === "ListRoles") {
      const m = this.roles
        .map(
          (r) =>
            `<member><Path>${r.path ?? "/"}</Path><RoleName>${r.name}</RoleName><RoleId>${r.id}</RoleId><Arn>arn:aws:iam::${ACCOUNT}:role${r.path ?? "/"}${r.name}</Arn><CreateDate>2026-09-01T00:00:00Z</CreateDate></member>`,
        )
        .join("");
      return iamXml("ListRoles", `<Roles>${m}</Roles>`);
    }
    if (form.get("Action") === "ListUsers") return iamXml("ListUsers", "<Users></Users>");
    if (form.get("RoleName") === "Wardensec-Deploy") return this.deployRole(form, iamXml);
    const fuse = this.fuseVersions.get(form.get("PolicyArn") ?? "");
    if (fuse !== undefined) return this.fusePolicy(form, fuse, iamXml);
    if (form.get("Action") !== "ListRoleTags" || form.get("RoleName") !== "Wardensec-Hub-ReadOnly") {
      return queryError(403, "AccessDenied");
    }
    const tag = this.commitmentTag;
    return answer(
      200,
      `<ListRoleTagsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRoleTagsResult><IsTruncated>false</IsTruncated><Tags><member><Key>wardensec:genesis-commitment</Key><Value>${tag}</Value></member>${this.a17Readback === null ? "" : `<member><Key>${A17_READBACK_TAG}</Key><Value>${this.a17Readback}</Value></member>`}</Tags></ListRoleTagsResult><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></ListRoleTagsResponse>`,
      "text/xml",
    );
  }

  /** The deploy window's calls on role/Wardensec-Deploy, as IAM answers them. */
  private deployRole(form: URLSearchParams, iamXml: (op: string, inner: string) => HttpResponse): HttpResponse {
    const op = form.get("Action") ?? "";
    const done = () =>
      answer(
        200,
        `<${op}Response xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`,
        "text/xml",
      );
    if (op === "ListRoleTags") {
      // The base template sets its hosting tag independently of the lease tags this fixture tracks.
      const hosting = this.stacks.get("gate")?.params.Hosting === "ecs" ? "ecs" : "eks";
      const tags = new Map([["wardensec:hosting", hosting], ...this.deployTags]);
      const m = [...tags].map(([k, v]) => `<member><Key>${k}</Key><Value>${xmlEscape(v)}</Value></member>`);
      return iamXml(op, `<Tags>${m.join("")}</Tags>`);
    }
    if (op === "TagRole") {
      for (const t of queryList(form, "Tags", ["Key", "Value"])) this.deployTags.set(t.Key as string, t.Value ?? "");
      return done();
    }
    if (op === "UntagRole") {
      for (const k of queryStrings(form, "TagKeys")) this.deployTags.delete(k);
      return done();
    }
    if (op === "ListAttachedRolePolicies") {
      const m = [...this.deployAttached].map(
        (a) =>
          `<member><PolicyName>${a.slice(a.lastIndexOf("/") + 1)}</PolicyName><PolicyArn>${a}</PolicyArn></member>`,
      );
      return iamXml(op, `<AttachedPolicies>${m.join("")}</AttachedPolicies>`);
    }
    if (op === "ListRolePolicies") return iamXml(op, "<PolicyNames></PolicyNames>");
    if (op === "AttachRolePolicy") {
      this.deployAttached.add(form.get("PolicyArn") ?? "");
      return done();
    }
    if (op === "DetachRolePolicy") {
      if (!this.deployAttached.delete(form.get("PolicyArn") ?? "")) return queryError(404, "NoSuchEntity");
      return done();
    }
    return queryError(403, "AccessDenied");
  }

  /** The window fuse's version calls on its one policy, as IAM answers them (the document URL-encoded). */
  private fusePolicy(
    form: URLSearchParams,
    fuse: { versions: { id: string; text: string }[]; next: number },
    iamXml: (op: string, inner: string) => HttpResponse,
  ): HttpResponse {
    const op = form.get("Action") ?? "";
    const arn = form.get("PolicyArn") ?? "";
    const version = (v: { id: string; text: string }, document: boolean) =>
      `${document ? `<Document>${encodeURIComponent(v.text)}</Document>` : ""}<VersionId>${v.id}</VersionId><IsDefaultVersion>${v === fuse.versions.at(-1)}</IsDefaultVersion><CreateDate>2026-09-01T00:00:00Z</CreateDate>`;
    if (op === "GetPolicy") {
      const name = arn.slice(arn.lastIndexOf("/") + 1);
      return iamXml(
        op,
        `<Policy><PolicyName>${name}</PolicyName><PolicyId>ANPAFIXTUREFUSE000001</PolicyId><Arn>${arn}</Arn><Path>/</Path><DefaultVersionId>${fuse.versions.at(-1)?.id}</DefaultVersionId><AttachmentCount>${this.deployAttached.has(arn) ? 1 : 0}</AttachmentCount><IsAttachable>true</IsAttachable><CreateDate>2026-09-01T00:00:00Z</CreateDate><UpdateDate>2026-09-01T00:00:00Z</UpdateDate></Policy>`,
      );
    }
    if (op === "GetPolicyVersion") {
      const v = fuse.versions.find((x) => x.id === form.get("VersionId"));
      return v === undefined
        ? queryError(404, "NoSuchEntity")
        : iamXml(op, `<PolicyVersion>${version(v, true)}</PolicyVersion>`);
    }
    if (op === "ListPolicyVersions")
      return iamXml(
        op,
        `<Versions>${fuse.versions.map((v) => `<member>${version(v, false)}</member>`).join("")}</Versions><IsTruncated>false</IsTruncated>`,
      );
    if (op === "CreatePolicyVersion") {
      if (fuse.versions.length >= 5) return queryError(409, "LimitExceeded");
      const made = { id: `v${fuse.next++}`, text: form.get("PolicyDocument") ?? "" };
      fuse.versions.push(made);
      return iamXml(op, `<PolicyVersion>${version(made, false)}</PolicyVersion>`);
    }
    if (op === "DeletePolicyVersion") {
      const at = fuse.versions.findIndex((v) => v.id === form.get("VersionId"));
      if (at < 0) return queryError(404, "NoSuchEntity");
      if (at === fuse.versions.length - 1) return queryError(409, "DeleteConflict");
      fuse.versions.splice(at, 1);
      return answer(
        200,
        `<DeletePolicyVersionResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></DeletePolicyVersionResponse>`,
        "text/xml",
      );
    }
    return queryError(403, "AccessDenied");
  }

  /** A stack's status, as something outside the gate left it. */
  setStatus(name: string, status: string): void {
    (this.stacks.get(name) as LiveStack).status = status;
  }

  /** An in-progress stack's operation completes. */
  settleStack(name: string): void {
    const st = this.stacks.get(name) as LiveStack;
    st.status = st.status.replace("_IN_PROGRESS", "_COMPLETE");
  }

  /** Whether role/Wardensec-Deploy holds every Wardensec-Deploy-n policy now. */
  deployWindowOpen(): boolean {
    return DEPLOY_POLICY_NAMES.every((n) => this.deployAttached.has(`arn:aws:iam::${ACCOUNT}:policy/${n}`));
  }

  private stackXml(s: LiveStack, name: string): string {
    const params = Object.entries(s.params)
      .map(
        ([k, v]) =>
          `<member><ParameterKey>${k}</ParameterKey><ParameterValue>${xmlEscape(v)}</ParameterValue></member>`,
      )
      .join("");
    const outputs = Object.entries(s.outputs)
      .map(([k, v]) => `<member><OutputKey>${k}</OutputKey><OutputValue>${xmlEscape(v)}</OutputValue></member>`)
      .join("");
    const tags = Object.entries(s.tags ?? {})
      .map(([k, v]) => `<member><Key>${k}</Key><Value>${xmlEscape(v)}</Value></member>`)
      .join("");
    const more = `${s.changeSetId === undefined ? "" : `<ChangeSetId>${s.changeSetId}</ChangeSetId>`}${s.role === undefined ? "" : `<RoleARN>${s.role}</RoleARN>`}${tags === "" ? "" : `<Tags>${tags}</Tags>`}`;
    return `<member><StackId>${s.id}</StackId><StackName>${name}</StackName>${more}<Parameters>${params}</Parameters><Outputs>${outputs}</Outputs><CreationTime>${s.created ?? "2026-09-01T10:00:00Z"}</CreationTime>${s.updated === undefined ? "" : `<LastUpdatedTime>${s.updated}</LastUpdatedTime>`}<StackStatus>${s.status}</StackStatus></member>`;
  }

  private cfn(form: URLSearchParams, region: string = REGION): HttpResponse {
    const action = form.get("Action");
    // A stack lives in one region: asked in another, it does not exist there.
    const here = (s: LiveStack | undefined) => (s !== undefined && (s.region ?? REGION) === region ? s : undefined);
    const findStack = (selector: string) =>
      this.stacks.get(selector) ?? [...this.stacks.values()].find((s) => s.id === selector);
    if (action === "DescribeStacks") {
      const selector = form.get("StackName") ?? "";
      const s = here(findStack(selector));
      const name = selector.startsWith("arn:") ? (selector.split("/")[1] ?? "") : selector;
      if (s === undefined) return queryError(400, "ValidationError", `Stack with id ${selector} does not exist`);
      if (s.deleting !== undefined) {
        if (s.deleting > 0) s.deleting--;
        else if (this.deleteTakes?.ends === "complete") {
          this.stacks.delete(name);
          return queryError(400, "ValidationError");
        } else if (this.deleteTakes?.ends === "failed") s.status = "DELETE_FAILED";
      }
      return cfnXml("DescribeStacks", `<Stacks>${this.stackXml(s, name)}</Stacks>`);
    }
    if (action === "DescribeStackEvents") {
      const selector = form.get("StackName") ?? "";
      const s = here(findStack(selector));
      const name = selector.startsWith("arn:") ? (selector.split("/")[1] ?? "") : selector;
      if (s === undefined) return queryError(400, "ValidationError");
      const token = s.token === undefined ? "" : `<ClientRequestToken>${s.token}</ClientRequestToken>`;
      const kept = (s.resources ?? []).map(
        (r) =>
          `<member><StackId>${s.id}</StackId><StackName>${name}</StackName><LogicalResourceId>${r.id}</LogicalResourceId>${r.physical === undefined ? "" : `<PhysicalResourceId>${xmlEscape(r.physical)}</PhysicalResourceId>`}<ResourceType>${r.type}</ResourceType><ResourceStatus>${r.status}</ResourceStatus></member>`,
      );
      const made = (s.resources ?? [])
        .filter((r) => r.physical !== undefined && r.status.startsWith("DELETE_"))
        .map(
          (r) =>
            `<member><StackId>${s.id}</StackId><StackName>${name}</StackName><LogicalResourceId>${r.id}</LogicalResourceId><PhysicalResourceId>${xmlEscape(r.physical ?? "")}</PhysicalResourceId><ResourceType>${r.type}</ResourceType><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`,
        );
      const own = (e: NonNullable<LiveStack["events"]>[number]) =>
        `<member><StackId>${s.id}</StackId><StackName>${name}</StackName><LogicalResourceId>${name}</LogicalResourceId><PhysicalResourceId>${s.id}</PhysicalResourceId><ResourceType>AWS::CloudFormation::Stack</ResourceType><ResourceStatus>${e.status}</ResourceStatus>${e.reason === undefined ? "" : `<ResourceStatusReason>${xmlEscape(e.reason)}</ResourceStatusReason>`}${e.token === undefined ? "" : `<ClientRequestToken>${e.token}</ClientRequestToken>`}</member>`;
      if (s.events !== undefined) {
        const cut = s.events.findIndex((e) => e.status === "CREATE_IN_PROGRESS" || e.status === "REVIEW_IN_PROGRESS");
        const at = cut === -1 ? s.events.length : cut;
        const events = [...s.events.slice(0, at).map(own), ...kept, ...made, ...s.events.slice(at).map(own)];
        return cfnXml("DescribeStackEvents", `<StackEvents>${events.join("")}</StackEvents>`);
      }
      return cfnXml(
        "DescribeStackEvents",
        `<StackEvents><member><StackId>${s.id}</StackId><StackName>${name}</StackName><LogicalResourceId>${name}</LogicalResourceId><ResourceType>AWS::CloudFormation::Stack</ResourceType><ResourceStatus>${s.status}</ResourceStatus>${token}</member>${kept.join("")}${made.join("")}</StackEvents>`,
      );
    }
    if (action === "DeleteStack") {
      const name = form.get("StackName") ?? "";
      const s = here(this.stacks.get(name));
      if (s === undefined) return cfnXml("DeleteStack", "");
      if (this.refusedCalls.has("DeleteStack")) return queryError(403, "AccessDenied");
      this.deletedStacks.push({ name, role: form.get("RoleARN") ?? "", token: form.get("ClientRequestToken") ?? "" });
      if (this.deleteTakes === undefined) this.stacks.delete(name);
      else {
        s.status = "DELETE_IN_PROGRESS";
        s.deleting = this.deleteTakes.reads;
      }
      return cfnXml("DeleteStack", "");
    }
    if (action === "DescribeStackResources") {
      const name = form.get("StackName") ?? "";
      const logical = form.get("LogicalResourceId") ?? "";
      const s = here(this.stacks.get(name));
      if (s === undefined) return queryError(400, "ValidationError");
      if (logical === "" && this.listedStackResources.has(name)) {
        const all = (this.listedStackResources.get(name) ?? []).flatMap((p) => p.items ?? []).slice(0, 100);
        const members = all
          .map(
            (r) =>
              `<member><StackName>${name}</StackName><StackId>${s.id}</StackId><LogicalResourceId>${r.logical}</LogicalResourceId>${r.physical === null ? "" : `<PhysicalResourceId>${r.physical ?? r.logical}</PhysicalResourceId>`}<ResourceType>${r.type}</ResourceType><Timestamp>2026-09-01T10:00:00Z</Timestamp><ResourceStatus>${r.status ?? "CREATE_COMPLETE"}</ResourceStatus></member>`,
          )
          .join("");
        return cfnXml("DescribeStackResources", `<StackResources>${members}</StackResources>`);
      }
      const physical = this.stackResources.get(`${name}/${logical}`);
      const member =
        physical === undefined
          ? ""
          : `<member><StackName>${name}</StackName><StackId>${s.id}</StackId><LogicalResourceId>${logical}</LogicalResourceId><PhysicalResourceId>${physical}</PhysicalResourceId><ResourceType>AWS::EC2::SecurityGroup</ResourceType><Timestamp>2026-09-01T10:00:00Z</Timestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`;
      return cfnXml("DescribeStackResources", `<StackResources>${member}</StackResources>`);
    }
    if (action === "ListStackResources") {
      if (this.refusedCalls.has("ListStackResources")) return queryError(403, "AccessDenied");
      const name = form.get("StackName") ?? "";
      const s = here(this.stacks.get(name));
      if (s === undefined) return queryError(400, "ValidationError");
      const pages = this.listedStackResources.get(name);
      if (pages !== undefined) {
        const token = form.get("NextToken");
        const index = token === null ? 0 : pages.findIndex((_, i) => i > 0 && pages[i - 1]?.next === token);
        const page = index < 0 ? undefined : pages[index];
        if (page === undefined) return queryError(400, "ValidationError");
        if (page.error !== undefined) return queryError(page.error.status, page.error.code);
        const members = (page.items ?? [])
          .map(
            (r) =>
              `<member><LogicalResourceId>${r.logical}</LogicalResourceId>${r.physical === null ? "" : `<PhysicalResourceId>${r.physical ?? r.logical}</PhysicalResourceId>`}<ResourceType>${r.type}</ResourceType><LastUpdatedTimestamp>2026-09-01T10:00:00Z</LastUpdatedTimestamp><ResourceStatus>${r.status ?? "CREATE_COMPLETE"}</ResourceStatus></member>`,
          )
          .join("");
        const nextXml = page.next == null ? "" : `<NextToken>${page.next}</NextToken>`;
        return cfnXml("ListStackResources", `<StackResourceSummaries>${members}</StackResourceSummaries>${nextXml}`);
      }
      const entries = [...this.stackResources.entries()]
        .filter(([key]) => key.startsWith(`${name}/`))
        .map(
          ([key, physical]) =>
            `<member><LogicalResourceId>${key.slice(name.length + 1)}</LogicalResourceId><PhysicalResourceId>${physical}</PhysicalResourceId><ResourceType>AWS::EC2::SecurityGroup</ResourceType><LastUpdatedTimestamp>2026-09-01T10:00:00Z</LastUpdatedTimestamp><ResourceStatus>CREATE_COMPLETE</ResourceStatus></member>`,
        );
      return cfnXml("ListStackResources", `<StackResourceSummaries>${entries.join("")}</StackResourceSummaries>`);
    }
    if (action === "DescribeEvents") {
      if (this.operationHistory === "refused") return queryError(403, "AccessDenied");
      const id = form.get("StackName") ?? "";
      const s = here(findStack(id));
      if (!s || s.id !== id) return queryError(400, "ValidationError");
      if (this.operationHistory === "unattributed")
        return cfnXml(
          action,
          `<OperationEvents><member><EventId>e-1</EventId><EventType>PROGRESS</EventType><StackId>${s.id}</StackId><Timestamp>${this.reviewCreatedAt}</Timestamp></member></OperationEvents>`,
        );
      const proposal = form.get("ChangeSetName");
      const set = proposal ? this.changeSets.get(proposal) : undefined;
      if (proposal && set?.stackId !== id) return cfnXml(action, "<OperationEvents/>");
      const events = (s.reviewOperations ?? [])
        .filter((event) => !proposal || event.id === proposal.split("/").at(-1))
        .reverse()
        // As AWS answers (src/gate/create-origin.test.ts): the operation's STACK_EVENT names its type and carries no
        // token; its PROGRESS event carries the token and no type.
        .map(
          (op) =>
            `<member><OperationStatus>SUCCEEDED</OperationStatus><OperationId>${op.id}</OperationId><StartTime>${op.at}</StartTime><Timestamp>${op.at}</Timestamp><EventId>${op.id}-op</EventId><StackId>${s.id}</StackId><EventType>STACK_EVENT</EventType><OperationType>CREATE_CHANGESET</OperationType></member>` +
            `<member><LogicalResourceId>${s.id.split("/")[1] ?? ""}</LogicalResourceId><ClientRequestToken>${op.token}</ClientRequestToken><OperationId>${op.id}</OperationId><Timestamp>${op.at}</Timestamp><EventId>${op.id}-progress</EventId><StackId>${s.id}</StackId><EventType>PROGRESS</EventType><ResourceStatus>REVIEW_IN_PROGRESS</ResourceStatus><ResourceType>AWS::CloudFormation::Stack</ResourceType></member>`,
        );
      return cfnXml(action, `<OperationEvents>${events.join("")}</OperationEvents>`);
    }
    if (action === "CreateChangeSet") {
      const selector = form.get("StackName") ?? "";
      const byId = selector.startsWith("arn:");
      const stackName = byId ? (selector.split("/")[1] ?? "") : selector;
      let s = here(findStack(selector));
      // CREATE makes the stack's record, in review, as CloudFormation does.
      if (s === undefined && !byId && form.get("ChangeSetType") === "CREATE" && !this.stacks.has(stackName)) {
        s = {
          id: `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${stackName}/0b1c2d3e-4f50-6172-8394-${this.stacks.size.toString(16).padStart(12, "0")}`,
          status: "REVIEW_IN_PROGRESS",
          params: {},
          outputs: {},
          created: this.reviewCreatedAt,
          region,
        };
        if (this.raceOriginalCreate) {
          s.reviewOperations = [{ id: "raced", token: "foreign-create", at: this.reviewCreatedAt }];
        }
        this.stacks.set(stackName, s);
      }
      if (s === undefined) return queryError(400, "ValidationError");
      // CloudFormation takes no change set on a stack whose operation is still running.
      if (s.status.endsWith("_IN_PROGRESS") && s.status !== "REVIEW_IN_PROGRESS")
        return queryError(400, "ValidationError");
      // Nor on one a failed create or delete left: it can only be deleted.
      if (["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED", "DELETE_FAILED"].includes(s.status))
        return queryError(400, "ValidationError");
      const name = form.get("ChangeSetName") ?? "";
      if ([...this.changeSets.values()].some((set) => set.stackId === s.id && set.name === name))
        return queryError(400, "AlreadyExistsException");
      this.n += 1;
      const arn = `arn:aws:cloudformation:${region}:${ACCOUNT}:changeSet/${name}/00000000-0000-4000-8000-${String(this.n).padStart(12, "0")}`;
      const url = new URL(form.get("TemplateURL") ?? "https://x/");
      const key = decodeURIComponent(url.pathname.slice(1));
      const version = url.searchParams.get("versionId");
      const held = this.release.objects.find((o) => o.key === key && o.versionId === version);
      if (held === undefined) return queryError(400, "ValidationError");
      s.reviewOperations ??= [];
      s.reviewOperations.push({
        id: arn.split("/").at(-1) ?? "",
        token: form.get("ClientToken") ?? "",
        at: new Date(Date.parse(this.reviewCreatedAt) + s.reviewOperations.length).toISOString(),
      });
      this.changeSets.set(arn, {
        arn,
        name,
        stack: stackName,
        stackId: s.id,
        params: Object.fromEntries(
          queryList(form, "Parameters", ["ParameterKey", "ParameterValue"]).map((p) => [
            p.ParameterKey,
            p.ParameterValue ?? "",
          ]),
        ),
        ...(![...form.keys()].some((key) => key.startsWith("Tags."))
          ? {}
          : {
              tags: queryList(form, "Tags", ["Key", "Value"]) as { Key: string; Value: string }[],
            }),
        capabilities: queryStrings(form, "Capabilities"),
        description: form.get("Description") ?? "",
        template: held.body.toString("utf8"),
        executed: false,
        create: s.status === "REVIEW_IN_PROGRESS",
        ...(form.get("RoleARN") === null ? {} : { requestedRole: form.get("RoleARN") ?? "" }),
      });
      // The review shell holds the role its CREATE change set names, as the other estates model it.
      if (s.status === "REVIEW_IN_PROGRESS" && form.get("RoleARN") !== null) s.role = form.get("RoleARN") ?? "";
      if (this.loseCreateChangeSetResponse && s.status === "REVIEW_IN_PROGRESS") {
        this.loseCreateChangeSetResponse = false;
        throw new Error("the fixture lost the CreateChangeSet response");
      }
      return cfnXml("CreateChangeSet", `<Id>${arn}</Id><StackId>${s.id}</StackId>`);
    }
    // No estate here holds the member-defend StackSet: an organisation's administrator creates it.
    if (action === "ListStackInstances") return queryError(404, "StackSetNotFoundException");
    if (action === "GetStackPolicy" || action === "SetStackPolicy" || action === "ContinueUpdateRollback") {
      const name = form.get("StackName") ?? "";
      const st = here(this.stacks.get(name));
      if (st === undefined) return queryError(400, "ValidationError");
      if (action === "SetStackPolicy") this.stackPolicies.set(name, form.get("StackPolicyBody") ?? "");
      if (action === "ContinueUpdateRollback") {
        this.continued.push(name);
        st.status = this.rollbackTo;
        st.token = form.get("ClientRequestToken") ?? undefined;
      }
      const body = this.stackPolicies.get(name);
      return cfnXml(
        action,
        action === "GetStackPolicy" && body !== undefined
          ? `<StackPolicyBody>${xmlEscape(body)}</StackPolicyBody>`
          : "",
      );
    }
    if (action === "GetTemplate" && form.get("ChangeSetName") === null) {
      const s = here(findStack(form.get("StackName") ?? ""));
      if (s?.template !== undefined) {
        const body = form.get("TemplateStage") === "Processed" ? (s.processedTemplate ?? s.template) : s.template;
        return cfnXml("GetTemplate", `<TemplateBody>${xmlEscape(body)}</TemplateBody>`);
      }
    }
    if (action === "GetTemplate" && form.get("StackName") === "wardensec-gate" && this.liveGate !== null) {
      return cfnXml(
        "GetTemplate",
        `<TemplateBody>${xmlEscape(this.liveGate.template)}</TemplateBody><StagesAvailable><member>Original</member></StagesAvailable>`,
      );
    }
    const selector = form.get("ChangeSetName") ?? "";
    const id = form.get("StackName");
    const cs =
      id === null
        ? this.changeSets.get(selector)
        : [...this.changeSets.values()].find(
            (set) => (set.name === selector || set.arn === selector) && (set.stackId === id || set.stack === id),
          );
    if (cs === undefined) return queryError(400, "ChangeSetNotFound");
    const arn = cs.arn;
    const s = this.stacks.get(cs.stack) as LiveStack;
    if (action === "DeleteChangeSet") {
      this.changeSets.delete(arn);
      this.deleted.push(cs);
      return cfnXml("DeleteChangeSet", "");
    }
    if (action === "DescribeChangeSet") {
      const r = declaredResource(cs.stack);
      const rows = this.changesOfTemplate.get(sha(Buffer.from(cs.template, "utf8"))) ??
        this.changesOf.get(cs.stack) ?? [
          { action: cs.create === true ? "Add" : "Modify", id: r.id, type: r.type, replacement: "False" },
        ];
      const outputChange = cs.stack === STACK_NAMES.hub && cs.params.WebhookHosts !== s.params.WebhookHosts;
      const empty = rows.length === 0 && !outputChange && !cs.create && !cs.executed;
      const changes = rows
        .map(
          (c) =>
            `<member><Type>Resource</Type><ResourceChange><Action>${c.action}</Action><LogicalResourceId>${c.id}</LogicalResourceId><ResourceType>${c.type}</ResourceType><Replacement>${c.replacement}</Replacement>${c.before === undefined ? "" : `<BeforeContext>${xmlEscape(c.before)}</BeforeContext>`}${c.after === undefined ? "" : `<AfterContext>${xmlEscape(c.after)}</AfterContext>`}${c.property === undefined ? "" : `<Details><member><Target><Attribute>Properties</Attribute><Name>${c.property}</Name><Path>/Properties/${c.property}</Path><RequiresRecreation>Never</RequiresRecreation></Target><Evaluation>Static</Evaluation><ChangeSource>DirectModification</ChangeSource></member></Details>`}</ResourceChange></member>`,
        )
        .join("");
      const params = Object.entries(cs.params)
        .map(
          ([k, v]) =>
            `<member><ParameterKey>${k}</ParameterKey><ParameterValue>${xmlEscape(v)}</ParameterValue></member>`,
        )
        .join("");
      const tags = cs.tags?.map((t) => `<member><Key>${t.Key}</Key><Value>${t.Value}</Value></member>`).join("");
      const caps = cs.capabilities.map((c) => `<member>${c}</member>`).join("");
      return cfnXml(
        "DescribeChangeSet",
        `<ChangeSetId>${cs.arn}</ChangeSetId><ChangeSetName>${cs.name}</ChangeSetName><StackId>${cs.stackId}</StackId><StackName>${cs.stack}</StackName><Description>${xmlEscape(cs.description)}</Description><Status>${cs.status ?? (empty ? "FAILED" : "CREATE_COMPLETE")}</Status>${empty ? "<StatusReason>The submitted information didn't contain changes.</StatusReason>" : ""}<ExecutionStatus>${cs.executed ? "EXECUTE_COMPLETE" : empty || cs.status === "FAILED" ? "UNAVAILABLE" : "AVAILABLE"}</ExecutionStatus><Parameters>${params}</Parameters><Capabilities>${caps}</Capabilities>${tags === undefined ? "" : `<Tags>${tags}</Tags>`}<IncludeNestedStacks>false</IncludeNestedStacks><Changes>${changes}</Changes>`,
      );
    }
    if (action === "GetTemplate") {
      return cfnXml(
        "GetTemplate",
        `<TemplateBody>${xmlEscape(cs.template)}</TemplateBody><StagesAvailable><member>Original</member><member>Processed</member></StagesAvailable>`,
      );
    }
    if (action === "ExecuteChangeSet") {
      if (cs.executed) return queryError(400, "InvalidChangeSetStatus");
      cs.executed = true;
      s.params = { ...cs.params };
      if (cs.tags !== undefined) s.tags = Object.fromEntries(cs.tags.map(({ Key, Value }) => [Key, Value]));
      if (s.template !== undefined) s.template = cs.template;
      if (s.status === "REVIEW_IN_PROGRESS") s.outputs = { ...(this.outputsOnCreate.get(cs.stack) ?? {}) };
      const creating = s.status === "REVIEW_IN_PROGRESS";
      s.status = creating ? "CREATE_COMPLETE" : "UPDATE_COMPLETE";
      if (this.failCreate.has(cs.stack) && s.status === "CREATE_COMPLETE") s.status = "ROLLBACK_COMPLETE";
      if (this.inProgressOnExecute) s.status = s.status.replace("_COMPLETE", "_IN_PROGRESS");
      this.updates += 1;
      s.updated = `2026-10-01T00:${String(this.updates % 60).padStart(2, "0")}:00Z`;
      s.token = form.get("ClientRequestToken") ?? undefined;
      if (cs.requestedRole !== undefined) s.role = cs.requestedRole;
      if (creating && s.token !== undefined) {
        s.events = [{ status: s.status, token: s.token }, ...(s.events ?? [])];
      }
      this.executed.push(cs);
      // CloudFormation ties the hub role's tag to the hub's GenesisCommitment (wardensec-hub.yaml), as here.
      const sealed = cs.params.GenesisCommitment;
      if (cs.stack === GATE_STACK_NAMES.hub && sealed !== undefined && sealed !== "") this.commitmentTag = sealed;
      // and the hub role's readback tag to the hub's A17Readback, which the install service sets.
      const readback = cs.params.A17Readback;
      if (cs.stack === GATE_STACK_NAMES.hub && readback !== undefined && readback !== "") this.a17Readback = readback;
      if (this.loseOriginalCreateResponse && creating) {
        this.loseOriginalCreateResponse = false;
        throw new Error("the fixture lost the original CREATE response");
      }
      return cfnXml("ExecuteChangeSet", "");
    }
    return queryError(400, "InvalidAction");
  }

  private eks(req: HttpRequest): HttpResponse {
    const name = decodeURIComponent(req.path.split("/")[2] ?? "");
    if (name !== "prod-eks") return answer(404, JSON.stringify({ message: "no such cluster" }), "application/json");
    return answer(
      200,
      JSON.stringify({
        cluster: {
          name,
          arn: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${name}`,
          status: "ACTIVE",
          roleArn: `arn:aws:iam::${ACCOUNT}:role/eks`,
          version: CLUSTER_VERSION,
          ...(this.eksLive === null
            ? {}
            : { endpoint: this.eksLive.endpoint, certificateAuthority: { data: this.eksLive.caData } }),
          resourcesVpcConfig: {
            vpcId: this.vpc.vpcId,
            subnetIds: Object.keys(this.vpc.subnets),
            clusterSecurityGroupId: "sg-0123456789abcdef0",
          },
        },
      }),
      "application/json",
    );
  }

  private ec2(form: URLSearchParams): HttpResponse {
    const action = form.get("Action") ?? "";
    const ec2Xml = (inner: string) =>
      answer(
        200,
        `<${action}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>${REQUEST_ID}</requestId>${inner}</${action}Response>`,
        "text/xml",
      );
    if (action === "DescribeSubnets") {
      const asked = [...form.entries()].filter(([k]) => k.startsWith("SubnetId.")).map(([, v]) => v);
      const items = asked
        .filter((id) => this.vpc.subnets[id] !== undefined)
        .map(
          (id) =>
            `<item><subnetId>${id}</subnetId><vpcId>${this.vpc.vpcId}</vpcId><cidrBlock>${this.vpc.subnets[id]}</cidrBlock></item>`,
        );
      return ec2Xml(`<subnetSet>${items.join("")}</subnetSet>`);
    }
    const listed = (prefix: string) => [...form.entries()].filter(([k]) => k.startsWith(prefix)).map(([, v]) => v);
    if (action === "DescribeNetworkInterfaces") {
      const ids = listed("NetworkInterfaceId.");
      const names =
        listed("Filter.").length === 0 ? [] : [...form.entries()].filter(([k]) => /^Filter\.\d+\.Name$/.test(k));
      const filters = names.map(([k, name]) => ({ name, values: listed(`${k.slice(0, -"Name".length)}Value.`) }));
      const items = this.enis
        .filter((n) => ids.length === 0 || ids.includes(n.id))
        .filter((n) =>
          filters.every((f) =>
            f.name === "addresses.private-ip-address"
              ? f.values.includes(n.ip)
              : f.name === "vpc-id"
                ? f.values.includes(this.vpc.vpcId)
                : f.name === "subnet-id"
                  ? f.values.includes(n.sub)
                  : false,
          ),
        )
        .map(
          (n) =>
            `<item><networkInterfaceId>${n.id}</networkInterfaceId><vpcId>${this.vpc.vpcId}</vpcId><subnetId>${n.sub}</subnetId><interfaceType>${n.t}</interfaceType><requesterManaged>true</requesterManaged><description>${n.d}</description><privateIpAddress>${n.ip}</privateIpAddress><groupSet><item><groupId>sg-0123456789abcdef0</groupId></item></groupSet></item>`,
        );
      return ec2Xml(`<networkInterfaceSet>${items.join("")}</networkInterfaceSet>`);
    }
    if (action === "DescribeVpcEndpoints") {
      const ids = listed("VpcEndpointId.");
      // Every endpoint of the VPC when asked by its id, else the endpoints named.
      const ofVpc = form.get("Filter.1.Name") === "vpc-id" && form.get("Filter.1.Value.1") === this.vpc.vpcId;
      const items = this.vpces
        .filter((v) => ofVpc || ids.includes(v.id))
        .map(
          (v) =>
            `<item><vpcEndpointId>${v.id}</vpcEndpointId><vpcEndpointType>Interface</vpcEndpointType><vpcId>${this.vpc.vpcId}</vpcId><serviceName>${v.service}</serviceName><networkInterfaceIdSet>${v.enis.map((x) => `<item>${x}</item>`).join("")}</networkInterfaceIdSet></item>`,
        );
      const gateways = (ofVpc ? this.gateways : []).map(
        (g) =>
          `<item><vpcEndpointId>${g.id}</vpcEndpointId><vpcEndpointType>Gateway</vpcEndpointType><vpcId>${this.vpc.vpcId}</vpcId><serviceName>com.amazonaws.${REGION}.s3</serviceName><state>available</state><routeTableIdSet>${g.tables.map((x) => `<item>${x}</item>`).join("")}</routeTableIdSet></item>`,
      );
      return ec2Xml(`<vpcEndpointSet>${[...items, ...gateways].join("")}</vpcEndpointSet>`);
    }
    if (action === "DescribeManagedPrefixLists") {
      const l = this.s3PrefixList;
      return ec2Xml(
        `<prefixListSet><item><prefixListId>${l.id}</prefixListId><prefixListName>com.amazonaws.${REGION}.s3</prefixListName><ownerId>AWS</ownerId><state>create-complete</state><addressFamily>IPv4</addressFamily></item></prefixListSet>`,
      );
    }
    if (action === "GetManagedPrefixListEntries" && form.get("PrefixListId") === this.s3PrefixList.id) {
      const items = this.s3PrefixList.cidrs.map((c) => `<item><cidr>${c}</cidr></item>`);
      return ec2Xml(`<entrySet>${items.join("")}</entrySet>`);
    }
    if (action === "DescribeRouteTables") {
      const items = this.vpc.tables.map(
        (t) =>
          `<item><routeTableId>${t.id}</routeTableId><vpcId>${this.vpc.vpcId}</vpcId><associationSet>${t.subnets
            .map((x) => `<item><subnetId>${x}</subnetId><main>false</main></item>`)
            .join("")}${t.main ? "<item><main>true</main></item>" : ""}</associationSet><routeSet>${this.vpc.routes
            .map(
              (r) =>
                `<item><destinationCidrBlock>${r.destination}</destinationCidrBlock><gatewayId>${r.local ? "local" : "tgw-0123456789abcdef0"}</gatewayId></item>`,
            )
            .join("")}</routeSet></item>`,
      );
      return ec2Xml(`<routeTableSet>${items.join("")}</routeTableSet>`);
    }
    if (action === "DescribeNatGateways") {
      const items = this.vpc.nats.map(
        (ip, n) =>
          `<item><natGatewayId>nat-0aaaaaaaaaaaaaaa${n}</natGatewayId><vpcId>${this.vpc.vpcId}</vpcId><state>available</state><natGatewayAddressSet><item><publicIp>${ip}</publicIp></item></natGatewayAddressSet></item>`,
      );
      return ec2Xml(`<natGatewaySet>${items.join("")}</natGatewaySet>`);
    }
    return queryError(400, "InvalidAction");
  }

  private sns(form: URLSearchParams, agent?: string): HttpResponse {
    const action = form.get("Action") ?? "";
    const topic = form.get("TopicArn") ?? "";
    const subscriptions =
      topic === `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-defend-confirm`
        ? this.subscriptions
        : topic === `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`
          ? this.pagerSubscriptions
          : null;
    if (subscriptions === null) return queryError(404, "NotFound");
    const snsXml = (inner: string) =>
      answer(
        200,
        `<${action}Response xmlns="http://sns.amazonaws.com/doc/2010-03-31/"><${action}Result>${inner}</${action}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${action}Response>`,
        "text/xml",
      );
    if (action === "Publish" && subscriptions === this.pagerSubscriptions) {
      if (this.pagerPublishRefused) return queryError(403, "AuthorizationError");
      return snsXml("<MessageId>00000000-0000-4000-8000-000000000001</MessageId>");
    }
    if (action === "ListSubscriptionsByTopic") {
      const m = subscriptions
        .map(
          (x) =>
            `<member><SubscriptionArn>${x.confirmed === true ? `${topic}:00000000-0000-4000-8000-000000000001` : "PendingConfirmation"}</SubscriptionArn><Owner>${ACCOUNT}</Owner><Protocol>${x.protocol}</Protocol><Endpoint>${xmlEscape(x.endpoint)}</Endpoint><TopicArn>${topic}</TopicArn></member>`,
        )
        .join("");
      return snsXml(`<Subscriptions>${m}</Subscriptions>`);
    }
    if (action === "Subscribe") {
      if (this.subscribeFails) return queryError(403, "AuthorizationError");
      subscriptions.push({
        protocol: form.get("Protocol") ?? "",
        endpoint: form.get("Endpoint") ?? "",
        ...(agent === undefined ? {} : { agent }),
      });
      const n = String(subscriptions.length).padStart(12, "0");
      return snsXml(`<SubscriptionArn>${topic}:00000000-0000-4000-8000-${n}</SubscriptionArn>`);
    }
    return queryError(400, "InvalidAction");
  }

  private cognito(op: string, req: HttpRequest): HttpResponse {
    const b = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, unknown>;
    const settings = this.signInSettings;
    if (["UpdateUserPool", "SetUserPoolMfaConfig", "UpdateUserPoolClient"].includes(op))
      this.signInWrites.push({ operation: op, input: structuredClone(b) });
    if (settings && b.UserPoolId === settings.pool.Id) {
      const { UserPoolId, ClientId, PoolName, ...fields } = b;
      if (op === "DescribeUserPool") return json({ UserPool: settings.pool });
      if (op === "DescribeUserPoolClient" && ClientId === settings.client.ClientId)
        return json({ UserPoolClient: settings.client });
      if (op === "GetUserPoolMfaConfig") return json(settings.mfa);
      if (op === "UpdateUserPool") {
        const factors = (fields.Policies as { SignInPolicy?: { AllowedFirstAuthFactors?: unknown } } | undefined)
          ?.SignInPolicy?.AllowedFirstAuthFactors;
        const mfaFactor = (settings.mfa.WebAuthnConfiguration as { FactorConfiguration?: unknown } | undefined)
          ?.FactorConfiguration;
        if (
          (fields.MfaConfiguration ?? settings.mfa.MfaConfiguration) === "ON" &&
          Array.isArray(factors) &&
          factors.includes("WEB_AUTHN") &&
          mfaFactor !== "MULTI_FACTOR_WITH_USER_VERIFICATION"
        )
          return jsonError(400, "InvalidParameterException");
        settings.pool = { ...fields, Id: UserPoolId, Name: PoolName, Arn: settings.pool.Arn };
        return json({});
      }
      if (op === "SetUserPoolMfaConfig") {
        const factors = (settings.pool.Policies as { SignInPolicy?: { AllowedFirstAuthFactors?: unknown } } | undefined)
          ?.SignInPolicy?.AllowedFirstAuthFactors;
        const mfaFactor = (fields.WebAuthnConfiguration as { FactorConfiguration?: unknown } | undefined)
          ?.FactorConfiguration;
        if (
          fields.MfaConfiguration === "ON" &&
          Array.isArray(factors) &&
          factors.includes("WEB_AUTHN") &&
          mfaFactor !== "MULTI_FACTOR_WITH_USER_VERIFICATION"
        )
          return jsonError(400, "InvalidParameterException");
        settings.mfa = fields;
        return json(fields);
      }
      if (op === "UpdateUserPoolClient" && ClientId === settings.client.ClientId) {
        settings.client = { ...fields, ClientId, UserPoolId };
        return json({ UserPoolClient: settings.client });
      }
    }
    const kept = this.keptPools.get(String(b.UserPoolId));
    if (kept !== undefined) return this.keptPool(op, String(b.UserPoolId), b, kept);
    if (b.UserPoolId !== POOL) return jsonError(400, "ResourceNotFoundException");
    const userOf = (name: string) => ({
      Username: name,
      UserStatus: this.users.get(name)?.status,
      UserAttributes: [
        { Name: "email", Value: this.users.get(name)?.address },
        { Name: "email_verified", Value: "true" },
      ],
      Enabled: true,
      UserCreateDate: 1_790_000_000,
      UserLastModifiedDate: 1_790_000_000,
    });
    if (op === "AdminGetUser") {
      const name = String(b.Username);
      return this.users.has(name) ? json(userOf(name)) : jsonError(400, "UserNotFoundException");
    }
    if (op === "AdminCreateUser") {
      const name = String(b.Username);
      const attrs = (b.UserAttributes as { Name: string; Value: string }[] | undefined) ?? [];
      const address = attrs.find((a) => a.Name === "email")?.Value ?? this.users.get(name)?.address ?? "";
      this.users.set(name, { address, status: "FORCE_CHANGE_PASSWORD" });
      return json({ User: userOf(name) });
    }
    if (op === "ListUsers") return json({ Users: [...this.users.keys()].map(userOf) });
    if (op === "AdminDeleteUser") {
      this.users.delete(String(b.Username));
      return json({});
    }
    return jsonError(400, "InvalidParameterException");
  }

  private keptPool(op: string, id: string, b: Record<string, unknown>, p: KeptPool): HttpResponse {
    this.poolCalls.push(`${op} ${id}`);
    if (op === "DescribeUserPool") {
      return json({
        UserPool: {
          Id: id,
          Name: "wardensec-edge",
          DeletionProtection: p.protection,
          MfaConfiguration: "ON",
          UserPoolTags: p.tags,
          ...POOL_VERIFIES,
          CreationDate: p.created / 1000,
          ...(p.estimated === undefined ? {} : { EstimatedNumberOfUsers: p.estimated }),
        },
      });
    }
    if (op === "ListUsers") {
      return json({
        Users: p.users.map((u) => ({
          Username: u.name,
          UserStatus: u.status,
          Enabled: true,
          UserCreateDate: p.created / 1000,
        })),
      });
    }
    if (op === "UpdateUserPool") {
      // The live refusal (Run 23): the pool has e-mail aliases, so an update that drops AutoVerifiedAttributes or
      // UserAttributeUpdateSettings is refused.
      if (JSON.stringify(b.AutoVerifiedAttributes) !== JSON.stringify(POOL_VERIFIES.AutoVerifiedAttributes))
        return jsonError(400, "InvalidParameterException");
      if (JSON.stringify(b.UserAttributeUpdateSettings) !== JSON.stringify(POOL_VERIFIES.UserAttributeUpdateSettings))
        return jsonError(400, "InvalidParameterException");
      p.protection = b.DeletionProtection === "ACTIVE" ? "ACTIVE" : "INACTIVE";
      return json({});
    }
    if (op === "DeleteUserPool") {
      if (this.refusedCalls.has("DeleteUserPool")) return jsonError(400, "AccessDeniedException");
      if (p.protection === "ACTIVE") {
        // The live refusal (Run 23): InvalidParameterException, the pool's deletion protection is activated.
        return jsonError(400, "InvalidParameterException");
      }
      this.keptPools.delete(id);
      return json({});
    }
    return jsonError(400, "InvalidParameterException");
  }

  private secretsManager(op: string, req: HttpRequest): HttpResponse {
    const b = JSON.parse(req.body.toString("utf8") || "{}") as Record<string, unknown>;
    const id = String(b.SecretId);
    if (op === "GetSecretValue") {
      const v = this.secrets.get(id);
      return v === undefined
        ? jsonError(400, "ResourceNotFoundException")
        : json({ ARN: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${id}-AbCdEf`, SecretString: v });
    }
    if (op === "PutSecretValue") {
      this.secrets.set(id, String(b.SecretString));
      return json({
        ARN: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:${id}-AbCdEf`,
        VersionId: String(b.ClientRequestToken),
      });
    }
    return jsonError(400, "InvalidRequestException");
  }
}
