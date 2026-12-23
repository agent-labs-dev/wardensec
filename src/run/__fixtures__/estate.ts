// An offline estate for the run-stage composition: every AWS client the phase-1 collectors call is
// answered by aws-sdk-client-mock (the week-1 set here, the week-2 set in estate-collectors.ts), the resident
// cluster is the k8s fixture transport, state lives in the in-memory bucket and log group of the state fixtures,
// and the sink is a recording fetch. The baseline estate is hardened so no phase-1 rule fires on it; every
// week-3 rule has one planted case behind `Scenario.plants` (the e2e's plant day), each a NEW finding on that
// day. Nothing here names a real estate; account ids, ARNs, keys and hosts are the synthetic ones the module
// fixtures already use.
import { createHash } from "node:crypto";
import { AccountClient, ListRegionsCommand } from "@aws-sdk/client-account";
import {
  CloudTrailClient,
  DescribeTrailsCommand,
  GetEventSelectorsCommand,
  GetTrailStatusCommand,
  LookupEventsCommand,
  type LookupEventsCommandInput,
} from "@aws-sdk/client-cloudtrail";
import {
  GenerateCredentialReportCommand,
  GetAccessKeyLastUsedCommand,
  GetAccountAuthorizationDetailsCommand,
  GetAccountPasswordPolicyCommand,
  GetAccountSummaryCommand,
  GetCredentialReportCommand,
  GetRoleCommand,
  IAMClient,
  ListAccessKeysCommand,
  type ListAccessKeysCommandInput,
  ListInstanceProfilesCommand,
  ListOpenIDConnectProvidersCommand,
  ListSAMLProvidersCommand,
  ListVirtualMFADevicesCommand,
  type RoleDetail,
  SimulatePrincipalPolicyCommand,
  type SimulatePrincipalPolicyCommandInput,
} from "@aws-sdk/client-iam";
import {
  GetTopicAttributesCommand,
  ListSubscriptionsByTopicCommand,
  ListTopicsCommand,
  PublishCommand,
  SNSClient,
} from "@aws-sdk/client-sns";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { FoldClock } from "../../authority/time.js";
import type { Clock } from "../../aws/ratelimit.js";
import { accessDenied } from "../../collectors/aws/__fixtures__/context.js";
import { EDGE_CIDRS } from "../../collectors/aws/__fixtures__/ec2.js";
import { TRAIL_BUCKET } from "../../collectors/aws/__fixtures__/s3.js";
import type { TrailEvent } from "../../collectors/aws/trail-event.js";
import { C2_EVENT_NAME } from "../../collectors/controls.js";
import {
  bindings,
  type FakeTransport,
  meta,
  PLANTED,
  referenceCluster,
  wardenPod,
} from "../../collectors/k8s/__fixtures__/cluster.js";
import { CONSOLE_ONLY_CONFIG_YAML, MINIMAL_CONFIG_YAML } from "../../model/__fixtures__/samples.js";
import type { ProbeResult } from "../../net/http.js";
import { seededRng } from "../../normalise/__fixtures__/ctx.js";
import type { SlackMessage } from "../../render/blocks.js";
import { STATIC_REGIONS } from "../../run/scope.js";
import {
  DEADMAN,
  type DeadmanReads,
  deadmanAlarmName,
  deadmanFilterPattern,
  deadmanMetricName,
  deadmanTreatMissingData,
} from "../../selfcheck/deadman.js";
import { SinkClient } from "../../sink/client.js";
import type { FetchLike } from "../../sink/protocol.js";
import { type FakeBucket, type FakeLogGroup, fakeBucket, fakeLogGroup } from "../../state/__fixtures__/fakes.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import { compositionOf, hasComposition } from "../composition.js";
import type { RunArtifacts } from "../lifecycle.js";
import type { StageDeps } from "../stages.js";
import { type CollectorMockOptions, EDGE_PROFILE, EDGE_ROLE, installCollectorMocks } from "./estate-collectors.js";
import { installDataServiceMocks } from "./estate-dataservices.js";
import { installIdentityMocks } from "./estate-identity.js";
import { installPolicyMocks } from "./estate-policies.js";
import { type DepthEstate, type ExposureEstate, installVulnMocks } from "./estate-vulns.js";
import {
  credentialReportCsv,
  type IamKeyPostureFixture,
  POSTURE_KEY_DATE,
  postureGroupPolicy,
} from "./iam-key-posture.js";

export const HUB = "123456789012";
// The organization's management account: not the hub (#9, product guidance), never in scope.
export const MANAGEMENT = "111111111111";
export const HOME_REGION = "us-east-1";
// The api workload's image: the organisation's own registry, pinned by digest, as a hardened estate runs it (V-023).
export const API_IMAGE = `${HUB}.dkr.ecr.${HOME_REGION}.amazonaws.com/api@sha256:${"a".repeat(64)}`;
export const CLUSTER = "reference-cluster";
export const HUB_SESSION = "eks-reference-wardensec-abc123";
export const HUB_ROLE_ARN = `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`;
export const HUB_ARN = `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/${HUB_SESSION}`;
export const CLUSTER_ARN = `arn:aws:eks:${HOME_REGION}:${HUB}:cluster/${CLUSTER}`;
export const POD_NAME = "wardensec-29281234-x1y2z";
// The console's endpoint (Scenario.edgeEnis): its load balancer in the home region, the description AWS writes on that
// load balancer's own interfaces, and the two ranges of its subnets.
export const ESTATE_EDGE = {
  alb_arn: `arn:aws:elasticloadbalancing:${HOME_REGION}:${HUB}:loadbalancer/app/wardensec-edge/0123456789abcdef`,
  alb_eni_description: "ELB app/wardensec-edge/0123456789abcdef",
  edge_subnet_cidrs: [...EDGE_CIDRS],
} as const;
export const TRAIL_ARN = `arn:aws:cloudtrail:${HOME_REGION}:${HUB}:trail/org-trail`;
export const TRAIL_LOG_GROUP_ARN = `arn:aws:logs:${HOME_REGION}:${HUB}:log-group:org-trail:*`;
// Plant-day objects (Scenario.plants): an out-of-org trust, a second key on svc-api, an access-entry grant.
export const PLANT = {
  EXTERNAL_ACCOUNT: "999999999999",
  ROLE_NAME: "vendor-access",
  ROLE_ID: "AROAEXAMPLEPLANT00001",
  ACCESS_KEY_ID: "AKIA" + "EXAMPLEPLANT0002",
  ACCESS_ENTRY_PRINCIPAL: `arn:aws:iam::${HUB}:role/incident-admin`,
} as const;
export const IMAGE_DIGEST = `sha256:${"b".repeat(64)}`;
export const T0 = Date.parse("2026-09-08T06:00:00Z");
export const DAY_MS = 24 * 3600 * 1000;

// This estate serves event history through LookupEvents. Only stream scenarios install Insights answers.
const HISTORY = "cloudtrail:\n  source: lookup\n";
export const UNROUTED_ESTATE_CONFIG_YAML = MINIMAL_CONFIG_YAML + HISTORY;
export const AUTO_ESTATE_CONFIG_YAML = `${MINIMAL_CONFIG_YAML}network:
  proxied_home_hosts: [${HUB}.s3-control.${HOME_REGION}.amazonaws.com]
`;
export const ESTATE_CONFIG_YAML = AUTO_ESTATE_CONFIG_YAML + HISTORY;

// The same estate with no slack block: console-only, this build's default and a supported end state. No channel, no
// pin, no bot token, and no push destination — the run is read in the state bucket, on the board and in the ledger.
export const CONSOLE_ONLY_ESTATE_CONFIG_YAML = `${CONSOLE_ONLY_CONFIG_YAML}${HISTORY}network:
  proxied_home_hosts: [${HUB}.s3-control.${HOME_REGION}.amazonaws.com]
`;

export const ENV: Readonly<Record<string, string>> = {
  AWS_REGION: HOME_REGION,
  AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials",
  WARDEN_CLUSTER_ARN: CLUSTER_ARN,
  WARDEN_IMAGE_DIGEST: IMAGE_DIGEST,
  HOSTNAME: POD_NAME,
};

// Virtual time: every wait in the collectors and the runner goes through this clock, so rate limits and
// credential-report polls cost nothing on the wall.
export class RunClock implements Clock {
  private t: number;
  constructor(start = T0) {
    this.t = start;
  }
  now(): number {
    return this.t;
  }
  sleep(ms: number): Promise<void> {
    this.t += Math.max(0, ms);
    return Promise.resolve();
  }
  advance(ms: number): void {
    this.t += ms;
  }
  iso(offsetMs = 0): string {
    return new Date(this.t + offsetMs).toISOString();
  }
}

// Deterministic bytes for run ids, salts and canary nonces: a hash stream over a counter.
export function deterministicRandom(seed = "estate"): (n: number) => Uint8Array {
  let counter = 0;
  return (n) => {
    const out = new Uint8Array(n);
    let filled = 0;
    while (filled < n) {
      const block = createHash("sha256").update(`${seed}:${counter}`).digest();
      counter += 1;
      const take = Math.min(block.length, n - filled);
      out.set(block.subarray(0, take), filled);
      filled += take;
    }
    return out;
  };
}

const iam = mockClient(IAMClient);
// every principal the simulator was asked about, in order, across the mocks' lifetime.
const simulated: string[] = [];
export function simulatedPrincipals(): readonly string[] {
  return simulated;
}
const ct = mockClient(CloudTrailClient);
const sts = mockClient(STSClient);
const account = mockClient(AccountClient);
// The hub's notice topic accepts what the push step publishes, as the deployed topic does (a topic that refused every
// publish would be a dead target, REPORT_UNDELIVERED after a day). What it was handed is kept for tests to read.
const sns = mockClient(SNSClient);
export const NOTICE_PUBLISHED: { subject: string; message: string }[] = [];
// The Notice topic's calls in the order the run made them: "list" for a subscription listing, "publish" for a publish.
export const NOTICE_CALLS: ("list" | "publish")[] = [];

const POSTURE_POLICY_ARN = `arn:aws:iam::${HUB}:policy/fixture-posture`;

// The digest renders the first 8 characters of an event id, so the counter leads the UUID.
function uuid(n: number): string {
  const hex = String(n).padStart(8, "0");
  return `${hex}-0000-4000-8000-${hex.padStart(12, "0")}`;
}

interface Row {
  EventId: string;
  EventName: string;
  ReadOnly: string;
  AccessKeyId?: string;
  EventTime: Date;
  EventSource: string;
  Username: string;
  Resources: { ResourceType?: string; ResourceName?: string }[];
  CloudTrailEvent: string;
}

function row(detail: TrailEvent, username: string): Row {
  return {
    EventId: detail.eventID,
    EventName: detail.eventName,
    ReadOnly: detail.readOnly === true ? "true" : "false",
    ...(detail.userIdentity?.accessKeyId === undefined ? {} : { AccessKeyId: detail.userIdentity.accessKeyId }),
    EventTime: new Date(detail.eventTime),
    EventSource: detail.eventSource,
    Username: username,
    Resources: [],
    CloudTrailEvent: JSON.stringify(detail),
  };
}

// The previous run's own footprint as the trail records it (C1h and witnesses).
function hubEvent(id: number, name: string, source: string, time: string): Row {
  return row(
    {
      eventVersion: "1.08",
      eventID: uuid(id),
      eventTime: time,
      eventName: name,
      eventSource: source,
      awsRegion: HOME_REGION,
      readOnly: true,
      sourceIPAddress: "10.0.1.5",
      userAgent: "wardensec/0.1.0 run/01J9Q0AAAAAAAAAAAAAAAAAAAA",
      recipientAccountId: HUB,
      userIdentity: {
        type: "AssumedRole",
        principalId: `AROAEXAMPLEHUB000000:${HUB_SESSION}`,
        arn: HUB_ARN,
        accountId: HUB,
        accessKeyId: "ASIA" + "EXAMPLE000000001",
        sessionContext: {
          sessionIssuer: {
            type: "Role",
            principalId: "AROAEXAMPLEHUB000000",
            arn: HUB_ROLE_ARN,
            accountId: HUB,
            userName: "Wardensec-Hub-ReadOnly",
          },
          attributes: { creationDate: time, mfaAuthenticated: "false" },
        },
      },
      requestParameters: {},
      responseElements: null,
    },
    HUB_SESSION,
  );
}

function writeEvents(clock: RunClock): Row[] {
  const t1 = clock.iso(-2 * 3600 * 1000);
  const t2 = clock.iso(-3 * 3600 * 1000);
  return [
    row(
      {
        eventVersion: "1.08",
        eventID: uuid(11),
        eventTime: t1,
        eventName: "PutBucketTagging",
        eventSource: "s3.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        sourceIPAddress: "203.0.113.10",
        userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
        recipientAccountId: HUB,
        userIdentity: {
          type: "IAMUser",
          principalId: "AIDAEXAMPLE0000000002",
          arn: `arn:aws:iam::${HUB}:user/alice`,
          accountId: HUB,
        },
        requestParameters: { bucketName: "app-assets" },
        responseElements: null,
      },
      "alice",
    ),
    row(
      {
        eventVersion: "1.08",
        eventID: uuid(12),
        eventTime: t2,
        eventName: "PutBucketPolicy",
        eventSource: "s3.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        sourceIPAddress: "203.0.113.11",
        userAgent: "APN/1.0 HashiCorp/1.0 Terraform/1.9.0",
        recipientAccountId: HUB,
        userIdentity: {
          type: "AssumedRole",
          principalId: "AROAEXAMPLEIAC000000:tf-apply",
          arn: `arn:aws:sts::${HUB}:assumed-role/iac-deploy/tf-apply`,
          accountId: HUB,
          sessionContext: {
            sessionIssuer: {
              type: "Role",
              arn: `arn:aws:iam::${HUB}:role/iac-deploy`,
              accountId: HUB,
              userName: "iac-deploy",
            },
          },
        },
        requestParameters: { bucketName: "app-assets" },
        responseElements: null,
      },
      "tf-apply",
    ),
  ];
}

type RegionOf = () => { config: { region: () => Promise<string> } };

const ADMIN_DOCUMENT = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
};

const LIST_BUCKETS_DOCUMENT = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: "s3:ListAllMyBuckets", Resource: "*" }],
};

export const APP_READ_ARN = `arn:aws:iam::${HUB}:policy/app-read`;
export const APP_READ_DOCUMENT = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "arn:aws:s3:::app-assets/*" }],
};

const VENDOR_TRUST = {
  Version: "2012-10-17",
  Statement: [
    { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${PLANT.EXTERNAL_ACCOUNT}:root` }, Action: "sts:AssumeRole" },
  ],
};

const ALICE = {
  type: "IAMUser",
  principalId: "AIDAEXAMPLE0000000002",
  arn: `arn:aws:iam::${HUB}:user/alice`,
  accountId: HUB,
  accessKeyId: "AKIA" + "EXAMPLEALICE0001",
};

function aliceEvent(
  id: number,
  name: string,
  source: string,
  time: string,
  request: Record<string, unknown>,
  extra: Partial<TrailEvent> = {},
): Row {
  return row(
    {
      eventVersion: "1.08",
      eventID: uuid(id),
      eventTime: time,
      eventName: name,
      eventSource: source,
      awsRegion: HOME_REGION,
      readOnly: false,
      sourceIPAddress: "203.0.113.10",
      userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
      recipientAccountId: HUB,
      userIdentity: ALICE,
      requestParameters: request,
      responseElements: null,
      ...extra,
    },
    "alice",
  );
}

// One planted management event per log-mode week-3 rule, all by a non-deployer in the home region: StopLogging on
// the org trail (V-002), CreateRole (V-003), CreateAccessKey on another user (V-004), CreateAccessEntry with
// system:masters (V-012), a root console sign-in without MFA (V-022) and a foreign account's user refused on
// CreateUser (V-017a).
function plantEvents(time: string): Row[] {
  return [
    aliceEvent(
      31,
      "StopLogging",
      "cloudtrail.amazonaws.com",
      time,
      { name: TRAIL_ARN },
      { resources: [{ type: "AWS::CloudTrail::Trail", ARN: TRAIL_ARN, accountId: HUB }] },
    ),
    aliceEvent(32, "CreateRole", "iam.amazonaws.com", time, {
      roleName: PLANT.ROLE_NAME,
      assumeRolePolicyDocument: JSON.stringify(VENDOR_TRUST),
    }),
    aliceEvent(
      33,
      "CreateAccessKey",
      "iam.amazonaws.com",
      time,
      { userName: "svc-api" },
      {
        responseElements: {
          accessKey: { accessKeyId: PLANT.ACCESS_KEY_ID, status: "Active", userName: "svc-api", createDate: time },
        },
      },
    ),
    aliceEvent(34, "CreateAccessEntry", "eks.amazonaws.com", time, {
      clusterName: CLUSTER,
      principalArn: PLANT.ACCESS_ENTRY_PRINCIPAL,
      kubernetesGroups: ["system:masters"],
      type: "STANDARD",
    }),
    row(
      {
        eventVersion: "1.08",
        eventID: uuid(35),
        eventTime: time,
        eventName: "ConsoleLogin",
        eventSource: "signin.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        sourceIPAddress: "203.0.113.12",
        userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
        recipientAccountId: HUB,
        userIdentity: { type: "Root", principalId: HUB, arn: `arn:aws:iam::${HUB}:root`, accountId: HUB },
        requestParameters: null,
        responseElements: { ConsoleLogin: "Success" },
        additionalEventData: { MFAUsed: "No", LoginTo: "https://console.aws.amazon.com/console/home" },
      },
      "root",
    ),
    row(
      {
        eventVersion: "1.08",
        eventID: uuid(36),
        eventTime: time,
        eventName: "CreateUser",
        eventSource: "iam.amazonaws.com",
        awsRegion: HOME_REGION,
        readOnly: false,
        sourceIPAddress: "198.51.100.77",
        userAgent: "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux#6.1 md/arch#x86_64 lang/python#3.11.4",
        recipientAccountId: HUB,
        errorCode: "AccessDenied",
        errorMessage: "User: arn:aws:iam::999999999999:user/probe is not authorized to perform: iam:CreateUser",
        userIdentity: {
          type: "IAMUser",
          principalId: "AIDAEXAMPLEPROBE00001",
          arn: `arn:aws:iam::${PLANT.EXTERNAL_ACCOUNT}:user/probe`,
          accountId: PLANT.EXTERNAL_ACCOUNT,
          accessKeyId: "AKIA" + "EXAMPLEPROBE0001",
        },
        requestParameters: { userName: "backup-admin" },
        responseElements: null,
      },
      "probe",
    ),
  ];
}

// A bench role made by a person (the admin session) between two scans, and the install's churn around it.
export const BENCH_ROLE_NAME = "wsbx-bench-b01";
const BENCH_WORKLOAD_TRUST = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: { AWS: `arn:aws:iam::${HUB}:role/app-role` }, Action: "sts:AssumeRole" }],
};
export const BENCH_ROLE_EVENT_ID = uuid(36);
const DEPLOY_ROLE_ARN = `arn:aws:iam::${HUB}:role/Wardensec-Deploy`;

function churnRow(n: number, time: string): Row {
  return row(
    {
      eventVersion: "1.08",
      eventID: uuid(100_000 + n),
      eventTime: time,
      eventName: "AttachRolePolicy",
      eventSource: "iam.amazonaws.com",
      awsRegion: HOME_REGION,
      readOnly: false,
      sourceIPAddress: "cloudformation.amazonaws.com",
      userAgent: "cloudformation.amazonaws.com",
      recipientAccountId: HUB,
      userIdentity: {
        type: "AssumedRole",
        invokedBy: "cloudformation.amazonaws.com",
        principalId: "AROAEXAMPLEDEPLOY000:AWSCloudFormation",
        arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Deploy/AWSCloudFormation`,
        accountId: HUB,
        accessKeyId: "ASIA" + "EXAMPLEDEPLOY001",
        sessionContext: {
          sessionIssuer: {
            type: "Role",
            principalId: "AROAEXAMPLEDEPLOY000",
            arn: DEPLOY_ROLE_ARN,
            accountId: HUB,
            userName: "Wardensec-Deploy",
          },
        },
      },
      requestParameters: { roleName: "Wardensec-Deploy", policyArn: `arn:aws:iam::${HUB}:policy/Wardensec-Deploy-1` },
      responseElements: null,
    },
    "AWSCloudFormation",
  );
}

// The previous full scan's IAM read, as its hub session made it a day before the clock.
function previousIamRead(clock: RunClock): Row {
  return hubEvent(21, C2_EVENT_NAME, "iam.amazonaws.com", clock.iso(-DAY_MS + 3 * 60_000));
}

const NETWORK_ROLE_ARN = `arn:aws:iam::${HUB}:role/cluster-vpc-cni`;

// A healthy home region's writes: the cluster's network role creating interfaces at an even pace on absolute time, so
// every run reads the same calls with the same ids. The fixed writes come first, as the newest page's.
function writeDayAnswer(
  day: NonNullable<Scenario["writeDay"]>,
  input: LookupEventsCommandInput,
  clock: RunClock,
): { Events: Row[]; NextToken?: string } {
  const step = Math.floor(3_600_000 / day.perHour);
  const from = input.StartTime?.getTime() ?? 0;
  const to = Math.min(input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY, clock.now());
  const newest = Math.floor(to / step);
  const oldest = Math.ceil(from / step);
  const page = Number(input.NextToken ?? "0");
  const rows: Row[] = page === 0 ? writeEvents(clock).filter((r) => r.EventTime.getTime() >= from) : [];
  for (let slot = newest - page * 50, i = 0; i < 50 && slot >= oldest; slot -= 1, i += 1) {
    const at = new Date(slot * step).toISOString();
    rows.push(
      row(
        {
          eventVersion: "1.08",
          eventID: uuid(50_000_000 + (slot % 40_000_000)),
          eventTime: at,
          eventName: "CreateNetworkInterface",
          eventSource: "ec2.amazonaws.com",
          awsRegion: HOME_REGION,
          readOnly: false,
          sourceIPAddress: "10.0.3.7",
          userAgent: "aws-sdk-go-v2/1.30.0 api/ec2",
          recipientAccountId: HUB,
          userIdentity: {
            type: "AssumedRole",
            principalId: "AROAEXAMPLECNI000000:node-1",
            arn: `arn:aws:sts::${HUB}:assumed-role/cluster-vpc-cni/node-1`,
            accountId: HUB,
            sessionContext: {
              sessionIssuer: { type: "Role", arn: NETWORK_ROLE_ARN, accountId: HUB, userName: "cluster-vpc-cni" },
            },
          },
          requestParameters: { subnetId: "subnet-0example" },
          responseElements: null,
        },
        "node-1",
      ),
    );
  }
  const more = newest - (page + 1) * 50 >= oldest;
  return { Events: rows, ...(more ? { NextToken: String(page + 1) } : {}) };
}

// A busy home region: each named call logged once a minute (or every `everyMs`) by an application's session (or, `own`,
// the install's own read session), newest first, 50 to a page.
function busyAnswer(
  name: string,
  n: number,
  input: LookupEventsCommandInput,
  clock: RunClock,
  own = false,
  everyMs = 60_000,
): { Events: Row[]; NextToken?: string } {
  const from = input.StartTime?.getTime() ?? 0;
  const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
  const newest = Math.floor(Math.min(to, clock.now()) / everyMs) * everyMs;
  const page = Number(input.NextToken ?? "0");
  const rows: Row[] = [];
  for (let at = newest - page * 50 * everyMs, i = 0; i < 50 && at >= from; at -= everyMs, i += 1) {
    rows.push(
      row(
        {
          eventVersion: "1.08",
          eventID: uuid(20_000_000 + n * 1_000_000 + (Math.floor(at / everyMs) % 1_000_000)),
          eventTime: new Date(at).toISOString(),
          eventName: name,
          eventSource: "ssm.amazonaws.com",
          awsRegion: HOME_REGION,
          readOnly: true,
          sourceIPAddress: "10.0.0.1",
          userAgent: "aws-sdk-js/3.0.0",
          recipientAccountId: HUB,
          userIdentity: own
            ? {
                type: "AssumedRole",
                principalId: `AROAEXAMPLEHUB000000:${HUB_SESSION}`,
                arn: HUB_ARN,
                accountId: HUB,
                accessKeyId: "ASIA" + "EXAMPLE000000001",
                sessionContext: {
                  sessionIssuer: {
                    type: "Role",
                    arn: HUB_ROLE_ARN,
                    accountId: HUB,
                    userName: "Wardensec-Hub-ReadOnly",
                  },
                },
              }
            : {
                type: "AssumedRole",
                principalId: "AROAEXAMPLEAPP000000:app",
                arn: `arn:aws:sts::${HUB}:assumed-role/app/app`,
                accountId: HUB,
                accessKeyId: "ASIA" + "EXAMPLEAPP000001",
              },
          requestParameters: null,
          responseElements: null,
        },
        own ? HUB_SESSION : "app",
      ),
    );
  }
  const last = newest - (page + 1) * 50 * everyMs;
  return { Events: rows, ...(last >= from && rows.length === 50 ? { NextToken: String(page + 1) } : {}) };
}

function benchAnswer(
  bench: NonNullable<Scenario["bench"]>,
  key: string,
  input: LookupEventsCommandInput,
  clock: RunClock,
): { Events: Row[]; NextToken?: string } | null {
  const from = input.StartTime?.getTime() ?? 0;
  const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
  const at = Date.parse(bench.at);
  if (key === "EventName=CreateRole") {
    const made = aliceEvent(
      36,
      "CreateRole",
      "iam.amazonaws.com",
      bench.at,
      {
        roleName: BENCH_ROLE_NAME,
        assumeRolePolicyDocument: JSON.stringify(bench.roleId === undefined ? VENDOR_TRUST : BENCH_WORKLOAD_TRUST),
      },
      bench.roleId === undefined
        ? {}
        : {
            responseElements: {
              role: {
                roleName: BENCH_ROLE_NAME,
                roleId: bench.roleId,
                arn: `arn:aws:iam::${HUB}:role/${BENCH_ROLE_NAME}`,
              },
            },
          },
    );
    return { Events: at >= from && at <= to ? [made] : [] };
  }
  if (key === "ReadOnly=false") {
    // Every 15 minutes the install service re-attaches its deploy policies: newest first, 50 to a page.
    const page = Number(input.NextToken ?? "0");
    const rows = Array.from({ length: bench.churn }, (_, i) => churnRow(i, new Date(at - i * 60_000).toISOString()));
    const kept = rows.filter((r) => r.EventTime.getTime() >= from && r.EventTime.getTime() <= to);
    const next = (page + 1) * 50 < kept.length;
    return { Events: kept.slice(page * 50, (page + 1) * 50), ...(next ? { NextToken: String(page + 1) } : {}) };
  }
  if (key.startsWith("EventName=")) {
    clock.advance(bench.pageCostMs);
    return { Events: [] };
  }
  return null;
}

// An IAM enumeration burst: a person lists the account's IAM fifteen ways in five minutes with the CLI, and the
// install's own read session lists the same names in the same minutes. Only the person's listings are an enumeration.
export const IAM_BURST_NAMES = [
  "GetAccountAuthorizationDetails",
  "ListUsers",
  "ListRoles",
  "ListPolicies",
  "ListGroups",
  "ListAttachedUserPolicies",
  "ListAttachedRolePolicies",
  "ListUserPolicies",
  "ListRolePolicies",
  "ListGroupsForUser",
  "ListAccessKeys",
  "ListMFADevices",
  "ListInstanceProfiles",
  "GetAccountSummary",
  "ListAccountAliases",
] as const;
export const IAM_BURST_FIRST_ID = 400_000;

export interface IamBurst {
  readonly at: string;
  // The names the person lists, in order; absent, all fifteen.
  readonly names?: readonly string[];
  // The person lists from the console in a browser, with console credentials.
  readonly console?: boolean;
}

const CONSOLE_CALL: Partial<TrailEvent> = {
  readOnly: true,
  userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
  sessionCredentialFromConsole: "true",
} as Partial<TrailEvent>;

function iamBurstAnswer(burst: IamBurst, key: string, input: LookupEventsCommandInput): { Events: Row[] } | null {
  const i = IAM_BURST_NAMES.findIndex((n) => key === `EventName=${n}`);
  if (i < 0) return null;
  const burstAt = burst.at;
  const name = IAM_BURST_NAMES[i] as string;
  const time = new Date(Date.parse(burstAt) + i * 20_000).toISOString();
  const from = input.StartTime?.getTime() ?? 0;
  const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
  if (Date.parse(time) < from || Date.parse(time) > to) return { Events: [] };
  const own = hubEvent(IAM_BURST_FIRST_ID + 100 + i, name, "iam.amazonaws.com", time);
  if (burst.names !== undefined && !burst.names.includes(name)) return { Events: [own] };
  const how = burst.console === true ? CONSOLE_CALL : { readOnly: true };
  const person = aliceEvent(IAM_BURST_FIRST_ID + i, name, "iam.amazonaws.com", time, {}, how);
  return { Events: [person, own] };
}

// Within five minutes before `at`: a person's session reads twelve secrets, the install's sync role twelve, and a
// rotation function one secret fifteen times. CloudTrail-shaped GetSecretValue records, newest first.
export const SECRET_READERS = {
  person: { role: "AWSReservedSSO_Admin_0a1b2c3d4e5f6a7b", session: "bench-admin", base: 200_000 },
  install: { role: "wardensec-secrets-reader", session: "1730000000000000000", base: 210_000 },
  rotation: { role: "rotate-db-credentials", session: "rotate-db-credentials", base: 220_000 },
  // A customer's own sync controller: the same twelve secrets every hour, a new session each time.
  controller: { role: "external-secrets-sync", session: "1720000000000000000", base: 300_000 },
} as const;
export type SecretReader = keyof typeof SECRET_READERS;
export const secretReadEventId = (who: SecretReader, n: number): string => uuid(SECRET_READERS[who].base + n);

function secretRead(who: SecretReader, n: number, secret: string, time: string, session?: string): Row {
  const r = { ...SECRET_READERS[who], ...(session === undefined ? {} : { session }) };
  const arn = `arn:aws:secretsmanager:${HOME_REGION}:${HUB}:secret:${secret}-AbCdEf`;
  return row(
    {
      eventVersion: "1.09",
      eventID: secretReadEventId(who, n),
      eventTime: time,
      eventName: "GetSecretValue",
      eventSource: "secretsmanager.amazonaws.com",
      awsRegion: HOME_REGION,
      readOnly: true,
      sourceIPAddress: who === "person" ? "198.51.100.23" : "10.0.2.15",
      userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
      recipientAccountId: HUB,
      userIdentity: {
        type: "AssumedRole",
        principalId: `AROAEXAMPLESECRETS${r.base}:${r.session}`,
        arn: `arn:aws:sts::${HUB}:assumed-role/${r.role}/${r.session}`,
        accountId: HUB,
        accessKeyId: "ASIA" + "EXAMPLESECRETS01",
        sessionContext: {
          sessionIssuer: {
            type: "Role",
            principalId: `AROAEXAMPLESECRETS${r.base}`,
            arn: `arn:aws:iam::${HUB}:role/${r.role}`,
            accountId: HUB,
            userName: r.role,
          },
          ...(who === "install" || who === "controller"
            ? { webIdFederationData: { federatedProvider: "oidc.eks.amazonaws.com" } }
            : {}),
          attributes: { creationDate: time, mfaAuthenticated: "false" },
        },
      },
      requestParameters: { secretId: arn },
      responseElements: null,
      resources: [{ accountId: HUB, type: "AWS::SecretsManager::Secret", ARN: arn }],
    },
    r.session,
  );
}

function secretBurstRows(at: string, controllerFrom?: string): Row[] {
  const end = Date.parse(at);
  const t = (i: number, n: number) => new Date(end - (n - 1 - i) * 20_000).toISOString();
  const start = controllerFrom === undefined ? null : Date.parse(controllerFrom);
  // Seventy-two hourly refreshes from `controllerFrom`, each within thirty-six seconds.
  const controller =
    start === null
      ? []
      : Array.from({ length: 72 * 12 }, (_, k) => {
          const [h, i] = [Math.floor(k / 12), k % 12];
          const time = new Date(start + h * 3_600_000 + i * 3_000).toISOString();
          return secretRead("controller", k, `sync/${i}`, time, String(1720000000000000000n + BigInt(h)));
        });
  const rows = [
    ...controller,
    ...Array.from({ length: 12 }, (_, i) => secretRead("person", i, `app/${i}`, t(i, 12))),
    ...Array.from({ length: 12 }, (_, i) => secretRead("install", i, `wardensec/${i}`, t(i, 12))),
    ...Array.from({ length: 15 }, (_, i) => secretRead("rotation", i, "db/credentials", t(i, 15))),
  ];
  return rows.sort((a, b) => b.EventTime.getTime() - a.EventTime.getTime());
}

function attribute(input: LookupEventsCommandInput): string {
  const a = input.LookupAttributes?.[0];
  return `${a?.AttributeKey}=${a?.AttributeValue}`;
}

export interface Scenario {
  iamDenied: boolean;
  iamRoles?: RoleDetail[];
  iamKeyPosture?: IamKeyPostureFixture;
  // One account, a plain member of an organization it does not manage, the way a single-account install sits: every
  // organization-wide read refused, the organization's Identity Center instance owned by the management account (or,
  // `idcOwner: "hub"`, by the hub itself, where the refusal is a real denial), and the cluster's control-plane logs off.
  // `idcDelegated`: the hub is the instance's delegated administrator, so its permission sets read.
  // `idcFails`: the instance's permission-set listing fails with a server error instead.
  singleAccount?: { idcOwner: "management" | "hub"; idcDelegated?: boolean; idcFails?: boolean };
  // the npm package Inspector reports on the home region's Lambda function (estate-vulns.ts); absent, none.
  vulnNpm?: { name: string; version: string };
  // the scanner's deeper sources in the home region (estate-vulns.ts DepthEstate); absent, none of them.
  vulnDepth?: DepthEstate;
  // the exposure estate (estate-vulns.ts ExposureEstate): an edge instance with a public address and an admin role beside
  // the batch job, both with the same flaw reported by Inspector; absent, none of it.
  vulnExposure?: ExposureEstate;
  // An estate whose config names no proxied home host: the run binds no S3 Control client and the account-PAB read is a
  // declared gap. The e2e picks the config; the mocks are the same.
  s3ControlUnrouted: boolean;
  // The S3 Control host answers a not-all-true account PAB: V-015a's account clause input. The plant day sets it.
  accountPabPartial: boolean;
  // The week-3 plant day: one planted case per week-3 rule, every one NEW on the day it is switched on.
  plants: boolean;
  // With the plants: a second role the planted vendor account may assume (the authority e2e's quiet past its ceiling).
  secondVendorRole?: boolean;
  // The signing key's own policy refuses DescribeKey: a declared gap on an OK kms receipt with that key as its
  // member, the shape the differ joins on.
  kmsRefusedKey: boolean;
  // the home region's Identity Center and secret stores hold V-028's and V-040's planted cases (estate-identity.ts).
  // Off, every region answers empty.
  identityPlants?: boolean;
  // the home region holds V-023's and V-024's planted cases (estate-policies.ts): a public ECR repository with mutable
  // tags and a Config recorder that is not recording. Off, every region answers empty.
  policyPlants?: boolean;
  // the home region holds the managed data services of estate-dataservices.ts (a cache security update, a search
  // update, a deprecated Kafka version); `dataDeny` refuses one of them everywhere. Off, every region answers empty.
  dataPlants?: boolean;
  dataDeny?: "elasticache" | "opensearch";
  // the Defend undo ledger reads as empty (estate-collectors.ts emptyDefendLedger); off, it is unanswered.
  emptyDefendLedger?: boolean;
  // what of Defend stands: its two roles (each trusting only the verifier, or the act role wider), and a healthy
  // verifier tick a minute before the run. Absent, no Defend role exists and the verifier never ticked.
  defendStands?: { readonly roles: boolean; readonly tick: boolean; readonly wideAct?: boolean };
  // when IAM created the hub's Wardensec-Defend-Verifier, the first role A17's stack creates after the readback
  // (ISO); absent, no such role. With it, the resident cluster holds the gate stack's own access entry, as an install
  // that ran A17 does.
  defendVerifierAt?: string;
  // Defend's confirmation topic's e-mail subscription as the scanner lists it; absent, the listing answers nothing.
  confirmSubscription?: "pending" | "confirmed" | "refused";
  // The Notice topic answers a publish with no message ID, as a reply that proves no acceptance.
  noticeWithoutMessageId?: true;
  // a person's new role in the home region at `at` (ISO), behind the install's own churn: `churn` of its
  // AttachRolePolicy writes in the write sample, and every other named lookup there costing `pageCostMs` of the clock,
  // so the slices run out of time before `rest` reaches the identity names.
  bench?: { readonly at: string; readonly churn: number; readonly pageCostMs: number; readonly roleId?: string };
  // CloudTrail's event history in the home region beyond the fixed rows: each record answers a lookup by its name in
  // the asked window, as a call the account made answers every later read of that window.
  history?: TrailEvent[];
  lookupDeniedNames?: readonly string[];
  historyPageSize?: number;
  syncRole?: { name: string; id: string; created: Date };
  regionalHistory?: boolean;
  historyDenied?: { name: string; afterPages: number };
  // The account's trails, by name, each multi-region and homed in the home region, and what its selectors record;
  // absent, the one organization trail. Each trail's status follows the history's calls that name it.
  trails?: readonly { readonly name: string; readonly records: "management" | "data" }[];
  // The write sample cut short by the account's LookupEvents quota (another reader spent it): its first page holds the
  // writes at or after this time (ISO), newest first, and the next page is refused as throttled. Named-family lookups
  // still read the whole window, as they do when only the sample is starved.
  writesThrottledBefore?: string;
  // When the install's deploy and gate roles were created (ISO); absent, the account holds neither.
  installRolesAt?: string;
  installDeployRole?: "Wardensec-Deploy" | "Wardensec-DeployV2";
  // The home cluster's audit rows beyond the fixed ones, by query, as Logs Insights renders them; absent, none.
  eksAudit?: CollectorMockOptions["eksAudit"];
  trailStream?: CollectorMockOptions["trailStream"];
  originInWest?: boolean;
  // The private address the home instance holds as the cluster's node; absent, none.
  nodeAddress?: string;
  // The console's endpoint subnets in the home region and every interface in them (ESTATE_EDGE): the runs' config names
  // the load balancer and the two ranges. Absent, the install has no console endpoint.
  edgeEnis?: CollectorMockOptions["edgeEnis"];
  // When GuardDuty last saw the activity of the estate's credential finding (ISO); absent, the fixture's own time.
  guardDutySeenAt?: CollectorMockOptions["guardDutySeenAt"];
  guardDutyInstanceActivity?: CollectorMockOptions["guardDutyInstanceActivity"];
  guardDutyWorkload?: CollectorMockOptions["guardDutyWorkload"];
  edgeLaunchTime?: CollectorMockOptions["edgeLaunchTime"];
  // A person's IAM listings in the home region (when, which names, from where); absent, nobody lists IAM.
  iamBurst?: IamBurst;
  // The secret-read bench (secretBurstRows): its reads end at `at` (ISO), in the home region.
  secretBurst?: { readonly at: string; readonly controllerFrom?: string };
  // Event names the home region logs once a minute, more than the per-name page cap reads in the 25 h window.
  busy?: readonly string[];
  // Event names an application calls every `everyMs` in the home region, more than the read's time holds in the 25 h
  // window. Each of their pages costs `pageCostMs` of the clock, so that time ends after a few hundred pages and the
  // run stays small.
  flooded?: {
    readonly names: readonly string[];
    readonly everyMs: number;
    readonly pageCostMs: number;
    readonly roleId?: string;
  };
  // The home region's steady writes beside the fixed ones: `perHour` a cluster's network role makes, evenly spaced,
  // newest first, 50 to a page (writeDayAnswer).
  writeDay?: { readonly perHour: number };
  // Calls the previous run's hub session made after its IAM read, as a lookup by that session answers them first.
  sessionTail?: number;
  // The previous run's IAM read is not in the event history (the trail lost it): no lookup answers it.
  iamReadMissing?: boolean;
  // Milliseconds the full scan's first wave takes (once per scan, in its credential report), so its events reads start
  // as late in the collection step as a live estate's do; absent, the first wave costs nothing.
  firstWaveMs?: number;
  // The same, logged by the install's own read session: rows that do not spend a name's page cap.
  ownBusy?: readonly string[];
  // When the plants happened (ISO): stamped by installAwsMocks on the first run with `plants`, two hours before
  // that run, so the planted management events fall out of the 25 h lookup window a day later like real ones.
  planted_at?: string;
}

/** The deploy role (CloudFormation's only) and the gate role, as the base and gate stacks create them at `at`. */
function installRoles(at: string, deployRole: NonNullable<Scenario["installDeployRole"]> = "Wardensec-Deploy") {
  const trust = (service: string) =>
    encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { Service: service }, Action: "sts:AssumeRole" }],
      }),
    );
  return [
    [deployRole, "cloudformation.amazonaws.com"],
    ["Wardensec-Gate", "lambda.amazonaws.com"],
  ].map(([name, service], i) => ({
    RoleName: name,
    RoleId: `AROAEXAMPLEINSTALL00${i}`,
    Arn: `arn:aws:iam::${HUB}:role/${name}`,
    Path: "/",
    CreateDate: new Date(at),
    AssumeRolePolicyDocument: trust(service as string),
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
  }));
}

const DEFEND_ROLES = ["Wardensec-Defend-Act", "Wardensec-Defend-K8s"] as const;

/** The roles wardensec-member-defend creates, when the scenario says they stand. */
function defendRoles(scenario: Scenario, clock: RunClock) {
  const stands = scenario.defendStands;
  if (stands?.roles !== true) return [];
  const verifier = `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`;
  return DEFEND_ROLES.map((name, i) => ({
    RoleName: name,
    RoleId: `AROAEXAMPLEDEFEND000${i}`,
    Arn: `arn:aws:iam::${HUB}:role/${name}`,
    Path: "/",
    CreateDate: new Date(clock.now() - 3600_000),
    AssumeRolePolicyDocument: encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: {
              AWS: stands.wideAct === true && i === 0 ? `arn:aws:iam::${HUB}:root` : verifier,
            },
            Action: "sts:AssumeRole",
          },
        ],
      }),
    ),
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
  }));
}

/** The hub's verifier role as A17's stack creates it, at the time the scenario says. */
function verifierRole(at: string) {
  return {
    RoleName: "Wardensec-Defend-Verifier",
    RoleId: "AROAEXAMPLEVERIFIER0",
    Arn: `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`,
    Path: "/",
    CreateDate: new Date(at),
    AssumeRolePolicyDocument: encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole" }],
      }),
    ),
    AttachedManagedPolicies: [],
    RolePolicyList: [],
    InstanceProfileList: [],
  };
}

export function installAwsMocks(clock: RunClock, scenario: Scenario): void {
  iam.reset();
  ct.reset();
  sts.reset();
  account.reset();
  sns.reset();
  NOTICE_PUBLISHED.length = 0;
  NOTICE_CALLS.length = 0;
  sns.on(PublishCommand).callsFake((input: { Subject?: string; Message?: string }) => {
    NOTICE_PUBLISHED.push({ subject: input.Subject ?? "", message: input.Message ?? "" });
    NOTICE_CALLS.push("publish");
    return scenario.noticeWithoutMessageId === true ? {} : { MessageId: `m-${NOTICE_PUBLISHED.length}` };
  });
  const { org: iamPostureOrg } = scenario.iamKeyPosture ?? {};
  installCollectorMocks(
    {
      hub: HUB,
      management: MANAGEMENT,
      home: HOME_REGION,
      cluster: CLUSTER,
      clusterArn: CLUSTER_ARN,
      plants: scenario.plants,
      exposure: scenario.vulnExposure !== undefined,
      exposureFront: scenario.vulnExposure?.fronted === true,
    },
    // V-015a's plant reaches the collectors through the S3 Control route, not the seam it was written against.
    {
      accountPabPartial: scenario.accountPabPartial || scenario.plants,
      kmsRefusedKey: scenario.kmsRefusedKey,
      rdsPending: scenario.dataPlants === true,
      emptyDefendLedger: scenario.emptyDefendLedger === true,
      ...(scenario.defendStands?.tick === true ? { defendTickAt: clock.now() - 60_000 } : {}),
      ...(scenario.defendVerifierAt === undefined ? {} : { gateAccessEntry: true }),
      ...(scenario.trailStream === undefined ? {} : { trailStream: scenario.trailStream }),
      originInWest: scenario.originInWest === true,
      ...(scenario.eksAudit === undefined ? {} : { eksAudit: scenario.eksAudit }),
      ...(scenario.nodeAddress === undefined ? {} : { nodeAddress: scenario.nodeAddress }),
      ...(scenario.edgeEnis === undefined ? {} : { edgeEnis: scenario.edgeEnis }),
      ...(scenario.guardDutyInstanceActivity === undefined
        ? {}
        : { guardDutyInstanceActivity: scenario.guardDutyInstanceActivity }),
      ...(scenario.guardDutyWorkload === undefined ? {} : { guardDutyWorkload: scenario.guardDutyWorkload }),
      ...(scenario.vulnDepth?.ecsReach === undefined ? {} : { ecsReach: scenario.vulnDepth.ecsReach }),
      ...(scenario.edgeLaunchTime === undefined ? {} : { edgeLaunchTime: scenario.edgeLaunchTime }),
      ...(scenario.guardDutySeenAt === undefined ? {} : { guardDutySeenAt: scenario.guardDutySeenAt }),
      ...(scenario.singleAccount === undefined ? {} : { orgMember: true, clusterLogsOff: true }),
      orgStandalone: scenario.iamKeyPosture !== undefined && iamPostureOrg === undefined,
      ...(iamPostureOrg === undefined ? {} : { iamPostureOrg }),
    },
  );

  installDataServiceMocks(
    { hub: HUB, home: HOME_REGION, plants: scenario.dataPlants === true },
    scenario.dataDeny === undefined ? {} : { deny: scenario.dataDeny },
  );
  const policies = {
    hub: HUB,
    home: HOME_REGION,
    plants: scenario.policyPlants === true,
    front: scenario.vulnExposure?.fronted === true,
  };
  installIdentityMocks(
    {
      hub: HUB,
      home: HOME_REGION,
      plants: scenario.identityPlants === true,
      ...(scenario.singleAccount === undefined
        ? {}
        : scenario.singleAccount.idcFails === true
          ? { failingOwner: scenario.singleAccount.idcOwner === "hub" ? HUB : MANAGEMENT }
          : scenario.singleAccount.idcDelegated === true
            ? { delegatedOwner: MANAGEMENT }
            : { refusedInstanceOwner: scenario.singleAccount.idcOwner === "hub" ? HUB : MANAGEMENT }),
    },
    policies,
  );
  installPolicyMocks(policies);
  installVulnMocks({
    hub: HUB,
    home: HOME_REGION,
    ...(scenario.vulnNpm === undefined ? {} : { npm: scenario.vulnNpm }),
    ...(scenario.vulnDepth === undefined ? {} : { depth: scenario.vulnDepth }),
    ...(scenario.vulnExposure === undefined ? {} : { exposure: scenario.vulnExposure }),
  });
  // no topic exists unless a scenario plants one (the resource-policy collector lists them).
  sns.on(ListTopicsCommand).resolves({ Topics: [] });
  sns.on(GetTopicAttributesCommand).resolves({ Attributes: {} });
  const confirm = scenario.confirmSubscription;
  if (confirm === "refused") {
    const e = Object.assign(new Error("not authorized"), { name: "AuthorizationErrorException" });
    sns.on(ListSubscriptionsByTopicCommand).rejects(e);
  } else if (confirm !== undefined)
    sns.on(ListSubscriptionsByTopicCommand).resolves({
      Subscriptions: [
        {
          Protocol: "email",
          SubscriptionArn:
            confirm === "confirmed"
              ? `arn:aws:sns:${HOME_REGION}:${HUB}:wardensec-defend-confirm:0c0f`
              : "PendingConfirmation",
        },
      ],
    });

  const noticeTopic = `arn:aws:sns:${HOME_REGION}:${HUB}:wardensec-notice`;
  if (confirm !== "refused") {
    sns.on(ListSubscriptionsByTopicCommand, { TopicArn: noticeTopic }).callsFake(() => {
      NOTICE_CALLS.push("list");
      return {
        Subscriptions: [
          {
            Protocol: "email",
            TopicArn: noticeTopic,
            Endpoint: "owner@example.com",
            SubscriptionArn:
              confirm === "pending" ? "PendingConfirmation" : `${noticeTopic}:11111111-1111-4111-8111-111111111111`,
          },
        ],
      };
    });
  }

  sts
    .on(GetCallerIdentityCommand)
    .resolves({ Arn: HUB_ARN, Account: HUB, UserId: `AROAEXAMPLEHUB000000:${HUB_SESSION}` });
  account.on(ListRegionsCommand).resolves({
    Regions: STATIC_REGIONS.map((r) => ({ RegionName: r, RegionOptStatus: "ENABLED_BY_DEFAULT" as const })),
  });

  // Defend's roles by name (the hourly check's light read); any other name answers as before.
  const noRole = () => Object.assign(new Error("role not found"), { name: "NoSuchEntityException" });
  iam.on(GetRoleCommand).callsFake((input: { RoleName?: string }) => {
    const name = input.RoleName ?? "";
    if (name === "Wardensec-Defend-Verifier") {
      if (scenario.defendVerifierAt === undefined) throw noRole();
      return { Role: { ...verifierRole(scenario.defendVerifierAt), AssumeRolePolicyDocument: undefined } };
    }
    if (name === "Wardensec-Hub-ReadOnly") throw noRole();
    if (!(DEFEND_ROLES as readonly string[]).includes(name)) return undefined;
    if (scenario.defendStands?.roles !== true) throw noRole();
    return { Role: { RoleName: name, Path: "/", Arn: `arn:aws:iam::${HUB}:role/${name}` } };
  });
  const gaad = iam.on(GetAccountAuthorizationDetailsCommand);
  const posture = scenario.iamKeyPosture;
  if (scenario.plants && scenario.planted_at === undefined) scenario.planted_at = clock.iso(-2 * 3600 * 1000);
  const plantTime = scenario.planted_at ?? clock.iso(-2 * 3600 * 1000);
  if (scenario.iamDenied) gaad.rejects(accessDenied());
  else {
    gaad.resolves({
      UserDetailList: [
        {
          UserName: "svc-api",
          UserId: posture?.userCreated === undefined ? "AIDAEXAMPLE0000000001" : "AIDAEXAMPLE0000000011",
          Arn: `arn:aws:iam::${HUB}:user${posture?.userPath ?? "/"}${posture?.userArnName ?? "svc-api"}`,
          Path: posture?.userPath ?? "/",
          CreateDate: new Date(posture?.userCreated ?? "2021-01-01T00:00:00Z"),
          GroupList: (posture?.groupList ?? []) as string[],
          AttachedManagedPolicies: [
            ...(posture === undefined
              ? [{ PolicyName: "ReadOnlyAccess", PolicyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" }]
              : []),
            ...(posture?.unreadAttachment ? [{ PolicyArn: `arn:aws:iam::${HUB}:policy/unread-policy` }] : []),
          ],
          // Plant (V-010): a hand-written *:* inline policy on the programmatic user.
          UserPolicyList:
            posture?.policies.map((policy, i) => ({
              PolicyName: `fixture-posture-${i}`,
              PolicyDocument: encodeURIComponent(JSON.stringify(policy)),
            })) ??
            (scenario.plants
              ? [{ PolicyName: "admin-inline", PolicyDocument: encodeURIComponent(JSON.stringify(ADMIN_DOCUMENT)) }]
              : []),
          Tags: [{ Key: "team", Value: "platform" }],
        },
        {
          UserName: "alice",
          UserId: "AIDAEXAMPLE0000000002",
          Arn: `arn:aws:iam::${HUB}:user/alice`,
          Path: "/",
          CreateDate: new Date("2021-06-01T00:00:00Z"),
          GroupList: ["readers"],
          AttachedManagedPolicies: [],
          UserPolicyList: [],
        },
      ],
      // A group the run reads: its member's grants are decided, so no group marker reaches the board.
      GroupDetailList: [
        {
          GroupName: "readers",
          GroupId: "AGPAEXAMPLE0000000001",
          Arn: `arn:aws:iam::${HUB}:group/readers`,
          Path: "/",
          CreateDate: new Date("2021-06-01T00:00:00Z"),
          AttachedManagedPolicies: posture?.groupPolicy === undefined ? [] : [{ PolicyArn: POSTURE_POLICY_ARN }],
          GroupPolicyList: [
            { PolicyName: "list-buckets", PolicyDocument: encodeURIComponent(JSON.stringify(LIST_BUCKETS_DOCUMENT)) },
          ],
        },
      ],
      RoleDetailList: [
        ...(scenario.iamRoles ?? []),
        ...(scenario.syncRole === undefined
          ? []
          : [
              {
                RoleName: scenario.syncRole.name,
                RoleId: scenario.syncRole.id,
                Arn: `arn:aws:iam::${HUB}:role/${scenario.syncRole.name}`,
                Path: "/",
                CreateDate: scenario.syncRole.created,
                AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: [] })),
                AttachedManagedPolicies: [],
                RolePolicyList: [],
                InstanceProfileList: [],
                RoleLastUsed: {},
              },
            ]),
        {
          RoleName: "app-role",
          RoleId: "AROAEXAMPLE0000000009",
          Arn: `arn:aws:iam::${HUB}:role/app-role`,
          Path: "/",
          CreateDate: new Date("2022-01-01T00:00:00Z"),
          AssumeRolePolicyDocument: encodeURIComponent(
            JSON.stringify({
              Version: "2012-10-17",
              Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
            }),
          ),
          AttachedManagedPolicies: [],
          RolePolicyList: [],
          InstanceProfileList: [],
          // GAAD always answers last use; the instance on the association uses the role every hour.
          RoleLastUsed: { LastUsedDate: new Date(clock.now() - 3600_000), Region: HOME_REGION },
        },
        // The exposure estate's edge role: AdministratorAccess, held by the edge instance's profile.
        ...(scenario.vulnExposure === undefined
          ? []
          : [
              {
                RoleName: EDGE_ROLE,
                RoleId: "AROAEXAMPLE0000000010",
                Arn: `arn:aws:iam::${HUB}:role/${EDGE_ROLE}`,
                Path: "/",
                CreateDate: new Date("2022-01-01T00:00:00Z"),
                AssumeRolePolicyDocument: encodeURIComponent(
                  JSON.stringify({
                    Version: "2012-10-17",
                    Statement: [
                      { Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" },
                    ],
                  }),
                ),
                AttachedManagedPolicies: [
                  { PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
                ],
                RolePolicyList: [],
                InstanceProfileList: [],
                RoleLastUsed: { LastUsedDate: new Date(clock.now() - 3600_000), Region: HOME_REGION },
              },
            ]),
        // Plant (V-003 + V-009): a role created by alice (the CreateRole event joins on CreateDate) trusting an
        // account outside the organization without an ExternalId.
        ...(scenario.plants
          ? [
              {
                RoleName: PLANT.ROLE_NAME,
                RoleId: PLANT.ROLE_ID,
                Arn: `arn:aws:iam::${HUB}:role/${PLANT.ROLE_NAME}`,
                Path: "/",
                CreateDate: new Date(plantTime),
                AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify(VENDOR_TRUST)),
                AttachedManagedPolicies: [],
                RolePolicyList: [],
                InstanceProfileList: [],
              },
            ]
          : []),
        ...(scenario.bench?.roleId === undefined
          ? []
          : [
              {
                RoleName: BENCH_ROLE_NAME,
                RoleId: scenario.bench.roleId,
                Arn: `arn:aws:iam::${HUB}:role/${BENCH_ROLE_NAME}`,
                Path: "/",
                CreateDate: new Date(scenario.bench.at),
                AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify(BENCH_WORKLOAD_TRUST)),
                AttachedManagedPolicies: [{ PolicyName: "app-read", PolicyArn: APP_READ_ARN }],
                RolePolicyList: [],
                InstanceProfileList: [],
              },
            ]),
        ...defendRoles(scenario, clock),
        ...(scenario.defendVerifierAt === undefined ? [] : [verifierRole(scenario.defendVerifierAt)]),
        ...(scenario.installRolesAt === undefined
          ? []
          : installRoles(scenario.installRolesAt, scenario.installDeployRole)),
        ...(scenario.plants && scenario.secondVendorRole === true
          ? [
              {
                RoleName: `${PLANT.ROLE_NAME}-2`,
                RoleId: "AROAEXAMPLEVENDOR0002",
                Arn: `arn:aws:iam::${HUB}:role/${PLANT.ROLE_NAME}-2`,
                Path: "/",
                CreateDate: new Date(plantTime),
                AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify(VENDOR_TRUST)),
                AttachedManagedPolicies: [],
                RolePolicyList: [],
                InstanceProfileList: [],
              },
            ]
          : []),
      ],
      Policies: [
        ...postureGroupPolicy(posture, POSTURE_POLICY_ARN),
        {
          PolicyName: "app-read",
          PolicyId: "ANPAEXAMPLE0000000001",
          Arn: APP_READ_ARN,
          Path: "/",
          DefaultVersionId: "v1",
          AttachmentCount: 1,
          IsAttachable: true,
          CreateDate: new Date("2022-01-01T00:00:00Z"),
          UpdateDate: new Date("2022-01-01T00:00:00Z"),
          PolicyVersionList: [
            {
              Document: encodeURIComponent(JSON.stringify(APP_READ_DOCUMENT)),
              VersionId: "v1",
              IsDefaultVersion: true,
              CreateDate: new Date("2022-01-01T00:00:00Z"),
            },
          ],
        },
      ],
      IsTruncated: false,
    });
  }
  // the blast radius's simulator, as recorded: every asked pair allowed, one page.
  iam.on(SimulatePrincipalPolicyCommand).callsFake((input: SimulatePrincipalPolicyCommandInput) => {
    simulated.push(input.PolicySourceArn ?? "");
    return {
      EvaluationResults: (input.ActionNames ?? []).flatMap((a) =>
        (input.ResourceArns ?? []).map((r) => ({
          EvalActionName: a,
          EvalResourceName: r,
          EvalDecision: "allowed",
        })),
      ),
      IsTruncated: false,
    };
  });
  // The first wave's length on a live estate: a full scan's events reads start that long into its collection step.
  const firstWave = scenario.firstWaveMs;
  if (firstWave === undefined) iam.on(GenerateCredentialReportCommand).resolves({ State: "COMPLETE" });
  else
    iam.on(GenerateCredentialReportCommand).callsFake(() => {
      clock.advance(firstWave);
      return { State: "COMPLETE" };
    });
  iam.on(GetCredentialReportCommand).resolves({
    Content: new TextEncoder().encode(credentialReportCsv(clock, HUB, posture)),
    ReportFormat: "text/csv",
    GeneratedTime: new Date(clock.now() - (posture?.generatedHoursAgo ?? 1) * 3600_000),
  });
  iam.on(ListAccessKeysCommand).callsFake((input: ListAccessKeysCommandInput) => ({
    AccessKeyMetadata:
      input.UserName === "svc-api"
        ? [
            {
              UserName: posture?.keyUserName ?? "svc-api",
              AccessKeyId: posture?.keyCreated === undefined ? PLANTED.AWS_ACCESS_KEY_ID : "AKIA" + "EXAMPLEKEY000002",
              Status: "Active",
              CreateDate:
                posture?.keyDateInput === undefined
                  ? new Date(posture?.keyCreated ?? POSTURE_KEY_DATE)
                  : (posture.keyDateInput as unknown as Date),
            },
            // Plant (V-004): the key alice minted on svc-api (the CreateAccessKey event names it in its response).
            ...(scenario.plants
              ? [
                  {
                    UserName: "svc-api",
                    AccessKeyId: PLANT.ACCESS_KEY_ID,
                    Status: "Active",
                    CreateDate: new Date(plantTime),
                  },
                ]
              : []),
          ]
        : [],
    IsTruncated: false,
  }));
  iam.on(GetAccessKeyLastUsedCommand).resolves({
    UserName: "svc-api",
    AccessKeyLastUsed: { LastUsedDate: new Date(clock.now() - 3600_000), ServiceName: "s3", Region: HOME_REGION },
  });
  iam
    .on(GetAccountSummaryCommand)
    .resolves({ SummaryMap: { AccountMFAEnabled: 1, AccountAccessKeysPresent: 0, Users: 2 } });
  iam.on(ListVirtualMFADevicesCommand).resolves({ VirtualMFADevices: [], IsTruncated: false });
  iam.on(ListOpenIDConnectProvidersCommand).resolves({ OpenIDConnectProviderList: [] });
  iam.on(ListSAMLProvidersCommand).resolves({ SAMLProviderList: [] });
  // The profile the ec2 association in estate-collectors.ts names (INSTANCE_PROFILE_ARN), holding app-role.
  iam.on(ListInstanceProfilesCommand).resolves({
    InstanceProfiles: [
      ...(scenario.vulnExposure === undefined
        ? []
        : [
            {
              InstanceProfileName: "edge-profile",
              InstanceProfileId: "AIPAEXAMPLE0000000002",
              Arn: EDGE_PROFILE(HUB),
              Path: "/",
              CreateDate: new Date("2022-01-01T00:00:00Z"),
              Roles: [
                {
                  RoleName: EDGE_ROLE,
                  RoleId: "AROAEXAMPLE0000000010",
                  Arn: `arn:aws:iam::${HUB}:role/${EDGE_ROLE}`,
                  Path: "/",
                  CreateDate: new Date("2022-01-01T00:00:00Z"),
                },
              ],
            },
          ]),
      {
        InstanceProfileName: "example-profile",
        InstanceProfileId: "AIPAEXAMPLE0000000001",
        Arn: `arn:aws:iam::${HUB}:instance-profile/example-profile`,
        Path: "/",
        CreateDate: new Date("2022-01-01T00:00:00Z"),
        Roles: [
          {
            RoleName: "app-role",
            RoleId: "AROAEXAMPLE0000000009",
            Arn: `arn:aws:iam::${HUB}:role/app-role`,
            Path: "/",
            CreateDate: new Date("2022-01-01T00:00:00Z"),
          },
        ],
      },
    ],
    IsTruncated: false,
  });
  iam.on(GetAccountPasswordPolicyCommand).resolves({
    PasswordPolicy: {
      MinimumPasswordLength: 14,
      RequireSymbols: true,
      RequireNumbers: true,
      RequireUppercaseCharacters: true,
      RequireLowercaseCharacters: true,
      AllowUsersToChangePassword: true,
      ExpirePasswords: false,
      HardExpiry: false,
    },
  });

  const trailArn = TRAIL_ARN;
  ct.on(DescribeTrailsCommand).resolves({
    trailList: [
      {
        Name: "org-trail",
        TrailARN: trailArn,
        HomeRegion: HOME_REGION,
        IsMultiRegionTrail: true,
        IsOrganizationTrail: true,
        LogFileValidationEnabled: true,
        IncludeGlobalServiceEvents: true,
        S3BucketName: TRAIL_BUCKET,
        CloudWatchLogsLogGroupArn: TRAIL_LOG_GROUP_ARN,
        CloudWatchLogsRoleArn: `arn:aws:iam::${HUB}:role/org-trail-cwlogs`,
      },
    ],
  });
  // As GetTrailStatus answers: the history's own trail calls set whether it logs, its last stop and its last start (a
  // StartLogging on a trail already logging moves that start forward too).
  const arnOfTrail = (name: string) => TRAIL_ARN.replace("org-trail", name);
  if (scenario.trails !== undefined) {
    const trails = scenario.trails;
    ct.on(DescribeTrailsCommand).resolves({
      trailList: trails.map((t) => ({
        Name: t.name,
        TrailARN: arnOfTrail(t.name),
        HomeRegion: HOME_REGION,
        IsMultiRegionTrail: true,
        IsOrganizationTrail: false,
        LogFileValidationEnabled: true,
        IncludeGlobalServiceEvents: true,
        S3BucketName: TRAIL_BUCKET,
      })),
    });
    ct.on(GetEventSelectorsCommand).callsFake((input: { TrailName?: string }) => {
      const t = trails.find((x) => input.TrailName === x.name || input.TrailName === arnOfTrail(x.name));
      const category = t?.records === "data" ? "Data" : "Management";
      return {
        TrailARN: arnOfTrail(t?.name ?? "org-trail"),
        AdvancedEventSelectors: [{ Name: "sel", FieldSelectors: [{ Field: "eventCategory", Equals: [category] }] }],
      };
    });
  }
  // A call names the trail it acts on by name or by ARN; with no named trails, every trail call is the one trail's.
  const names = (d: TrailEvent, trail: string | undefined) => {
    if (scenario.trails === undefined || trail === undefined) return true;
    const asked = (d.requestParameters as { name?: string } | null)?.name;
    const of = scenario.trails.find((x) => trail === x.name || trail === arnOfTrail(x.name))?.name;
    return of !== undefined && (asked === of || asked === arnOfTrail(of));
  };
  ct.on(GetTrailStatusCommand).callsFake((input: { Name?: string }) => {
    const calls = (scenario.history ?? []).filter(
      (d) =>
        d.eventSource === "cloudtrail.amazonaws.com" &&
        (d.eventName === "StopLogging" || d.eventName === "StartLogging") &&
        d.errorCode === undefined &&
        Date.parse(String(d.eventTime)) <= clock.now() &&
        names(d, input.Name),
    );
    const last = (name: string) =>
      calls
        .filter((d) => d.eventName === name)
        .map((d) => Date.parse(String(d.eventTime)))
        .reduce<number | null>((a, b) => (a === null || b > a ? b : a), null);
    const stopped = last("StopLogging");
    const started = last("StartLogging");
    return {
      IsLogging: stopped === null || (started !== null && started > stopped),
      ...(stopped === null ? {} : { TimeLoggingStopped: new Date(stopped).toISOString() }),
      ...(started === null ? {} : { StartLoggingTime: new Date(started) }),
      LatestDeliveryTime: new Date(clock.now() - 8 * 60_000),
      LatestCloudWatchLogsDeliveryTime: new Date(clock.now() - 5 * 60_000),
    };
  });
  if (scenario.trails === undefined)
    ct.on(GetEventSelectorsCommand).resolves({
      TrailARN: trailArn,
      AdvancedEventSelectors: [
        { Name: "mgmt", FieldSelectors: [{ Field: "eventCategory", Equals: ["Management"] }] },
        ...(scenario.trailStream
          ? [
              {
                Name: "objects",
                FieldSelectors: [
                  { Field: "eventCategory", Equals: ["Data"] },
                  { Field: "resources.type", Equals: ["AWS::S3::Object"] },
                ],
              },
            ]
          : []),
      ],
    });
  // Named-family lookups answer in the home region only (the planted management events are recorded there);
  // the write sample and the previous run's footprint answer everywhere the collector asks.
  ct.on(LookupEventsCommand).callsFake(async (input: LookupEventsCommandInput, getClient: RegionOf) => {
    const key = attribute(input);
    if (
      scenario.lookupDeniedNames?.includes(key.slice("EventName=".length)) &&
      key.startsWith("EventName=") &&
      (await getClient().config.region()) === HOME_REGION
    )
      throw accessDenied();
    const day = scenario.writeDay;
    if (key === "ReadOnly=false" && day !== undefined && (await getClient().config.region()) === HOME_REGION) {
      return writeDayAnswer(day, input, clock);
    }
    if (key === "ReadOnly=false") {
      // As LookupEvents with ReadOnly=false answers: every write the account recorded in the asked window, the history's
      // among them. Only a scenario with recorded writes asks the region, so the others keep their order of awaits.
      const recorded = (scenario.history ?? []).filter((d) => d.readOnly === false);
      if (recorded.length === 0 || (await getClient().config.region()) !== HOME_REGION) {
        return { Events: writeEvents(clock) };
      }
      const from = input.StartTime?.getTime() ?? 0;
      const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
      const writes = recorded
        .map((d) => row(d, "history"))
        .filter((r) => r.EventTime.getTime() >= from && r.EventTime.getTime() <= to);
      const reach = scenario.writesThrottledBefore;
      if (reach === undefined) return { Events: [...writeEvents(clock), ...writes] };
      if (input.NextToken !== undefined)
        throw Object.assign(new Error("Rate exceeded"), { name: "ThrottlingException" });
      const newest = [...writeEvents(clock), ...writes].sort((a, b) => b.EventTime.getTime() - a.EventTime.getTime());
      const page = newest.filter((r) => r.EventTime.getTime() >= Date.parse(reach));
      return { Events: page, ...(page.length < newest.length ? { NextToken: "1" } : {}) };
    }
    if (key === `Username=${HUB_SESSION}`) {
      const prev = clock.iso(-DAY_MS + 3 * 60_000);
      const tail = scenario.sessionTail ?? 0;
      // Newest first: every call the session made after its IAM read, then the read itself.
      const rows = [
        ...Array.from({ length: tail }, (_, i) =>
          hubEvent(
            600_000 + i,
            "LookupEvents",
            "cloudtrail.amazonaws.com",
            clock.iso(-DAY_MS + 20 * 60_000 - i * 1000),
          ),
        ),
        ...(scenario.iamReadMissing === true ? [] : [previousIamRead(clock)]),
        hubEvent(22, "CreateLogStream", "logs.amazonaws.com", prev),
      ];
      const page = Number(input.NextToken ?? "0");
      const next = (page + 1) * 50 < rows.length;
      return { Events: rows.slice(page * 50, (page + 1) * 50), ...(next ? { NextToken: String(page + 1) } : {}) };
    }
    // The previous run's IAM read, by its name, to the footprint control's question over that run's own minutes (only
    // the home region records IAM's calls, and only the control asks so short a window); the 25-hour read of that name
    // is answered below, as before.
    const span = (input.EndTime?.getTime() ?? 0) - (input.StartTime?.getTime() ?? 0);
    if (key === `EventName=${C2_EVENT_NAME}` && span < DAY_MS) {
      return { Events: scenario.iamReadMissing === true ? [] : [previousIamRead(clock)] };
    }
    // C1h asks by event name, not by session: a `Username=` lookup selects everything the previous run did, and
    // LookupEvents answers newest-first, so the run's own opening calls sit behind thousands of its own reads.
    if (key === "EventName=GetCallerIdentity") {
      return { Events: [hubEvent(23, "GetCallerIdentity", "sts.amazonaws.com", clock.iso(-DAY_MS + 3 * 60_000))] };
    }
    const burst = scenario.secretBurst;
    if (
      burst !== undefined &&
      key === "EventName=GetSecretValue" &&
      (await getClient().config.region()) === HOME_REGION
    ) {
      const from = input.StartTime?.getTime() ?? 0;
      const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
      return {
        Events: secretBurstRows(burst.at, burst.controllerFrom).filter(
          (r) => r.EventTime.getTime() >= from && r.EventTime.getTime() <= to,
        ),
      };
    }
    const flooded = scenario.flooded;
    const floodedAt = flooded?.names.indexOf(key.slice("EventName=".length)) ?? -1;
    if (
      flooded !== undefined &&
      key.startsWith("EventName=") &&
      floodedAt >= 0 &&
      (await getClient().config.region()) === HOME_REGION
    ) {
      clock.advance(flooded.pageCostMs);
      return busyAnswer(key.slice("EventName=".length), 30 + floodedAt, input, clock, false, flooded.everyMs);
    }
    const busy = scenario.busy?.indexOf(key.slice("EventName=".length)) ?? -1;
    if (key.startsWith("EventName=") && busy >= 0 && (await getClient().config.region()) === HOME_REGION) {
      return busyAnswer(key.slice("EventName=".length), busy, input, clock);
    }
    const ownBusy = scenario.ownBusy?.indexOf(key.slice("EventName=".length)) ?? -1;
    if (key.startsWith("EventName=") && ownBusy >= 0 && (await getClient().config.region()) === HOME_REGION) {
      return busyAnswer(key.slice("EventName=".length), 50 + ownBusy, input, clock, true);
    }
    const bench = scenario.bench;
    if (bench !== undefined && (await getClient().config.region()) === HOME_REGION) {
      const answer = benchAnswer(bench, key, input, clock);
      if (answer !== null) return answer;
    }
    if (scenario.iamBurst !== undefined && (await getClient().config.region()) === HOME_REGION) {
      const answer = iamBurstAnswer(scenario.iamBurst, key, input);
      if (answer !== null) return answer;
    }
    const lookupRegion = await getClient().config.region();
    if (
      (scenario.plants || scenario.history !== undefined) &&
      (lookupRegion === HOME_REGION || scenario.regionalHistory === true)
    ) {
      const name = key.startsWith("EventName=") ? key.slice("EventName=".length) : "";
      const from = input.StartTime?.getTime() ?? 0;
      const to = input.EndTime?.getTime() ?? Number.POSITIVE_INFINITY;
      const at = (r: Row) => r.EventTime.getTime();
      const planted = scenario.plants ? plantEvents(plantTime).filter((r) => at(r) >= from) : [];
      const recorded = (scenario.history ?? [])
        .filter((d) => scenario.regionalHistory !== true || d.awsRegion === lookupRegion)
        .map((d) => row(d, "history"))
        .filter((r) => at(r) >= from && at(r) <= to);
      const events = [...planted, ...recorded].filter((r) => r.EventName === name);
      if (scenario.historyPageSize === undefined) return { Events: events };
      const page = Number(input.NextToken ?? 0);
      if (scenario.historyDenied?.name === name && page >= scenario.historyDenied.afterPages)
        throw Object.assign(new Error("recorded page read was refused"), {
          name: "AccessDeniedException",
          $metadata: { httpStatusCode: 403 },
        });
      const fromIndex = page * scenario.historyPageSize;
      const end = fromIndex + scenario.historyPageSize;
      return {
        Events: events.sort((a, b) => at(b) - at(a)).slice(fromIndex, end),
        ...(end >= events.length ? {} : { NextToken: String(page + 1) }),
      };
    }
    return { Events: [] };
  });
}

function apiPod(planted: boolean): Record<string, unknown> {
  const env: Record<string, unknown>[] = [
    { name: "LOG_LEVEL", value: "info" },
    { name: "PORT", value: "8080" },
  ];
  if (planted) env.push({ name: "AWS_ACCESS_KEY_ID", value: PLANTED.AWS_ACCESS_KEY_ID });
  env.push({ name: "API_TOKEN", valueFrom: { secretKeyRef: { name: "api-secrets", key: "token" } } });
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta("api-7d9f8b6c5-abcde", "payments", {
      labels: { app: "api", team: "payments", "pod-template-hash": "7d9f8b6c5" },
      ownerReferences: [{ kind: "ReplicaSet", name: "api-7d9f8b6c5", controller: true }],
    }),
    spec: {
      serviceAccountName: "api",
      containers: [
        {
          name: "api",
          image: API_IMAGE,
          env,
          securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] } },
        },
      ],
      volumes: [{ name: "creds", secret: { secretName: "api-secrets" } }],
    },
    status: {
      phase: "Running",
      containerStatuses: [{ name: "api", imageID: `registry.example/api@sha256:${"a".repeat(64)}` }],
    },
  };
}

function systemPod(name: string): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "Pod",
    metadata: meta(name, "kube-system", {
      ownerReferences: [{ kind: "DaemonSet", name: "aws-node", controller: true }],
    }),
    spec: { containers: [{ name: "aws-node", image: "registry.example/amazon-k8s-cni:v1.19.0" }] },
    status: { phase: "Running" },
  };
}

// The e2e cluster: the fixture cluster without the module fixture's rogue RBAC set and aws-auth masters, no
// legacy tokens, and no inline credential anywhere. `planted` puts one AKIA back into the api pod's env (V-001);
// `plants` adds the week-3 cases: a cluster-admin binding to a namespace's service accounts and legacy-token use.
export function cluster(planted: boolean, plants = false): FakeTransport {
  const t = referenceCluster();
  const crbs = bindings().crbs.filter((b) => !ROGUE_BINDINGS.has((b as { metadata: { name: string } }).metadata.name));
  if (plants) crbs.push(nsAdminBinding());
  t.set("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", crbs);
  t.metrics = `# HELP serviceaccount_legacy_tokens_total Cumulative legacy tokens used
# TYPE serviceaccount_legacy_tokens_total counter
serviceaccount_legacy_tokens_total ${plants ? 7 : 0}
serviceaccount_stale_tokens_total 0
serviceaccount_valid_tokens_total{foo="bar"} 1500
apiserver_request_total{code="200"} 9
`;
  t.set("/api/v1/pods", [apiPod(planted), systemPod("aws-node-1"), systemPod("aws-node-2"), wardenPod()]);
  t.set("/apis/apps/v1/deployments", [
    {
      apiVersion: "apps/v1",
      kind: "Deployment",
      metadata: meta("api", "payments", { labels: { app: "api", team: "payments" } }),
      spec: {
        replicas: 3,
        template: {
          spec: {
            serviceAccountName: "api",
            containers: [{ name: "api", image: API_IMAGE, env: [{ name: "LOG_LEVEL", value: "info" }] }],
          },
        },
      },
      status: { observedGeneration: 4, readyReplicas: 3 },
    },
  ]);
  t.set("/api/v1/configmaps", [nodesOnlyAwsAuth()]);
  t.set("/api/v1/namespaces/wardensec/pods", [wardenPod()]);
  return t;
}

// The module fixture's rogue shapes (validation 2): not part of the hardened baseline.
const ROGUE_BINDINGS: ReadonlySet<string> = new Set(["all-sas-view", "ns-sas-admin", "everyone-edit"]);

// Plant (V-012): cluster-admin bound to every service account of a namespace.
function nsAdminBinding(): Record<string, unknown> {
  return {
    apiVersion: "rbac.authorization.k8s.io/v1",
    kind: "ClusterRoleBinding",
    metadata: meta("payments-sas-admin"),
    roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "cluster-admin" },
    subjects: [{ kind: "Group", name: "system:serviceaccounts:payments", apiGroup: "rbac.authorization.k8s.io" }],
  };
}

// aws-auth mapping the node role only: no human or role in system:masters.
function nodesOnlyAwsAuth(): Record<string, unknown> {
  return {
    apiVersion: "v1",
    kind: "ConfigMap",
    metadata: meta("aws-auth", "kube-system"),
    data: {
      mapRoles: `- rolearn: arn:aws:iam::${HUB}:role/eks-node-role\n  username: system:node:{{EC2PrivateDNSName}}\n  groups: [system:bootstrappers, system:nodes]\n`,
    },
  };
}

export interface FakeSink {
  preflights: number;
  // Calls to any route other than /v1/preflight: none is expected.
  completes: number;
  // What /v1/preflight says it pins. No sink holds a bot token, so every sink pins nothing and the empty pair is how it
  // says so (sink/server.ts); any other pair is a sink claiming a bot, which is SINK_PIN_MISMATCH.
  slackPinned: { team_id: string; bot_id: string };
  fetch: FetchLike;
}

export const NO_SLACK_PIN = { team_id: "", bot_id: "" } as const;

// What the run rendered: the thread's parent and its replies, read from the run's composition. Nothing posts the digest
// any more, so this is where a test reads the run's words. Empty when the run rendered nothing.
export function renderedDigest(result: { artifacts: RunArtifacts }): {
  parent: SlackMessage[];
  replies: SlackMessage[];
} {
  const r = hasComposition(result.artifacts) ? compositionOf(result.artifacts).render : null;
  return r === null
    ? { parent: [], replies: [] }
    : { parent: [r.thread.parent], replies: r.thread.replies.map((x) => x.message) };
}

export function fakeSink(): FakeSink {
  const sink: FakeSink = {
    preflights: 0,
    completes: 0,
    slackPinned: { ...NO_SLACK_PIN },
    fetch: () => Promise.reject(new Error("unset")),
  };
  const reply = (status: number, body: unknown) =>
    Promise.resolve({ status, text: () => Promise.resolve(JSON.stringify(body)) });
  sink.fetch = (url) => {
    if (url.endsWith("/v1/preflight")) {
      sink.preflights += 1;
      return reply(200, {
        ok: true,
        slack_pinned: sink.slackPinned,
        llm_enabled: false,
        tiers: {},
        codes: [],
      });
    }
    sink.completes += 1;
    return reply(503, { error: "LLM_DISABLED" });
  };
  return sink;
}

// The dead-man plane as a correctly installed estate answers it (selfcheck/deadman.ts): the filter the hub template
// creates, the alarm it feeds sized for the fixture cluster's daily CronJob (ceil((86400 + 1800) / 3600) = 25), and one
// confirmed subscription on the pager topic. A test that wants a broken pager replaces `estate.deadman`.
export const PAGER_TOPIC = `arn:aws:sns:${HOME_REGION}:${HUB}:wardensec-pager`;

export function healthyDeadmanReads(): DeadmanReads {
  // The daily heartbeat and, as every install now creates it, the hourly check's own (`-log`, two hourly periods).
  const alarm = (profile: "full" | "log") => ({
    AlarmName: deadmanAlarmName("", profile),
    Namespace: DEADMAN.metric_namespace,
    MetricName: deadmanMetricName("", profile),
    Statistic: DEADMAN.statistic,
    Period: DEADMAN.period_seconds,
    EvaluationPeriods: profile === "full" ? 25 : 2,
    Threshold: DEADMAN.threshold,
    ComparisonOperator: DEADMAN.comparison,
    TreatMissingData: deadmanTreatMissingData(profile),
    ActionsEnabled: true,
    AlarmActions: [PAGER_TOPIC],
    ...(profile === "full" ? { InsufficientDataActions: [PAGER_TOPIC] } : {}),
    // the state the run's telemetry `alarms` row carries.
    StateValue: "OK",
    StateUpdatedTimestamp: new Date("2026-09-01T00:00:00Z"),
  });
  const filter = (profile: "full" | "log") => ({
    filterName: profile === "full" ? "wardensec-ran" : "wardensec-ran-log",
    filterPattern: deadmanFilterPattern(profile),
    metricTransformations: [
      { metricNamespace: DEADMAN.metric_namespace, metricName: deadmanMetricName("", profile), metricValue: "1" },
    ],
  });
  return {
    describeMetricFilters: () => Promise.resolve({ metricFilters: [filter("full"), filter("log")] }),
    describeAlarms: (input: { alarmNames?: readonly string[] }) =>
      Promise.resolve({
        MetricAlarms: [alarm("full"), alarm("log")].filter(
          (a) => input.alarmNames === undefined || input.alarmNames.includes(a.AlarmName),
        ),
      }),
    listSubscriptionsByTopic: () =>
      Promise.resolve({
        Subscriptions: [{ SubscriptionArn: `${PAGER_TOPIC}:1a2b3c4d-0000-4000-8000-000000000001`, Protocol: "email" }],
      }),
  };
}

export interface Estate {
  clock: RunClock;
  bucket: FakeBucket;
  group: FakeLogGroup;
  sink: FakeSink;
  transport: FakeTransport;
  scenario: Scenario;
  deadman: DeadmanReads;
  // What step 1's egress probe answers: "timeout" is the NetworkPolicy doing its job; a test sets "connected".
  egressProbe: ProbeResult;
  // When the owner first signed: the estate's authority ledger holds its genesis, written then, and the runs' fold reads
  // it, so they watch from it as an installed product does. null (the default): no ledger beside the fixture's state,
  // the fold is not run and each chain judges from its own first read end. A story that judges its own day one signs
  // first (makeOfflineEstate({ signed: true })).
  genesisAt: number | null;
  deps: (runIndex: number) => StageDeps;
}

// The estate's authority ledger: genesis written at `at`, signed by one founding key, read by the runs' fold. One per
// genesis time in a test file: its keys are random, and two estates that compare their state bytes must read the same.
const LEDGERS = new Map<number, Ledger>();
function signedLedger(at: number): Ledger {
  let ledger = LEDGERS.get(at);
  if (ledger === undefined) {
    ledger = new Ledger(HUB, "wardensec");
    ledger.t = at;
    ledger.genesis([newKey(keeperId(1))]);
    LEDGERS.set(at, ledger);
  }
  return ledger;
}

/** How long before the estate's first run a signed estate's genesis was written: before everything the estate did. */
export const SIGNED_BEFORE_MS = 2 * DAY_MS;

export function makeOfflineEstate(o: { signed?: boolean } = {}): Estate {
  const clock = new RunClock();
  const trace: string[] = [];
  // The ledger's events land when the estate's clock says, as AWS sets ingestionTime when an event arrives.
  const group = fakeLogGroup(trace);
  group.ingestClock = () => clock.now();
  const authority = (at: number): Partial<StageDeps> => {
    const read = ledgerSources(signedLedger(at));
    return {
      authority: () => read,
      authorityClock: () => new FoldClock({ wall: () => clock.now(), mono: () => 0 }),
    };
  };
  const estate: Estate = {
    clock,
    bucket: fakeBucket(trace),
    group,
    sink: fakeSink(),
    transport: cluster(false),
    deadman: healthyDeadmanReads(),
    egressProbe: "timeout",
    genesisAt: o.signed === true ? clock.now() - SIGNED_BEFORE_MS : null,
    scenario: {
      iamDenied: false,
      s3ControlUnrouted: false,
      accountPabPartial: false,
      plants: false,
      kmsRefusedKey: false,
    },
    deps: (runIndex) => ({
      hubDeploymentStack: () => {
        const parameters: Record<string, string> = {};
        if (estate.scenario.installDeployRole === "Wardensec-DeployV2") parameters.DeployRoleSuffix = "V2";
        return Promise.resolve({ parameters });
      },
      k8sTransport: () => Promise.resolve(estate.transport),
      state: () => ({ s3: estate.bucket.client, logs: estate.group.client }),
      // The tick gate reads the same bucket, before any step context exists (run/gate.ts).
      gateState: () => estate.bucket.client,
      // The scheduled run's random start delay, pinned so the virtual clock moves the same way every run.
      startDelaySeconds: () => 0,
      sink: (ctx) =>
        new SinkClient({
          url: ctx.run.config.config.sink.url,
          run_id: ctx.run.run_id,
          fetch: estate.sink.fetch,
          readToken: () => "sink-token",
        }),
      deadmanReads: () => estate.deadman,
      egressProbe: () => Promise.resolve(estate.egressProbe),
      handleRng: seededRng(100 + runIndex),
      canarySeed: new Uint8Array(32).fill(9),
      ...(estate.genesisAt === null ? {} : authority(estate.genesisAt)),
    }),
  };
  installAwsMocks(clock, estate.scenario);
  return estate;
}
