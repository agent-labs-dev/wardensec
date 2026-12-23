import {
  BatchGetAccountStatusCommand,
  type CoveredResource,
  type Filter,
  type Finding,
  GetConfigurationCommand,
  GetDelegatedAdminAccountCommand,
  Inspector2Client,
  type Inspector2ClientResolvedConfig,
  ListCoverageCommand,
  ListCoverageStatisticsCommand,
  ListFiltersCommand,
  ListFindingAggregationsCommand,
  ListFindingsCommand,
  type ServiceInputTypes,
  type ServiceOutputTypes,
} from "@aws-sdk/client-inspector2";
import { type AwsStub, mockClient } from "aws-sdk-client-mock";
import type { AccountId, Region } from "../../../model/primitives.js";
import type { Inspector2Clients } from "../inspector2.js";

// Recorded-shape responses for the Inspector collector. A world is the data one Inspector holds; installWorld answers
// the read APIs from it the way the service does: ListFindings filters on updatedAt windows and finding type, pages by
// an opaque token, and has no sort.

export const ACCOUNT_A: AccountId = "123456789012";
export const ACCOUNT_B: AccountId = "222222222222";
export const ACCOUNT_C: AccountId = "333333333333";
export const ADMIN: AccountId = "999999999999";
export const REGION: Region = "eu-west-1";
export const INJECTION = "'; DROP TABLE x; -- {{.Env}} ‮";

export const INSTANCE_A = "i-0123456789abcdef0";
export const INSTANCE_B = "i-0fedcba9876543210";
export const FUNCTION_A = `arn:aws:lambda:${REGION}:${ACCOUNT_A}:function:billing`;
export const DIGEST = `sha256:${"ab".repeat(32)}`;
export const IMAGE_A = `arn:aws:ecr:${REGION}:${ACCOUNT_A}:repository/web/${DIGEST}`;

export interface World {
  findings: Finding[];
  coverage: CoveredResource[];
  filters: Filter[];
  // Per account: [ec2, ecr, lambda, lambdaCode] states and the account state.
  status: { accountId: string; state?: string; ec2?: string; ecr?: string; lambda?: string; lambdaCode?: string }[];
  delegatedAdmin?: { accountId: string; relationshipStatus: string };
}

export function finding(over: Partial<Finding> & { id: string }): Finding {
  const { id, ...rest } = over;
  return {
    findingArn: `arn:aws:inspector2:${REGION}:${ACCOUNT_A}:finding/${id}`,
    awsAccountId: ACCOUNT_A,
    type: "PACKAGE_VULNERABILITY",
    description: INJECTION,
    title: INJECTION,
    remediation: { recommendation: { text: INJECTION, Url: "https://example.invalid/x" } },
    severity: "HIGH",
    firstObservedAt: new Date("2026-09-01T00:00:00Z"),
    lastObservedAt: new Date("2026-09-02T00:00:00Z"),
    updatedAt: new Date("2026-09-02T00:00:00Z"),
    status: "ACTIVE",
    resources: [
      {
        type: "AWS_EC2_INSTANCE",
        id: INSTANCE_A,
        region: REGION,
        tags: { owner: INJECTION },
        details: { awsEc2Instance: { platform: "AMAZON_LINUX_2023", imageId: "ami-0123456789abcdef0" } },
      },
    ],
    inspectorScore: 7.5,
    packageVulnerabilityDetails: {
      vulnerabilityId: "CVE-2024-6387",
      source: "NVD",
      sourceUrl: "https://example.invalid/cve",
      vulnerablePackages: [
        {
          name: "openssh",
          version: "9.3p1",
          release: "1.amzn2023.0.2",
          epoch: 0,
          arch: "X86_64",
          packageManager: "OS",
          fixedInVersion: "0:9.3p1-1.amzn2023.0.5",
          filePath: "/usr/sbin/sshd",
        },
      ],
    },
    fixAvailable: "YES",
    exploitAvailable: "YES",
    epss: { score: 0.31 },
    ...rest,
  };
}

export function covered(over: Partial<CoveredResource> = {}): CoveredResource {
  return {
    resourceType: "AWS_EC2_INSTANCE",
    resourceId: INSTANCE_A,
    accountId: ACCOUNT_A,
    scanType: "PACKAGE",
    scanStatus: { statusCode: "ACTIVE", reason: "SUCCESSFUL" },
    scanMode: "EC2_SSM_AGENT_BASED",
    lastScannedAt: new Date("2026-09-07T00:00:00Z"),
    resourceMetadata: { ec2: { tags: { owner: INJECTION }, platform: "LINUX" } },
    ...over,
  };
}

export function status(accountId: AccountId, over: Partial<World["status"][number]> = {}): World["status"][number] {
  return {
    accountId,
    state: "ENABLED",
    ec2: "ENABLED",
    ecr: "ENABLED",
    lambda: "ENABLED",
    lambdaCode: "DISABLED",
    ...over,
  };
}

export function world(over: Partial<World> = {}): World {
  return { findings: [], coverage: [], filters: [], status: [status(ACCOUNT_A)], ...over };
}

// The world as one account's own Inspector sees it.
export function viewOf(w: World, account: AccountId): World {
  return {
    ...w,
    findings: w.findings.filter((f) => f.awsAccountId === account),
    coverage: w.coverage.filter((c) => c.accountId === account),
    filters: w.filters.filter((f) => f.ownerId === account),
    status: w.status.filter((s) => s.accountId === account),
  };
}

export interface Calls {
  findings: { from: number; to: number; type: string | undefined; token: string | undefined }[];
}

export interface InstalledWorld {
  stub: AwsStub<ServiceInputTypes, ServiceOutputTypes, Inspector2ClientResolvedConfig>;
  calls: Calls;
}

function paged<T>(items: T[], size: number, token: string | undefined): { page: T[]; next: string | undefined } {
  const at = token === undefined ? 0 : Number(token);
  const page = items.slice(at, at + size);
  return { page, next: at + size < items.length ? String(at + size) : undefined };
}

export function offlineInspectorClients(): Inspector2Clients {
  return {
    inspector2: (_account, region) =>
      new Inspector2Client({
        region,
        credentials: { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" },
      }),
  };
}

export function installWorld(w: World, opts: { pageSize?: number } = {}): InstalledWorld {
  const size = opts.pageSize ?? 100;
  const stub = mockClient(Inspector2Client);
  const calls: Calls = { findings: [] };
  stub.reset();
  stub.on(BatchGetAccountStatusCommand).callsFake((input: { accountIds?: string[] }) => {
    const ids = input.accountIds;
    const rows = w.status.filter((s) => ids === undefined || ids.includes(s.accountId));
    return {
      accounts: rows.map((s) => ({
        accountId: s.accountId,
        state: { status: s.state },
        resourceState: {
          ec2: { status: s.ec2 },
          ecr: { status: s.ecr },
          lambda: { status: s.lambda },
          lambdaCode: { status: s.lambdaCode },
        },
      })),
      failedAccounts: [],
    };
  });
  stub.on(GetConfigurationCommand).resolves({
    ec2Configuration: { scanModeState: { scanMode: "EC2_SSM_AGENT_BASED", scanModeStatus: "SUCCESS" } },
    ecrConfiguration: { rescanDurationState: { rescanDuration: "DAYS_30", status: "SUCCESS" } },
  });
  stub.on(GetDelegatedAdminAccountCommand).callsFake(() => {
    if (w.delegatedAdmin === undefined) {
      const e = new Error("none");
      e.name = "ResourceNotFoundException";
      Object.assign(e, { $metadata: { httpStatusCode: 404 }, $fault: "client" });
      throw e;
    }
    return { delegatedAdmin: w.delegatedAdmin };
  });
  stub.on(ListCoverageCommand).callsFake((input: { nextToken?: string }) => {
    const { page, next } = paged(w.coverage, size, input.nextToken);
    return { coveredResources: page, ...(next === undefined ? {} : { nextToken: next }) };
  });
  stub.on(ListCoverageStatisticsCommand).callsFake(() => {
    const by = new Map<string, number>();
    for (const c of w.coverage)
      by.set(c.scanStatus?.reason ?? "OTHER", (by.get(c.scanStatus?.reason ?? "OTHER") ?? 0) + 1);
    return { totalCounts: w.coverage.length, countsByGroup: [...by].map(([groupKey, count]) => ({ groupKey, count })) };
  });
  stub.on(ListFiltersCommand).callsFake(() => ({ filters: w.filters }));
  stub.on(ListFindingAggregationsCommand).callsFake(() => ({
    aggregationType: "ACCOUNT",
    responses: w.status.map((s) => ({
      accountAggregation: {
        accountId: s.accountId,
        severityCounts: {
          all: w.findings.filter((f) => f.awsAccountId === s.accountId && f.status === "ACTIVE").length,
          critical: 0,
          high: 0,
          medium: 0,
        },
        exploitAvailableCount: 0,
        fixAvailableCount: 0,
      },
    })),
  }));
  stub.on(ListFindingsCommand).callsFake(
    (input: {
      nextToken?: string;
      filterCriteria?: {
        updatedAt?: { startInclusive?: Date; endInclusive?: Date }[];
        findingType?: { value?: string }[];
      };
    }) => {
      const win = input.filterCriteria?.updatedAt?.[0];
      const from = win?.startInclusive?.getTime() ?? Number.NEGATIVE_INFINITY;
      const to = win?.endInclusive?.getTime() ?? Number.POSITIVE_INFINITY;
      const type = input.filterCriteria?.findingType?.[0]?.value;
      calls.findings.push({ from, to, type, token: input.nextToken });
      const rows = w.findings
        .filter((f) => {
          const t = (f.updatedAt ?? f.lastObservedAt)?.getTime() ?? 0;
          return t >= from && t <= to && (type === undefined || f.type === type);
        })
        .sort((a, b) => (a.findingArn ?? "").localeCompare(b.findingArn ?? ""));
      const { page, next } = paged(rows, size, input.nextToken);
      return { findings: page, ...(next === undefined ? {} : { nextToken: next }) };
    },
  );
  return { stub, calls };
}
