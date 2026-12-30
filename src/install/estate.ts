import { z } from "zod";
import { PRICES as TARIFF } from "../footprint/list-prices.js";
import { awsErrorCode } from "./aws.js";
import { callAllListed } from "./aws-call.js";
import { GLOBAL_REGION_SERVICES, INTERFACE_SERVICES } from "./checks/r05-endpoints.js";
import type { InstallContext, RowId } from "./checks/types.js";
import { DescribeStacksOutput, edgeParameter, type ResponderSettings } from "./context.js";
import { STACK_NAMES } from "./contract.js";
import { endpointServiceNames } from "./endpoint-service.js";

// AWS Organizations' answer for an account that belongs to no organization.
const NOT_IN_ORGANIZATION = "AWSOrganizationsNotInUseException";

// The estate screen (installer-v3 screen 1): the first thing /install renders, before any row. It answers the two
// questions the checklist never answered — how far am I from done, and what will this cost — and it answers them from
// reads, not from prose.

// ---- what a read costs when it fails ----

export interface ReadFailure {
  what: string;
  code: string;
}

// Every read on this screen is bounded, the way every row is bounded by CHECK_BUDGET_MS.
export const ESTATE_READ_BUDGET_MS = 4000;
// The whole assembly, as a backstop: a block added later that reaches AWS without going through `attempt` costs the
// estate screen (the page then says it could not assemble it), never the page.
export const ESTATE_BUDGET_MS = 6000;
export const TIMED_OUT = "Timeout";

async function attempt<T>(
  what: string,
  read: () => Promise<T>,
  budgetMs: number = ESTATE_READ_BUDGET_MS,
): Promise<{ value: T } | { failed: ReadFailure }> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const budget = new Promise<{ failed: ReadFailure }>((resolve) => {
    timer = setTimeout(() => resolve({ failed: { what, code: TIMED_OUT } }), budgetMs);
  });
  try {
    return await Promise.race([read().then((value) => ({ value })), budget]);
  } catch (e) {
    return { failed: { what, code: awsErrorCode(e) ?? "Error" } };
  } finally {
    clearTimeout(timer);
  }
}

// The checklist estimates usage from measured counts. Setup prices the fixed installation.
export const PRICES = {
  unusedAccessPerPrincipal: Math.round(TARIFF.unusedAccessPrincipalMonth * 100),
  logsIngestPerGb: Math.round(TARIFF.logsPerGb * 100),
} as const;

const GB = 1024 ** 3;

// ---- clusters ----

// A cluster read from AWS only is still counted, still named and still shown in its own region — but these four checks
// need a reader inside the cluster, and until one is installed they do not run there.
export const CHECKS_NEEDING_AN_INSIDE_READER = [
  "inline credentials in workloads and ConfigMaps",
  "the resting list of cluster-admin bindings",
  "NetworkPolicy posture",
  "admission-webhook posture",
] as const;

export interface ClusterLine {
  name: string;
  region: string;
  // The cluster this install runs against, read from inside once the scanner is deployed.
  home: boolean;
}

export interface ClustersBlock {
  clusters: readonly ClusterLine[];
  // The cluster this install declared at Launch 1, whether or not it was found.
  homeName: string;
  // The regions eks:ListClusters was actually called in.
  regionsRead: readonly string[];
  accountRead: string;
  // Accounts in the organization other than this one, or null when the organization could not be read.
  otherAccounts: number | null;
  // Whether the cluster this install names was among the clusters read.
  homeFound: boolean;
  failures: readonly ReadFailure[];
}

const ListClustersOutput = z.object({ clusters: z.array(z.string()).optional() });
const ListAccountsOutput = z.object({ Accounts: z.array(z.object({ Id: z.string().optional() })).optional() });

export async function readClusters(ctx: InstallContext, s: ResponderSettings): Promise<ClustersBlock> {
  const failures: ReadFailure[] = [];
  const [listed, accounts] = await Promise.all([
    attempt("the clusters in this region", () =>
      callAllListed(ctx.aws, "eks", "ListClusters", { maxResults: 100 }, ListClustersOutput, "clusters"),
    ),
    attempt("the accounts in your organization", () =>
      callAllListed(ctx.aws, "organizations", "ListAccounts", {}, ListAccountsOutput, "Accounts"),
    ),
  ]);
  let clusters: ClusterLine[] = [];
  if ("value" in listed) {
    clusters = (listed.value.clusters ?? [])
      .map((name) => ({ name, region: s.region, home: name === s.clusterName }))
      .sort((a, b) => (a.home === b.home ? a.name.localeCompare(b.name) : a.home ? -1 : 1));
  } else {
    failures.push(listed.failed);
  }
  let otherAccounts: number | null = null;
  if ("value" in accounts) {
    const ids = (accounts.value.Accounts ?? []).map((a) => a.Id).filter((id): id is string => id !== undefined);
    otherAccounts = ids.filter((id) => id !== s.account).length;
  } else {
    failures.push(accounts.failed);
  }
  return {
    clusters,
    homeName: s.clusterName,
    regionsRead: "value" in listed ? [s.region] : [],
    accountRead: s.account,
    otherAccounts,
    homeFound: clusters.some((c) => c.home),
    failures,
  };
}

// ---- cost ----

export interface CostLine {
  id: string;
  label: string;
  // How the price is charged, in the operator's words.
  unit: string;
  unitCents: number;
  // null when the count could not be measured; the line then carries no figure at all.
  count: number | null;
  monthlyCents: number | null;
  // Whether count came from a read of this estate rather than from this release's templates.
  measured: boolean;
  note: string;
}

export interface CostBlock {
  endpoints: { note: string; count: number | null };
  lines: readonly CostLine[];
  totalCents: number;
  // How many lines carry no figure. The screen prints this: a total that quietly drops a line is a lie by omission.
  withoutFigure: number;
  failures: readonly ReadFailure[];
}

const VpcEndpointsOutput = z.object({
  VpcEndpoints: z
    .array(
      z.object({
        VpcEndpointId: z.string().optional(),
        VpcEndpointType: z.string().optional(),
        ServiceName: z.string().optional(),
        State: z.string().optional(),
        PrivateDnsEnabled: z.boolean().optional(),
        Tags: z.array(z.object({ Key: z.string().optional(), Value: z.string().optional() })).optional(),
        // Which of two duplicates is kept is decided by this, not by the order DescribeVpcEndpoints answered in.
        CreationTimestamp: z.coerce.date().optional(),
      }),
    )
    .optional(),
});
const AccountSummaryOutput = z.object({ SummaryMap: z.record(z.string(), z.number()).optional() });
const ListAnalyzersOutput = z.object({
  analyzers: z
    .array(z.object({ name: z.string().optional(), type: z.string().optional(), status: z.string().optional() }))
    .optional(),
});
// ListAnalyzers returns ACTIVE, CREATING, DISABLED or FAILED.
const ANALYZER_WORKING: ReadonlySet<string> = new Set(["ACTIVE", "CREATING"]);
const DescribeTrailsOutput = z.object({
  trailList: z
    .array(
      z.object({
        Name: z.string().optional(),
        TrailARN: z.string().optional(),
        S3BucketName: z.string().optional(),
        HomeRegion: z.string().optional(),
        IsMultiRegionTrail: z.boolean().optional(),
      }),
    )
    .optional(),
});
const EventSelectorsOutput = z.object({
  EventSelectors: z.array(z.object({ DataResources: z.array(z.unknown()).optional() })).optional(),
  AdvancedEventSelectors: z
    .array(
      z.object({
        FieldSelectors: z
          .array(z.object({ Field: z.string().optional(), Equals: z.array(z.string()).optional() }))
          .optional(),
      }),
    )
    .optional(),
});
const BucketSizeOutput = z.object({
  MetricDataResults: z
    .array(
      z.object({
        Id: z.string().optional(),
        Timestamps: z.array(z.date()).optional(),
        Values: z.array(z.number()).optional(),
      }),
    )
    .optional(),
});

function line(l: CostLine): CostLine {
  return l;
}

// In a shared VPC, only endpoints already owned by this install contribute a fixed charge.
async function endpointLine(
  ctx: InstallContext,
  s: ResponderSettings,
  failures: ReadFailure[],
): Promise<CostBlock["endpoints"]> {
  const vpcId = edgeParameter(ctx, "VpcId");
  const needed = INTERFACE_SERVICES.length;
  const read = await attempt("the endpoints already in your VPC", () =>
    callAllListed(
      ctx.aws,
      "ec2",
      "DescribeVpcEndpoints",
      { Filters: [{ Name: "vpc-id", Values: [vpcId] }], MaxResults: 1000 },
      VpcEndpointsOutput,
      "VpcEndpoints",
    ),
  );
  if (!("value" in read)) {
    failures.push(read.failed);
    return {
      count: null,
      note: `Warden could not read the endpoints already in ${vpcId} (${read.failed.code}), so it could not count any endpoints owned by this install.`,
    };
  }
  const installId = edgeParameter(ctx, "InstallId");
  const own = (e: { Tags?: { Key?: string; Value?: string }[] }) =>
    (e.Tags ?? []).some((t) => t.Key === "wardensec:install" && t.Value === installId);
  const interfaces = (read.value.VpcEndpoints ?? []).filter(
    (e) =>
      INTERFACE_SERVICES.some((svc) => e.ServiceName === `com.amazonaws.${s.region}.${svc}`) &&
      e.VpcEndpointType === "Interface" &&
      (e.State ?? "").toLowerCase() !== "deleted",
  );
  const ownCount = interfaces.filter(own).length;
  const have = new Set(
    interfaces
      .filter((e) => !own(e) && e.PrivateDnsEnabled === true && e.State === "available")
      .map((e) => e.ServiceName),
  ).size;
  return {
    count: ownCount,
    note:
      ownCount > 0
        ? `${vpcId} has ${ownCount} interface endpoints billed to this install.`
        : `${vpcId} has private DNS on available endpoints for ${have} of ${needed} services. Setup verifies the existing path before approval and adds no shared private DNS endpoints.`,
  };
}

// IAM Access Analyzer's unused-access findings are billed per IAM role and user per month, and the repository budgets
// nothing for it.
async function analyzerLine(ctx: InstallContext, account: string, failures: ReadFailure[]): Promise<CostLine> {
  const [summary, analyzers] = await Promise.all([
    attempt("how many IAM roles and users this account has", () =>
      ctx.aws.call("iam", "GetAccountSummary", {}, AccountSummaryOutput),
    ),
    attempt("whether you already have an access analyzer", () =>
      callAllListed(ctx.aws, "accessanalyzer", "ListAnalyzers", {}, ListAnalyzersOutput, "analyzers"),
    ),
  ]);
  const unusedAccess =
    "value" in analyzers
      ? (analyzers.value.analyzers ?? []).filter((a) => (a.type ?? "").toUpperCase().includes("UNUSED_ACCESS"))
      : [];
  const existing = unusedAccess.find((a) => ANALYZER_WORKING.has((a.status ?? "").toUpperCase()));
  // One that exists but is not working: named, with its status, and priced as if it were not there.
  const notWorking = existing === undefined ? unusedAccess[0] : undefined;
  if (!("value" in analyzers)) failures.push(analyzers.failed);
  if (!("value" in summary)) {
    failures.push(summary.failed);
    return line({
      id: "unused_access",
      label: "IAM Access Analyzer, unused access",
      unit: "per IAM role or user, per month",
      unitCents: PRICES.unusedAccessPerPrincipal,
      count: null,
      monthlyCents: null,
      measured: false,
      note: `Warden could not read this account's role and user counts (${summary.failed.code}). This line is billed per principal and can be the largest on the page, so it carries no figure rather than a guess.`,
    });
  }
  const map = summary.value.SummaryMap ?? {};
  const roles = map.Roles ?? 0;
  const users = map.Users ?? 0;
  const count = roles + users;
  const measuredNote = `${roles} IAM roles and ${users} users in account ${account}.`;
  if (existing !== undefined) {
    return line({
      id: "unused_access",
      label: "IAM Access Analyzer, unused access",
      unit: "per IAM role or user, per month",
      unitCents: PRICES.unusedAccessPerPrincipal,
      count: 0,
      monthlyCents: 0,
      measured: true,
      note: `${measuredNote} You already have an unused-access analyzer${existing.name === undefined ? "" : ` (${existing.name})`}, so Warden adds nothing to this line and the install leaves it alone.`,
    });
  }
  // The read that says whether an analyzer already exists can fail, and when it does this line still carries the
  // largest figure on the page.
  const why = !("value" in analyzers)
    ? `Warden could not read whether you already have an unused-access analyzer (${analyzers.failed.code}), so this figure assumes there is none and is an upper bound: if one is already running, Warden adds nothing to this line.`
    : notWorking === undefined
      ? "No unused-access analyzer exists yet, so every one of them would be billed."
      : `There is an unused-access analyzer${notWorking.name === undefined ? "" : ` (${notWorking.name})`}, but its status is ${notWorking.status ?? "not given"} rather than ACTIVE, so it finds nothing and this line is priced as if it were not there.`;
  return line({
    id: "unused_access",
    label: "IAM Access Analyzer, unused access",
    unit: "per IAM role or user, per month",
    unitCents: PRICES.unusedAccessPerPrincipal,
    count,
    monthlyCents: count * PRICES.unusedAccessPerPrincipal,
    measured: true,
    note: `${measuredNote} ${why} This is the line that surprises people.`,
  });
}

function hasDataEvents(selectors: z.infer<typeof EventSelectorsOutput>): boolean {
  if ((selectors.EventSelectors ?? []).some((s) => (s.DataResources ?? []).length > 0)) return true;
  return (selectors.AdvancedEventSelectors ?? []).some((s) =>
    (s.FieldSelectors ?? []).some(
      (f) => f.Field === "eventCategory" && (f.Equals ?? []).some((v) => v.toLowerCase() === "data"),
    ),
  );
}

// The CloudTrail-to-CloudWatch-Logs choice is the other line that can be wrong by an order of magnitude, and the fact
// that decides it is whether the trail carries data events.
async function trailLine(ctx: InstallContext, failures: ReadFailure[]): Promise<CostLine> {
  const base = {
    id: "trail_to_logs",
    label: "CloudTrail into CloudWatch Logs",
    unit: "per GB ingested",
    unitCents: PRICES.logsIngestPerGb,
    measured: false,
  } as const;
  const trails = await attempt("your CloudTrail trails", () =>
    ctx.aws.call("cloudtrail", "DescribeTrails", { includeShadowTrails: false }, DescribeTrailsOutput),
  );
  if (!("value" in trails)) {
    failures.push(trails.failed);
    return line({
      ...base,
      count: null,
      monthlyCents: null,
      note: `Warden could not read your trails (${trails.failed.code}), so this line carries no figure. Choose 'off' until you have measured it yourself.`,
    });
  }
  const list = trails.value.trailList ?? [];
  const trail = list.find((t) => t.IsMultiRegionTrail === true) ?? list[0];
  if (trail?.Name === undefined || trail.S3BucketName === undefined) {
    return line({
      ...base,
      count: null,
      monthlyCents: null,
      note: "No CloudTrail trail with an S3 bucket was found here, so there is nothing to measure. Warden's change alerts need a trail logging management events.",
    });
  }
  const bucket = trail.S3BucketName;
  const [selectors, size] = await Promise.all([
    attempt("what that trail records", () =>
      ctx.aws.call("cloudtrail", "GetEventSelectors", { TrailName: trail.Name }, EventSelectorsOutput),
    ),
    attempt("how fast the trail bucket is growing", () =>
      ctx.aws.call(
        "cloudwatch",
        "GetMetricData",
        {
          MetricDataQueries: [
            {
              Id: "trailbucket",
              MetricStat: {
                Metric: {
                  Namespace: "AWS/S3",
                  MetricName: "BucketSizeBytes",
                  Dimensions: [
                    { Name: "BucketName", Value: bucket },
                    { Name: "StorageType", Value: "StandardStorage" },
                  ],
                },
                Period: 86_400,
                Stat: "Average",
              },
              ReturnData: true,
            },
          ],
          StartTime: new Date(ctx.now.getTime() - 4 * 86_400_000),
          EndTime: ctx.now,
          ScanBy: "TimestampDescending",
        },
        BucketSizeOutput,
      ),
    ),
  ]);
  const dataEvents = "value" in selectors ? hasDataEvents(selectors.value) : null;
  if (!("value" in selectors)) failures.push(selectors.failed);
  const dataWords =
    dataEvents === null
      ? `Warden could not read what ${trail.Name} records (${"failed" in selectors ? selectors.failed.code : "Error"}).`
      : dataEvents
        ? `${trail.Name} carries data events, which is what makes this line large.`
        : `${trail.Name} carries management events only.`;
  if (!("value" in size)) {
    failures.push(size.failed);
    return line({
      ...base,
      count: null,
      monthlyCents: null,
      note: `${dataWords} Warden could not read the size of ${bucket} (${size.failed.code}), so this line carries no figure.`,
    });
  }
  const found = size.value.MetricDataResults?.find((r) => r.Id === "trailbucket");
  const values = found?.Values ?? [];
  if (values.length < 2) {
    return line({
      ...base,
      count: null,
      monthlyCents: null,
      note: `${dataWords} S3 publishes a daily size for ${bucket} and fewer than two days of it are available, so there is nothing to measure yet.`,
    });
  }
  // ScanBy TimestampDescending: the newest daily size first.
  const perDay = (values[0] ?? 0) - (values[1] ?? 0);
  if (perDay <= 0) {
    return line({
      ...base,
      count: null,
      monthlyCents: null,
      note: `${dataWords} ${bucket} did not grow between the last two daily measurements, which measures nothing rather than zero. Measure it over a longer window before you choose.`,
    });
  }
  const gbPerMonth = Math.round((perDay / GB) * 30);
  return line({
    ...base,
    count: gbPerMonth,
    monthlyCents: gbPerMonth * PRICES.logsIngestPerGb,
    measured: true,
    note: `${dataWords} ${bucket} grew ${(perDay / GB).toFixed(2)} GB in the last day, which is about ${gbPerMonth} GB a month. That is an upper bound: if ${bucket} holds anything besides this trail, the real figure is smaller. This line is charged only if you send CloudTrail to CloudWatch Logs.`,
  });
}

function usageLines(): CostLine[] {
  return [
    line({
      id: "state_storage",
      label: "State storage",
      unit: "per GB, per month",
      unitCents: 0,
      count: null,
      monthlyCents: null,
      measured: false,
      note: "Small, and there is no figure because nothing has been written yet. Read this line twice: the state bucket uses S3 Object Lock in COMPLIANCE mode for StateRetentionDays, which nobody — not you, not the deploy role, not AWS Support — can shorten, and you pay storage for the whole window.",
    }),
    line({
      id: "run_logs",
      label: "CloudWatch logs",
      unit: "per GB ingested",
      unitCents: PRICES.logsIngestPerGb,
      count: null,
      monthlyCents: null,
      measured: false,
      note: "Charged by volume, and no run has happened yet, so there is nothing to measure. Warden will be able to answer this from your own runs once it has some.",
    }),
  ];
}

export async function readCost(ctx: InstallContext, s: ResponderSettings): Promise<CostBlock> {
  const failures: ReadFailure[] = [];
  const [endpoints, analyzer, trail] = await Promise.all([
    endpointLine(ctx, s, failures),
    analyzerLine(ctx, s.account, failures),
    trailLine(ctx, failures),
  ]);
  const lines = [analyzer, trail, ...usageLines()];
  const totalCents = lines.reduce((sum, l) => sum + (l.monthlyCents ?? 0), 0);
  return {
    lines,
    endpoints,
    totalCents,
    withoutFigure: lines.filter((l) => l.monthlyCents === null).length,
    failures,
  };
}

// ---- who you will need ----

// Seven of the authorities an install needs are not the operator's, and today they are discovered one stalled step at a
// time.
export interface AuthorityLine {
  who: string;
  forWhat: string;
  rows: readonly RowId[];
  yours: boolean | null;
  note: string;
}

export async function readAuthority(ctx: InstallContext, s: ResponderSettings): Promise<AuthorityLine[]> {
  // Started together, not one after the other: each read has its own ESTATE_READ_BUDGET_MS, and two of them in series
  // outlast ESTATE_BUDGET_MS, which costs the whole estate screen rather than these two lines.
  const [org, accounts] = await Promise.all([
    attempt("your organization", () =>
      ctx.aws.call(
        "organizations",
        "DescribeOrganization",
        {},
        z.object({ Organization: z.object({ Id: z.string().optional(), MasterAccountId: z.string().optional() }) }),
      ),
    ),
    attempt("the accounts in your organization", () =>
      callAllListed(ctx.aws, "organizations", "ListAccounts", {}, ListAccountsOutput, "Accounts"),
    ),
  ]);
  // AWS Organizations' "not in use" is an answer, not a failed read: a single account is a complete install and neither
  // authority below is anybody else's.
  const noOrganization = [org, accounts].some((r) => "failed" in r && r.failed.code === NOT_IN_ORGANIZATION);
  const management = "value" in org ? (org.value.Organization.MasterAccountId ?? null) : null;
  const others =
    "value" in accounts
      ? (accounts.value.Accounts ?? []).map((a) => a.Id).filter((id) => id !== undefined && id !== s.account).length
      : null;
  const orgAdminIsYou = noOrganization ? true : management === null ? null : management === s.account;
  return [
    {
      who: "An organization admin, in your management account",
      forWhat: "the organization policies (the SCP and the RCP at the root)",
      rows: ["R8"],
      yours: orgAdminIsYou,
      note: noOrganization
        ? "This account is in no organization, so there are no organization policies and nobody else is needed for them. A single account is a complete install."
        : management === null
          ? `Warden could not read your organization (${"failed" in org ? org.failed.code : "Error"}), so it cannot say whether this authority is yours.`
          : orgAdminIsYou
            ? `Account ${s.account} is the management account, so this is you. This account manages your organization. No service control policy can ever bind it.`
            : `Your management account is ${management}, not ${s.account}. This step happens there, by someone who can attach a policy at the root.`,
    },
    {
      who: "An admin in each other account you want read",
      forWhat: "the watched account roles that let Warden read those accounts",
      rows: ["R7"],
      yours: noOrganization ? true : others === null ? null : others === 0,
      note: noOrganization
        ? "This account is in no organization, so there are no other accounts to read and nobody else is needed here."
        : others === null
          ? "Warden could not list your organization's accounts, so it cannot say how many other people this needs."
          : others === 0
            ? "There are no other accounts in your organization, so nobody else is needed here."
            : `${others} other ${others === 1 ? "account" : "accounts"} in your organization. Each needs its own admin session; Warden never assumes a role across an account it was not given.`,
    },
    {
      who: "Whoever owns the load-balancer controller's IAM role",
      forWhat: "the Deny that stops that controller editing Warden's own listener rules",
      rows: ["R9"],
      yours: null,
      note: "Warden can see the role, and cannot see who is allowed to change it. In most environments it belongs to the platform team rather than to you.",
    },
    {
      who: "Whoever can create a Slack incoming webhook",
      forWhat: "the channel's incoming-webhook address, if you add Slack",
      rows: ["R10"],
      yours: null,
      note: "Outside AWS, so nothing here can be observed. An approver adds the address in the console's Settings › Alerts by a signed change; this page never sees it.",
    },
    {
      who: "A repository admin",
      forWhat:
        "branch protection, which is the only control standing in front of 'anyone who can merge executes as Warden'",
      rows: ["R11"],
      yours: null,
      note: "Warden cannot read GitHub from here and will not claim this is configured. Warden's images are pinned by digest from the signed release, and the admission policy admits only those digests; for a team of one this holds no review.",
    },
    {
      who: "Whoever upgrades the control plane, or changes the kubelet's DNS",
      forWhat: "the cluster prerequisites",
      rows: ["R9"],
      yours: null,
      note: "Another team's change window in most environments. Warden can see whether the prerequisites are met; it cannot see who is allowed to meet them.",
    },
    {
      who: "Everyone who will approve a decision",
      forWhat: "a signing passkey each, registered on their own device",
      rows: ["R12"],
      yours: null,
      note: "A private key on a physical authenticator. There is no version of this that a server does for you.",
    },
  ];
}

// ---- residue ----

export interface ResidueItem {
  what: string;
  state: string;
  // What deleting it leaves behind, from this release's templates' own DeletionPolicy: Retain.
  leaves: readonly string[];
  // The command the operator runs. Warden never runs it. Empty when this item is a thing to look at rather than a
  // thing to delete: an endpoint Warden did not install is named and left alone, never handed a delete command.
  command: string;
  // For a duplicate: the id the command keeps.
  keeps?: string;
}

export interface ResidueBlock {
  items: readonly ResidueItem[];
  // The stacks Warden described by name. It cannot list every stack in the account: its role is scoped to
  // stack/wardensec*/*, which is deliberate, and which means residue under another name is invisible here.
  looked: readonly string[];
  listCommand: string;
  failures: readonly ReadFailure[];
}

// Only a stack whose create or delete failed is in the way. One whose update was put back still works.
const FAILED = /^(CREATE_FAILED|DELETE_FAILED|ROLLBACK_COMPLETE|ROLLBACK_FAILED)$/;

// What each stack retains when it is deleted, from the DeletionPolicy: Retain resources in this release's templates.
function retainedBy(stackName: string, installId: string, account: string): string[] {
  if (stackName === STACK_NAMES.address) return ["the Route 53 hosted zone for your product zone"];
  if (stackName === STACK_NAMES.edge) return ["the load balancer's log bucket"];
  if (stackName === STACK_NAMES.hub) {
    return [
      `the state bucket wardensec-state-${account}-${installId}, with Object Lock in COMPLIANCE mode`,
      `the ledger log group /wardensec/ledger/${installId}`,
      "two customer-managed KMS keys and their aliases, which keep billing until you schedule the keys for deletion",
    ];
  }
  return [];
}

// The interface endpoints this install manages, by the same predicate R5 uses (r05-endpoints.ts): the service is one of
// Warden's, and the endpoint is an Interface.
export const NOT_A_WARDEN_DUPLICATE = "not a wardensec duplicate";

export function managedEndpointServices(region: string): ReadonlySet<string> {
  return new Set(
    [...INTERFACE_SERVICES, ...GLOBAL_REGION_SERVICES].flatMap((svc) => endpointServiceNames(region, svc)),
  );
}

interface EndpointRow {
  VpcEndpointId?: string | undefined;
  VpcEndpointType?: string | undefined;
  ServiceName?: string | undefined;
  State?: string | undefined;
  CreationTimestamp?: Date | undefined;
}

// Two endpoints for one service in one VPC is a real and invisible cost — but only for the endpoints this install puts
// there.
export function duplicateEndpoints(rows: readonly EndpointRow[], region: string): ResidueItem[] {
  const managed = managedEndpointServices(region);
  const byService = new Map<string, EndpointRow[]>();
  for (const e of rows) {
    if (e.ServiceName === undefined || e.VpcEndpointId === undefined) continue;
    if ((e.State ?? "").toLowerCase() === "deleted") continue;
    byService.set(e.ServiceName, [...(byService.get(e.ServiceName) ?? []), e]);
  }
  const items: ResidueItem[] = [];
  for (const [service, all] of [...byService].sort(([a], [b]) => a.localeCompare(b))) {
    if (all.length < 2) continue;
    const ours = all.filter(
      (e) => e.VpcEndpointType === "Interface" && managed.has(service) && (e.State ?? "").toLowerCase() === "available",
    );
    // The states, counted and named.
    const tally = [...new Set(all.map((e) => (e.State ?? "state not given").toLowerCase()))]
      .sort()
      .map((state) => `${all.filter((e) => (e.State ?? "state not given").toLowerCase() === state).length} ${state}`)
      .join(", ");
    if (ours.length < 2) {
      items.push({
        what: `${all.length} endpoints for ${service} in one VPC — ${tally}`,
        state: NOT_A_WARDEN_DUPLICATE,
        leaves: [],
        command: "",
      });
      continue;
    }
    const sorted = [...ours].sort((a, b) => {
      const at = a.CreationTimestamp?.getTime() ?? Number.POSITIVE_INFINITY;
      const bt = b.CreationTimestamp?.getTime() ?? Number.POSITIVE_INFINITY;
      return at === bt ? (a.VpcEndpointId as string).localeCompare(b.VpcEndpointId as string) : at - bt;
    });
    const keep = sorted[0]?.VpcEndpointId as string;
    const extra = sorted.slice(1).map((e) => e.VpcEndpointId as string);
    items.push({
      what: `${all.length} endpoints for ${service} in one VPC — ${tally}`,
      state: "duplicate",
      leaves: [],
      command: `aws ec2 delete-vpc-endpoints --vpc-endpoint-ids ${extra.join(" ")} --region ${region}`,
      keeps: keep,
    });
  }
  return items;
}

export async function readResidue(ctx: InstallContext, s: ResponderSettings): Promise<ResidueBlock> {
  const failures: ReadFailure[] = [];
  const names = [STACK_NAMES.address, STACK_NAMES.edge, STACK_NAMES.hub, STACK_NAMES.hubGlobal];
  const items: ResidueItem[] = [];
  const read = await Promise.all(
    names.map(async (name) => ({
      name,
      result: await attempt(`the stack ${name}`, () =>
        ctx.aws.call("cloudformation", "DescribeStacks", { StackName: name }, DescribeStacksOutput),
      ),
    })),
  );
  for (const { name, result } of read) {
    if (!("value" in result)) {
      // A stack that does not exist answers ValidationError, which is the normal answer for most of these names on a
      // first install and is not a failure worth printing.
      if (result.failed.code !== "ValidationError") failures.push(result.failed);
      continue;
    }
    const stack = result.value.Stacks?.[0];
    if (stack === undefined) continue;
    if (stack.StackStatus === "UPDATE_ROLLBACK_FAILED")
      items.push({
        what: name,
        state: stack.StackStatus,
        leaves: [],
        command: `aws cloudformation continue-update-rollback --stack-name ${name} --region ${s.region}`,
      });
    if (!FAILED.test(stack.StackStatus)) continue;
    items.push({
      what: name,
      state: stack.StackStatus,
      leaves: retainedBy(name, edgeParameter(ctx, "InstallId"), s.account),
      command: `aws cloudformation delete-stack --stack-name ${name} --region ${s.region}`,
    });
  }
  const endpoints = await attempt("the endpoints in your VPC", () =>
    callAllListed(
      ctx.aws,
      "ec2",
      "DescribeVpcEndpoints",
      { Filters: [{ Name: "vpc-id", Values: [edgeParameter(ctx, "VpcId")] }], MaxResults: 1000 },
      VpcEndpointsOutput,
      "VpcEndpoints",
    ),
  );
  if ("value" in endpoints) {
    for (const item of duplicateEndpoints(endpoints.value.VpcEndpoints ?? [], s.region)) items.push(item);
  } else {
    failures.push(endpoints.failed);
  }
  return {
    items,
    looked: names,
    listCommand: `aws cloudformation list-stacks --region ${s.region} --stack-status-filter CREATE_FAILED ROLLBACK_COMPLETE ROLLBACK_FAILED UPDATE_ROLLBACK_FAILED`,
    failures,
  };
}

// ---- the screen ----

export interface EstateView {
  account: string;
  region: string;
  consoleHostname: string;
  edgeStackName: string;
  clusters: ClustersBlock;
  cost: CostBlock;
  authority: readonly AuthorityLine[];
  residue: ResidueBlock;
  observedAt: string;
}

export async function readEstate(ctx: InstallContext, s: ResponderSettings): Promise<EstateView> {
  const [clusters, cost, authority, residue] = await Promise.all([
    readClusters(ctx, s),
    readCost(ctx, s),
    readAuthority(ctx, s),
    readResidue(ctx, s),
  ]);
  return {
    account: s.account,
    region: s.region,
    consoleHostname: s.consoleHostname,
    edgeStackName: ctx.stack.stackName,
    clusters,
    cost,
    authority,
    residue,
    observedAt: ctx.now.toISOString(),
  };
}
