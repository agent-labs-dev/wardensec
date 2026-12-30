import { createHash } from "node:crypto";
import { physicalId } from "../../awslite/svc/physical-id.js";
// An install inventory built the production way (expected rows from the real templates and chart, matched against a
// live read of exactly what they declare), for the uninstall plan's and the survivors' tests.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseTemplate } from "../../../tools/cfn.js";
import { CHART_DIR } from "../../../tools/chart-lint.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { ECS_TASK_FAMILIES } from "../../install/ecs-teardown.js";
import { refOf } from "../../install/kube/address.js";
import { inRemovalSnapshot } from "../../install/kube/identity.js";
import {
  type AwsPlace,
  type ExpectedRow,
  expectedFromChart,
  expectedFromListing,
  expectedFromTemplate,
} from "../expected.js";
import { buildInventory } from "../inventory.js";
import type { K8sObjectRef, LiveGap, LiveRead, StackResource, TaggedResource } from "../live.js";
import type { InstallInventory } from "../record.js";
import { withChartInventory } from "../uninstall-kube.js";
import type { TemplateName } from "../why.js";

export const ADDRESS_HANDLE = "https://address-fixture.invalid/wait?X-Amz-Signature=".padEnd(1491, "a");

export const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
export const HUB: AwsPlace = { account: "111111111111", region: "us-east-1" };
export const MEMBER_A: AwsPlace = { account: "222222222222", region: "us-east-1" };
export const MEMBER_B: AwsPlace = { account: "333333333333", region: "eu-west-1" };
/** The organisation's management account, where wardensec-org is launched (A04 2.10). */
export const MANAGEMENT: AwsPlace = { account: "444444444444", region: "us-east-1" };

const TEMPLATE_BODIES = new Map<string, unknown>();

const deepFreeze = <T>(value: T): T => {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) deepFreeze(child);
  }
  return value;
};

export const templateBody = (t: string): unknown => {
  let body = TEMPLATE_BODIES.get(t);
  if (body === undefined) {
    body = deepFreeze(parseTemplate(readFileSync(join(ROOT, `infra/cloudformation/wardensec-${t}.yaml`), "utf8")));
    TEMPLATE_BODIES.set(t, body);
  }
  return body;
};

/** The hub stacks, in install order, with the name each is launched as. */
export const HUB_STACKS: readonly (readonly [TemplateName, string])[] = [
  ["base", "wardensec-base"],
  ["base-sign-in", "wardensec-base-sign-in"],
  ["boundaries", "wardensec-boundaries"],
  ["base-deploy", "wardensec-base-deploy"],
  ["release", "wardensec-release"],
  ["gate", "wardensec-gate"],
  ["hub", "wardensec-hub"],
  ["hub-global", "wardensec-hub-global"],
  ["cluster", "wardensec-cluster"],
  ["defend", "wardensec-defend"],
  ["address", "wardensec-address"],
  ["edge", "wardensec-edge"],
];

// The name Defend gives a pod's policy: the pod's UID, then the start of the act's id.
export const QUARANTINE_POLICY = "wardensec-quarantine-6f1c2d3e-0000-4000-8000-000000000001-0123456789ab";

export const DEFEND_ROWS: readonly ExpectedRow[] = [
  {
    place: {
      cluster: "prod",
      namespace: "shop",
    },
    kind: "k8s:networking.k8s.io/v1/NetworkPolicy",
    name: "QuarantinePolicy",
    part: "acts",
    origin: "defend:0123456789ab",
    why: "acts/QuarantinePolicy",
    usd_month: 0,
    usd_basis: "a Kubernetes object with no charge of its own; the nodes it runs on are priced on their own row",
    uninstall: "removed_when_acts_end",
    match: {
      by: "defend",
      id: `shop/${QUARANTINE_POLICY}`,
    },
  },
  {
    place: {
      account: "111111111111",
      region: "us-east-1",
    },
    kind: "AWS::EC2::SecurityGroup",
    name: "IsolationGroup",
    part: "acts",
    origin: "defend:0123456789ab",
    why: "acts/IsolationGroup",
    usd_month: 0,
    usd_basis: "configuration with no charge of its own",
    uninstall: "removed_when_acts_end",
    match: {
      by: "defend",
      id: "sg-0isolate",
    },
  },
  {
    place: {
      account: "222222222222",
      region: "us-east-1",
    },
    kind: "AWS::IAM::ManagedPolicy",
    name: "FencePolicy",
    part: "acts",
    origin: "defend:abcdef012345",
    why: "acts/FencePolicy",
    usd_month: 0,
    usd_basis: "configuration with no charge of its own",
    uninstall: "removed_when_acts_end",
    match: {
      by: "defend",
      id: "arn:aws:iam::222222222222:policy/wardensec-fence-x",
    },
  },
  {
    place: {
      account: "111111111111",
      region: "us-east-1",
    },
    kind: "AWS::WAFv2::IPSet",
    name: "BlockSetAddress",
    part: "acts",
    origin: "defend:abcdef012345",
    why: "acts/BlockSetAddress",
    usd_month: 0,
    usd_basis: "no charge of its own; a list only costs through the web ACL rule that uses it",
    uninstall: "removed_when_acts_end",
    match: {
      by: "defend",
      id: "arn:aws:wafv2:us-east-1:111111111111:regional/ipset/wd-block/0a1b",
    },
  },
];

export function chartObjects(withEdge = false): Record<string, unknown>[] {
  const chart = readChart(CHART_DIR);
  const v = structuredClone(chartValues(chart)) as Record<string, Record<string, unknown>>;
  v.aws = { ...v.aws, installId: "q2r3s4t5" };
  if (withEdge)
    v.console = {
      ...v.console,
      loadBalancer: {
        targetGroupBinding: true,
        targetGroupArnPrefix: `arn:aws:elasticloadbalancing:${HUB.region}:${HUB.account}:targetgroup/wardensec-edge-con-q2r3s4t5/`,
        targetGroupArn: `arn:aws:elasticloadbalancing:${HUB.region}:${HUB.account}:targetgroup/wardensec-edge-con-q2r3s4t5/0123456789abcdef`,
        vpcId: "vpc-0123456789abcdef0",
      },
    };
  return renderChart(chart, v).objects;
}

/** An ECS install's hub stacks: wardensec-ecs where the cluster stack is, and no Kubernetes cluster at all. */
export const ECS_HUB_STACKS: readonly (readonly [TemplateName, string])[] = HUB_STACKS.map(([t, s]) =>
  t === "cluster" ? (["ecs", "wardensec-ecs"] as const) : ([t, s] as const),
);

export function expectedRows(
  opts: { defend?: boolean; members?: boolean; orgStack?: boolean; ecs?: boolean; chart?: boolean } = {},
): ExpectedRow[] {
  const rows: ExpectedRow[] = [];
  if (opts.orgStack === true) {
    rows.push(
      ...expectedFromTemplate({
        template: "org",
        stack: "wardensec-org",
        place: MANAGEMENT,
        body: templateBody("org"),
      }),
    );
  }
  for (const [template, stack] of opts.ecs === true ? ECS_HUB_STACKS : HUB_STACKS) {
    rows.push(...expectedFromTemplate({ template, stack, place: HUB, body: templateBody(template) }));
  }
  if (opts.members !== false) {
    for (const place of [MEMBER_A, MEMBER_B]) {
      rows.push(
        ...expectedFromTemplate({
          template: "member",
          stack: "wardensec-member",
          place,
          body: templateBody("member"),
        }),
      );
    }
    rows.push(
      ...expectedFromTemplate({
        template: "member-defend",
        stack: "wardensec-member-defend",
        place: MEMBER_A,
        body: templateBody("member-defend"),
      }),
    );
  }
  if (opts.ecs !== true && opts.chart !== false)
    rows.push(...expectedFromChart({ cluster: "prod", namespace: "wardensec", objects: chartObjects() }));
  if (opts.defend !== false) rows.push(...DEFEND_ROWS);
  return rows;
}

/** The same inventory with member stacks under the names AWS gives a StackSet's instances. */
export const asInstances = (inv: InstallInventory): InstallInventory => ({
  ...inv,
  rows: inv.rows.map((r) => {
    const set = /^stack:(wardensec-member(?:-defend)?)$/.exec(r.origin)?.[1];
    return set === undefined ? r : { ...r, origin: `stack:StackSet-${set}-2f1c5a80-0000-4000-8000-000000000001` };
  }),
});

/** The physical id a stack gives a resource: CloudFormation's own form where the uninstall reads it. */
export function physicalOf(kind: string, logical: string): string {
  if (kind === "AWS::Events::EventBus" && logical === "TrailBus") return "wardensec-trail";
  if (kind === "AWS::Logs::ResourcePolicy" && logical === "DeliveryPolicy") return "wardensec-log-delivery";
  if (kind === "AWS::Route53::HostedZone" && logical === "PublicZone") return "wd-Zone";
  if (kind === "AWS::ResourceGroups::Group") return "0abcdefghijklmnopqrstuvwxy";
  if (kind === "AWS::EKS::Nodegroup") return "prod/wardensec";
  if (kind === "AWS::EC2::SecurityGroup" && logical === "VerifierSecurityGroup") return "sg-00000000000000001";
  if (kind === "AWS::EC2::VPCEndpoint")
    return `vpce-${createHash("sha256").update(logical).digest("hex").slice(0, 17)}`;
  // A task definition's physical id is its newest revision's ARN; the ECS cluster's is its name.
  if (kind === "AWS::ECS::TaskDefinition")
    return `arn:aws:ecs:${HUB.region}:${HUB.account}:task-definition/${ECS_TASK_FAMILIES[logical] ?? "wardensec-x"}:3`;
  if (kind === "AWS::Scheduler::Schedule" && logical === "ScannerSchedule") return "wardensec-scanner";
  if (kind === "AWS::Scheduler::ScheduleGroup" && logical === "ScheduleGroup") return "wardensec-ecs";
  if (kind === "AWS::IAM::Role" && logical === "ScheduleRole") return "Wardensec-Ecs-Schedule";
  if (kind === "AWS::ECS::Service")
    return `arn:aws:ecs:${HUB.region}:${HUB.account}:service/wardensec/wardensec-${logical.replace("Service", "").toLowerCase()}`;
  if (kind === "AWS::ECS::Cluster") return "wardensec";
  return `wd-${logical}`;
}

/** A live read that finds exactly what the rows declare, plus whatever the tag search is given. */
export function liveOf(rows: readonly ExpectedRow[], tagged: TaggedResource[] = [], unread: string[] = []): LiveRead {
  const stacks = new Map<string, { place: AwsPlace; resources: StackResource[] }>();
  const k8s: K8sObjectRef[] = [];
  for (const r of rows) {
    if (r.match.by === "stack" && "account" in r.place) {
      const key = `${r.match.stack}@${r.place.account}`;
      const s = stacks.get(key) ?? { place: r.place, resources: [] };
      s.resources.push({
        logical_id: r.match.logical_id,
        physical_id: physicalOf(r.kind, r.match.logical_id),
        type: r.kind,
        status: "CREATE_COMPLETE",
      });
      stacks.set(key, s);
    }
    if (r.match.by === "k8s" && "cluster" in r.place) {
      k8s.push({
        api_version: r.match.api_version,
        kind: r.match.kind,
        namespace: r.place.namespace,
        name: r.match.name,
      });
    }
  }
  // Defend's quarantine policy in a workload cluster; an install with no cluster rows (ECS) reads no cluster at all.
  const clusters = rows.some((r) => r.match.by === "k8s");
  if (clusters)
    k8s.push({
      api_version: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      namespace: "shop",
      name: QUARANTINE_POLICY,
    });
  // The live map is keyed by stack name; a StackSet's instances share one, so the first account's read stands for it.
  const byName = new Map<string, { place: AwsPlace; resources: StackResource[] }>();
  for (const [key, v] of stacks) {
    const name = key.split("@")[0] ?? key;
    if (!byName.has(name) && !unread.includes(name)) byName.set(name, v);
  }
  const gaps = unread.map((stack) => ({ source: "stack" as const, stack, place: HUB }));
  return {
    stacks: byName,
    k8s: clusters ? new Map([["prod", k8s]]) : new Map(),
    tagged: [{ place: HUB, resources: tagged }],
    gaps,
  };
}

export function inventory(
  opts: {
    defend?: boolean;
    members?: boolean;
    orgStack?: boolean;
    ecs?: boolean;
    chart?: boolean;
    tagged?: TaggedResource[];
    unread?: string[];
  } = {},
): InstallInventory {
  const exp = expectedRows({ ...opts, chart: false });
  const inv = buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected: exp,
    live: liveOf(exp, opts.tagged ?? [], opts.unread ?? []),
    model_ceiling_day_usd: 5,
  }).inventory;
  return opts.ecs === true || opts.chart === false
    ? inv
    : withChartInventory(
        inv,
        "prod",
        chartObjects()
          .map(refOf)
          .filter(inRemovalSnapshot)
          .map((r) => ({
            ...r,
            uid: `chart-${r.kind}-${r.name}`.replaceAll(".", "-"),
          })),
      );
}

export const SCAN_REGIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "eu-central-1",
  "eu-north-1",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "sa-east-1",
];

/** The full scan of the nine-stack EKS install. Only the stack conditions and Region list come from the capture. */
export function partialEksRemoval(hub: AwsPlace = HUB): InstallInventory {
  return eksRemovalScan(hub, "original");
}

export function eksRemovalScan(hub: AwsPlace = HUB, gapsRead: "none" | "tag" | "original" = "none"): InstallInventory {
  const conditions = new Set([
    "ServedHere",
    "MakeOperatorRoles",
    "CreateNodeRole",
    "IsEks",
    "InGlobalRegion",
    "HasLogProfile",
    "CreateHealthDashboard",
    "TrailInAccount",
    "UnusedAccessAnalyzer",
    "CreateNoticeSubscription",
    "CreateOwnerSubscription",
    "CreateConsole",
    "ConsoleOnEks",
    "HasNotary",
    "NotaryForOperator",
    "NotaryWithConsole",
    "HasChecks",
    "ChecksWithConsole",
    "HasAdvisories",
    "AdvisoriesScheduled",
    "AdvisoriesWithConsole",
    "CreateEndpoints",
    "EndpointGroupNeeded",
    "CreateGlobalEndpoints",
    "ReuseS3Endpoint",
    "AuditLogs",
    "ActivateApplier",
    "OwnsReleaseBucket",
  ]);
  const gaps: LiveGap[] =
    gapsRead === "none"
      ? []
      : gapsRead === "tag"
        ? [{ source: "tag", place: hub }]
        : [
            { source: "stack", stack: "wardensec-address", place: hub },
            ...SCAN_REGIONS.map((region) => ({ source: "tag" as const, place: { ...hub, region } })),
          ];
  const expected: ExpectedRow[] = [];
  const stacks = new Map<string, { place: AwsPlace; resources: StackResource[] }>();
  const scoped: readonly (readonly [TemplateName, string])[] =
    gapsRead === "original" ? [...HUB_STACKS, ["applier", "wardensec-applier"]] : HUB_STACKS;
  for (const [template, stack] of scoped) {
    if (template === "defend" || (template === "address" && gapsRead === "original")) continue;
    const body = templateBody(template) as { Resources: Record<string, { Type: string; Condition?: string }> };
    const resources = Object.entries(body.Resources)
      .filter(([, r]) => !r.Condition || conditions.has(r.Condition))
      .map(([id, r]) => ({
        logical_id: id,
        type: r.Type,
        status: "CREATE_COMPLETE",
        physical_id: id === "NothingToCreate" ? physicalId(ADDRESS_HANDLE) : physicalOf(r.Type, id),
      }));
    stacks.set(stack, { place: hub, resources });
    expected.push(...expectedFromListing({ template, stack, place: hub, resources }));
  }
  return buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-11-22T11:38:00.000Z",
    release: "v0.1.0",
    expected,
    live: { stacks, k8s: new Map(), tagged: [], gaps },
  }).inventory;
}
