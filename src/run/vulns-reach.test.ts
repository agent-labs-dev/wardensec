import { describe, expect, it } from "vitest";
import { advisory } from "../advisories/__fixtures__/feed.js";
import { apiGatewayClient, apiGatewayV2Client } from "../awslite/svc/apigateway.js";
import { elbV2Client } from "../awslite/svc/elbv2.js";
import { makeCtx } from "../collectors/aws/__fixtures__/context.js";
import { collectApiGateway } from "../collectors/aws/apigateway.js";
import { collectElb } from "../collectors/aws/elb.js";
import type { CollectorReceipt, EvidenceRecord, JsonValue } from "../model/index.js";
import { eidFor, sha256Hex } from "../model/index.js";
import { normaliseEvidence } from "../normalise/evidence.js";
import { ACCOUNT, ahashOf, CLUSTER, NOW, nextHandle, REGION, RUN_ID, receipt } from "../rules/__fixtures__/estate.js";
import { EC2_TRUST, h, READ_ONLY_DOC, roleArn, roleRecord, WILDCARD_ADMIN_DOC } from "../rules/__fixtures__/V-010.js";
import { matchOf, normaliseCtx, vulnInput } from "../rules/__fixtures__/vulns.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { V050 } from "../rules/vulns/V-050.js";
import { Fake, jsonAnswer, serviceOptions, xmlAnswer } from "../testing/__fixtures__/awslite-fake.js";
import { factsOf } from "../vulns/facts.js";
import { packageRaw } from "../vulns/inventory.js";
import type { VulnMatch } from "../vulns/match/index.js";
import { rank } from "../vulns/rank.js";
import type { Composition } from "./composition.js";
import { apiGatewayReadsFrom, elbReadsFrom } from "./lite-reads.js";
import { type InspectorSeen, type ReachInput, reachIndexOf } from "./vulns-reach.js";
import { vulnViewOf } from "./vulns-view.js";

// The facts a match's workload gives the ranking, from records shaped as normalise/kinds.ts and the collectors keep them
// (ids as `<field>_h`, the world-open ranges literal). Each case is one thing the run read, or did not.

const keyed = (v: string): string => sha256Hex(v).slice(0, 32);
const INSTANCE = "i-0123456789abcdef0";
const GROUP = "sg-0123456789abcdef0";
const FUNCTION = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:billing`;
const DIGEST = `sha256:${"a".repeat(64)}`;

function record(
  kind: string,
  id: string,
  material: Record<string, JsonValue>,
  over: { cluster?: string; region?: string } = {},
): EvidenceRecord {
  const region = over.region ?? REGION;
  return {
    eid: eidFor(kind as never, ACCOUNT, region, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind,
    source: {
      api: "test:Read",
      account: ACCOUNT,
      region,
      ...(over.cluster === undefined ? {} : { cluster: over.cluster }),
      page: 1,
      response_sha256: sha256Hex(`page|${kind}|${id}`),
      request: {},
    },
    resource: { type: "Test::Resource", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  } as EvidenceRecord;
}

const group = (id: string, world: boolean): EvidenceRecord =>
  record("ec2.security_group", id, {
    GroupId_h: keyed(id),
    IpPermissions: [
      world
        ? { IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0", CidrIp_v4prefixlen: 0 }] }
        : {
            IpProtocol: "tcp",
            FromPort: 22,
            ToPort: 22,
            IpRanges: [{ CidrIp_h: keyed("office"), CidrIp_v4prefixlen: 24 }],
          },
    ],
  });
const instance = (over: Record<string, JsonValue> = {}): EvidenceRecord =>
  record("ec2.instance", INSTANCE, {
    State: { Name: "running" },
    SecurityGroups: [{ GroupId_h: keyed(GROUP) }],
    ...over,
  });
const pod = (name: string, over: Record<string, JsonValue> = {}, cluster = CLUSTER): EvidenceRecord =>
  record(
    "k8s.pod",
    `${cluster}:ns/${name}`,
    {
      running_digest_ids: [DIGEST],
      spec: { host_network: false, host_pid: false, containers: [{ privileged: false }], init_containers: [] },
      ...over,
    },
    { cluster },
  );
const service = (name: string, material: Record<string, JsonValue>, cluster = CLUSTER): EvidenceRecord =>
  record("k8s.service", `${cluster}:ns/${name}`, material, { cluster });

const match = (resource: string, over: Partial<VulnMatch> = {}): VulnMatch =>
  ({ kind: "vuln.match", resource, advisory: "CVE-2026-1", ...over }) as VulnMatch;
const adv = advisory({ id: "CVE-2026-1" });

const READ: CollectorReceipt[] = [
  receipt("ec2"),
  receipt("elb"),
  receipt("apigateway"),
  receipt("lambda"),
  receipt("k8s", { cluster: CLUSTER }),
  receipt("iam", { region: "global" }),
];

function reach(evidence: EvidenceRecord[], over: Partial<ReachInput> = {}) {
  return reachIndexOf({ evidence, receipts: READ, keyed, inspector: [], ...over });
}

describe("an EC2 instance", () => {
  it("is open to the internet through a public address and a world-open group, and cites both", () => {
    const g = group(GROUP, true);
    const i = instance({ PublicIpAddress_h: keyed("203.0.113.9") });
    const r = reach([i, g]).of(match(INSTANCE));
    expect(r?.graph).toEqual({ complete: true, internet: ["public_address_open_sg"] });
    expect(r?.path).toEqual([i.eid, g.eid]);
    expect(r?.subjects).toEqual([i.eid]);
  });

  it("an elastic address counts as a public address", () => {
    const eip = record("ec2.address", "eipalloc-1", { InstanceId_h: keyed(INSTANCE) });
    const r = reach([instance(), group(GROUP, true), eip]).of(match(INSTANCE));
    expect(r?.graph).toEqual({ complete: true, internet: ["public_address_open_sg"] });
  });

  it("is inside when the address is public but the group admits only the office, or the group is open but nothing is public", () => {
    const office = reach([instance({ PublicIpAddress_h: keyed("203.0.113.9") }), group(GROUP, false)]).of(
      match(INSTANCE),
    );
    expect(office?.graph).toEqual({ complete: true, internet: [] });
    const private_ = reach([instance(), group(GROUP, true)]).of(match(INSTANCE));
    expect(private_?.graph).toEqual({ complete: true, internet: [] });
  });

  it("is not told inside when a group was not read, or the addresses were not", () => {
    expect(reach([instance()]).of(match(INSTANCE))?.graph).toEqual({ complete: false, reason: "network_unread" });
    const partial = reach([instance(), group(GROUP, false)], {
      receipts: [receipt("ec2", { status: "PARTIAL", reason: "Throttled" })],
    }).of(match(INSTANCE));
    expect(partial?.graph).toEqual({ complete: false, reason: "network_unread" });
    // an instance no record holds
    expect(reach([]).of(match(INSTANCE))?.graph).toEqual({ complete: false, reason: "network_unread" });
  });

  it("is placed by an instance ARN as well as by its id", () => {
    const arn = `arn:aws:ec2:${REGION}:${ACCOUNT}:instance/${INSTANCE}`;
    expect(reach([instance(), group(GROUP, false)]).of(match(arn))?.graph).toEqual({ complete: true, internet: [] });
  });
});

describe("the roles a workload holds", () => {
  const profile = (role: string): EvidenceRecord =>
    record("iam.instance_profile", `profile-${role}`, {
      Arn_h: h(`arn:aws:iam::${ACCOUNT}:instance-profile/${role}`),
      Roles: [{ Arn_h: h(roleArn(role)) }],
    });
  const holding = (role: string) =>
    instance({ IamInstanceProfile: { Arn_h: h(`arn:aws:iam::${ACCOUNT}:instance-profile/${role}`) } });
  const iam = { run_id: RUN_ID as never, hub: ACCOUNT as never, now: NOW as never };
  const power = (role: EvidenceRecord, name: string) =>
    reach([holding(name), group(GROUP, false), profile(name), role], { iam }).of(match(INSTANCE));

  it("an administrator role is an admin path, and is cited", () => {
    const role = roleRecord("deploy-runner", { trust: EC2_TRUST, instanceProfile: true, inline: [WILDCARD_ADMIN_DOC] });
    const r = power(role, "deploy-runner");
    expect(r?.power).toEqual({ admin_paths: 1, jewels: 0, data_stores: 0, privileged_workload: false });
    expect(r?.path).toContain(role.eid);
    expect(r?.subjects).toContain(role.eid);
  });

  it("a role that reads data reaches data and no administrator", () => {
    const role = roleRecord("reader", { trust: EC2_TRUST, instanceProfile: true, inline: [READ_ONLY_DOC] });
    expect(power(role, "reader")?.power).toEqual({
      admin_paths: 0,
      jewels: 0,
      data_stores: 1,
      privileged_workload: false,
    });
  });

  it("no role is judged without the scope to judge it in, and a profile whose role was not read holds nothing", () => {
    const role = roleRecord("deploy-runner", { trust: EC2_TRUST, instanceProfile: true, inline: [WILDCARD_ADMIN_DOC] });
    const blind = reach([holding("deploy-runner"), group(GROUP, false), profile("deploy-runner"), role]).of(
      match(INSTANCE),
    );
    expect(blind?.power.admin_paths).toBe(0);
    const unread = reach([holding("deploy-runner"), group(GROUP, false), profile("deploy-runner")], { iam }).of(
      match(INSTANCE),
    );
    expect(unread?.power.admin_paths).toBe(0);
  });
});

describe("a Lambda function", () => {
  const fn = (material: Record<string, JsonValue>) =>
    record("lambda.function", FUNCTION, { PolicyRead: "present", ...material });
  const statement = (over: Record<string, JsonValue>): JsonValue => ({
    Effect: "Allow",
    Action: ["lambda:InvokeFunctionUrl"],
    Principal: { Any: true },
    Condition: [{ op: "StringEquals", key: "lambda:FunctionUrlAuthType", values: [keyed("NONE")] }],
    ...over,
  });

  it("is open to the internet through a URL whose auth is NONE", () => {
    const r = reach([fn({ Policy: { Statement: [statement({})] } })]).of(match(FUNCTION));
    expect(r?.graph).toEqual({ complete: true, internet: ["lambda_url_auth_none"] });
  });

  it("is open through a URL the AI-surface collector read with auth NONE", () => {
    const url = record("ai.endpoint", FUNCTION, { AuthType: "NONE", Tooling: "mcp-server", CorsOpen: false });
    const r = reach([fn({ PolicyRead: "absent" }), url]).of(match(FUNCTION));
    expect(r?.graph).toEqual({ complete: true, internet: ["lambda_url_auth_none"] });
    expect(r?.path).toContain(url.eid);
  });

  it("is inside with no policy, a policy for IAM auth only, or a policy scoped to an account", () => {
    expect(reach([fn({ PolicyRead: "absent" })]).of(match(FUNCTION))?.graph).toEqual({ complete: true, internet: [] });
    const iamAuth = statement({
      Condition: [{ op: "StringEquals", key: "lambda:FunctionUrlAuthType", values: [keyed("AWS_IAM")] }],
    });
    expect(reach([fn({ Policy: { Statement: [iamAuth] } })]).of(match(FUNCTION))?.graph).toEqual({
      complete: true,
      internet: [],
    });
    const scoped = statement({
      Condition: [{ op: "StringEquals", key: "aws:PrincipalAccount", values: [keyed(ACCOUNT)] }],
    });
    expect(reach([fn({ Policy: { Statement: [scoped] } })]).of(match(FUNCTION))?.graph).toEqual({
      complete: true,
      internet: [],
    });
  });

  it("is unknown behind an API Gateway or a load balancer that the run did not read", () => {
    const apigw = statement({
      Action: ["lambda:InvokeFunction"],
      Principal: { Service: ["apigateway.amazonaws.com"] },
      Condition: [],
    });
    const unread = READ.filter((r) => r.collector !== "elb" && r.collector !== "apigateway");
    expect(reach([fn({ Policy: { Statement: [apigw] } })], { receipts: unread }).of(match(FUNCTION))?.graph).toEqual({
      complete: false,
      reason: "targets_unread",
    });
  });

  it("is not told inside when no record holds it", () => {
    expect(reach([]).of(match(FUNCTION))?.graph).toEqual({ complete: false, reason: "network_unread" });
  });
});

describe("the pods that run an image", () => {
  const read = READ;
  const quiet = service("api", { type: "ClusterIP", lb_scheme: "none", external_ips_count: 0 });
  const front = service("web", { type: "LoadBalancer", lb_scheme: "internet-facing", external_ips_count: 0 });

  it("are inside in a cluster with no front door", () => {
    const p = pod("api-1");
    const r = reach([p, quiet], { receipts: read }).of(match(DIGEST));
    expect(r?.graph).toEqual({ complete: true, internet: [] });
    expect(r?.power.privileged_workload).toBe(false);
    expect(r?.path).toEqual([p.eid]);
  });

  it("are unknown in a cluster with an internet-facing service, whose selector is not read", () => {
    expect(reach([pod("api-1"), front], { receipts: read }).of(match(DIGEST))?.graph).toEqual({
      complete: false,
      reason: "targets_unread",
    });
    const ingress = record("k8s.ingress", `${CLUSTER}:ns/web`, { alb_scheme: "internet-facing" }, { cluster: CLUSTER });
    expect(reach([pod("api-1"), ingress], { receipts: read }).of(match(DIGEST))?.graph).toEqual({
      complete: false,
      reason: "targets_unread",
    });
  });

  it("are not told inside when the cluster was not read", () => {
    const partial = [receipt("k8s", { cluster: CLUSTER, status: "PARTIAL", reason: "Throttled" })];
    expect(reach([pod("api-1"), quiet], { receipts: partial }).of(match(DIGEST))?.graph).toEqual({
      complete: false,
      reason: "graph_incomplete",
    });
  });

  it("are privileged when any pod is privileged, or on the host's network or process table", () => {
    const privileged = pod("p", {
      spec: { host_network: false, host_pid: false, containers: [{ privileged: true }], init_containers: [] },
    });
    expect(reach([privileged, quiet], { receipts: read }).of(match(DIGEST))?.power.privileged_workload).toBe(true);
    const hostPid = pod("q", { spec: { host_network: false, host_pid: true, containers: [], init_containers: [] } });
    expect(reach([pod("api-1"), hostPid, quiet], { receipts: read }).of(match(DIGEST))?.power.privileged_workload).toBe(
      true,
    );
  });

  it("are placed by the match's digest when its resource is not the digest", () => {
    const r = reach([pod("api-1"), quiet], { receipts: read }).of(match("arn:aws:ecr:x", { digest: DIGEST }));
    expect(r?.graph).toEqual({ complete: true, internet: [] });
  });

  it("an image nothing in the cluster runs is not placed", () => {
    expect(reach([pod("api-1"), quiet], { receipts: read }).of(match(`sha256:${"c".repeat(64)}`))).toBeUndefined();
  });
});

describe("a resource this file cannot place", () => {
  it("is left to the caller", () => {
    expect(reach([]).of(match("arn:aws:rds:us-east-1:123456789012:db:main"))).toBeUndefined();
  });
});

describe("what Inspector says", () => {
  const seen = (over: Partial<InspectorSeen>): InspectorSeen => ({
    resource: INSTANCE,
    type: "flaw",
    exploit_available: "UNKNOWN",
    ...over,
  });

  it("a network-reachability finding on the resource, and the exploit flag of this flaw", () => {
    const r = reach([], {
      inspector: [
        seen({ type: "network" }),
        seen({ vuln_id: "CVE-2026-1", exploit_available: "YES" }),
        seen({ vuln_id: "CVE-2026-9", exploit_available: "NO" }),
      ],
    });
    expect(r.inspector(match(INSTANCE), adv)).toEqual({ exploit_available: "YES", network_reachable: true });
  });

  it("names the flaw by any of its ids", () => {
    const aliased = advisory({ id: "GHSA-aaaa-bbbb-cccc", aliases: [{ id: "CVE-2026-1", edge: "github_reviewed" }] });
    const r = reach([], { inspector: [seen({ vuln_id: "CVE-2026-1", exploit_available: "YES" })] });
    expect(r.inspector(match(INSTANCE), aliased)).toEqual({ exploit_available: "YES", network_reachable: false });
  });

  it("says nothing of a resource Inspector did not name", () => {
    expect(reach([], { inspector: [seen({ resource: "i-other" })] }).inspector(match(INSTANCE), adv)).toBeUndefined();
  });
});

// ---- what stands in front of a workload: load balancers and API stages ----

const ALB = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/app/web/50dc6c495c0c9188`;
const NLB = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/net/edge/60dc6c495c0c9188`;
const LISTENER = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:listener/app/web/50dc6c495c0c9188/f2f7dc8efc522ab2`;
const FRONT = "sg-0fedcba9876543210";
const IP = "10.0.1.5";

const balancer = (arn: string, over: Record<string, JsonValue> = {}): EvidenceRecord =>
  record("elb.load_balancer", arn, {
    type: "application",
    scheme: "internet-facing",
    state: "active",
    securityGroups_h: [keyed(FRONT)],
    listeners: [{ arn_h: keyed(LISTENER), port: 443, protocol: "HTTPS" }],
    listenersRead: true,
    targetsRead: true,
    instanceTargets_h: [keyed(INSTANCE)],
    ...over,
  });
// Each function an open method names, by its version or alias where one follows the name.
const routeTo = (target: string): Record<string, JsonValue> => {
  const [, fn = target, text] = /^(arn:.*:function:[^:]+)(?::(.+))?$/.exec(target) ?? [];
  const qualifier = text === undefined || text === "$LATEST" ? "latest" : /^[0-9]+$/.test(text) ? "version" : "alias";
  return { function_h: keyed(fn), qualifier, target_h: keyed(qualifier === "latest" ? fn : target) };
};
const api = (
  key: string,
  over: Record<string, JsonValue> = {},
  targets: readonly string[] = over.openLambdaTargets_h === undefined ? [FUNCTION] : [],
): EvidenceRecord => {
  const routes = targets.map(routeTo);
  return {
    ...record("apigw.api", key, {
      apiType: "rest",
      endpointType: "REGIONAL",
      stageCount: 1,
      stagesRead: true,
      targetsRead: true,
      openLambdaTargets_h: routes.map((r) => r.function_h as string),
      ...over,
    }),
    volatile: routes.length === 0 ? {} : { openLambdaRoutes: routes },
  };
};
const world = (id: string, port = 443) =>
  record("ec2.security_group", id, {
    GroupId_h: keyed(id),
    IpPermissions: [
      { IpProtocol: "tcp", FromPort: port, ToPort: port, IpRanges: [{ CidrIp: "0.0.0.0/0", CidrIp_v4prefixlen: 0 }] },
    ],
  });

describe("an EC2 instance behind a load balancer", () => {
  const closed = (): EvidenceRecord[] => [instance(), group(GROUP, false)];

  it("is open to the internet through an internet-facing balancer whose group admits the world on a listener port", () => {
    const lb = balancer(ALB);
    const front = world(FRONT);
    const r = reach([...closed(), lb, front]).of(match(INSTANCE));
    expect(r?.graph).toEqual({ complete: true, internet: ["load_balancer"] });
    expect(r?.path).toEqual([r?.path[0], lb.eid, front.eid]);
  });

  it("is inside behind an internal balancer, or one whose group admits only the office or another port", () => {
    expect(
      reach([...closed(), balancer(ALB, { scheme: "internal" }), world(FRONT)]).of(match(INSTANCE))?.graph,
    ).toEqual({ complete: true, internet: [] });
    expect(reach([...closed(), balancer(ALB), group(FRONT, false)]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: [],
    });
    expect(reach([...closed(), balancer(ALB), world(FRONT, 8443)]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: [],
    });
  });

  it("a network balancer with no security group is open on its listener ports", () => {
    const nlb = balancer(NLB, { type: "network", securityGroups_h: [] });
    expect(reach([...closed(), nlb]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: ["load_balancer"],
    });
  });

  it("is open through an address target that is one of the instance's own interfaces", () => {
    const eni = record("ec2.eni", "eni-0123456789abcdef0", { PrivateIpAddress_h: keyed(IP) });
    const i = instance();
    i.volatile = { NetworkInterfaces: [{ NetworkInterfaceId_h: keyed("eni-0123456789abcdef0") }] };
    const lb = balancer(ALB, { instanceTargets_h: [], ipTargets_h: [keyed(IP)] });
    expect(reach([i, group(GROUP, false), eni, lb, world(FRONT)]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: ["load_balancer"],
    });
  });

  it("is not the target of an address no interface of the region explains: pods and secondary addresses are not placed here", () => {
    const lb = balancer(ALB, { instanceTargets_h: [], ipTargets_h: [keyed(IP)] });
    expect(reach([...closed(), lb, world(FRONT)]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: [],
    });
  });

  it("is not told inside when an internet-facing balancer's targets, listeners or guard were not read", () => {
    const unread = { complete: false, reason: "targets_unread" };
    expect(
      reach([...closed(), balancer(ALB, { instanceTargets_h: [], targetsRead: false }), world(FRONT)]).of(
        match(INSTANCE),
      )?.graph,
    ).toEqual(unread);
    expect(reach([...closed(), balancer(ALB)]).of(match(INSTANCE))?.graph).toEqual({
      complete: false,
      reason: "network_unread",
    });
    expect(
      reach([...closed(), balancer(ALB, { listenersRead: false }), world(FRONT)]).of(match(INSTANCE))?.graph,
    ).toEqual({
      complete: false,
      reason: "network_unread",
    });
  });

  it("is not told inside when the load balancers of its region were not read", () => {
    const denied = [
      receipt("ec2"),
      receipt("apigateway"),
      receipt("elb", { status: "FAILED", reason: "AccessDenied" }),
    ];
    expect(reach(closed(), { receipts: denied }).of(match(INSTANCE))?.graph).toEqual({
      complete: false,
      reason: "network_unread",
    });
  });

  it("keeps the public address path when the instance is open by itself and also behind a balancer", () => {
    const open = [instance({ PublicIpAddress_h: keyed("203.0.113.9") }), group(GROUP, true)];
    expect(reach([...open, balancer(ALB), world(FRONT)]).of(match(INSTANCE))?.graph).toEqual({
      complete: true,
      internet: ["public_address_open_sg", "load_balancer"],
    });
  });
});

describe("many workloads behind the same balancers", () => {
  it("works out what stands in front of a balancer once, not once for each workload", () => {
    const NLB_LISTENER = LISTENER.replace("/app/web/", "/net/edge/");
    // How often one field of a record is read. The group is read for the way in, the API for what hands the balancer
    // traffic, and the balancer's own id for the network balancers in front of it.
    const counted = (r: EvidenceRecord, field: "material" | "source" | "resource", tally: Record<string, number>) => {
      const value = r[field];
      tally[field] = 0;
      return Object.defineProperty(r, field, {
        enumerable: true,
        get: () => {
          tally[field] = (tally[field] ?? 0) + 1;
          return value;
        },
      });
    };
    const reads = (count: number) => {
      const tally: Record<string, number> = {};
      const ids = Array.from({ length: count }, (_, i) => `i-${String(i).padStart(17, "0")}`);
      const relay = {
        ...balancer(NLB, {
          type: "network",
          instanceTargets_h: [],
          listeners: [{ arn_h: keyed(NLB_LISTENER), port: 443, protocol: "TCP" }],
          balancerTargets_h: [keyed(ALB)],
        }),
        volatile: { balancerTargetPaths: [{ balancer_h: keyed(ALB), port: 443, listener_h: keyed(NLB_LISTENER) }] },
      };
      const idx = reach([
        ...ids.map((id) => record("ec2.instance", id, { SecurityGroups: [{ GroupId_h: keyed(GROUP) }] })),
        group(GROUP, false),
        counted(world(FRONT), "material", tally),
        counted(
          api("http/h1", { apiType: "http", openLambdaTargets_h: [], openListenerTargets_h: [keyed(NLB_LISTENER)] }),
          "source",
          tally,
        ),
        relay,
        counted(balancer(ALB, { scheme: "internal", instanceTargets_h: ids.map(keyed) }), "resource", tally),
      ]);
      const before = { ...tally };
      for (const id of ids)
        expect(idx.of(match(id))?.graph).toEqual({ complete: true, internet: ["load_balancer", "public_api_stage"] });
      return Object.fromEntries(Object.entries(tally).map(([field, n]) => [field, n - (before[field] ?? 0)]));
    };
    const one = reads(1);
    for (const field of ["material", "source", "resource"]) expect(one[field]).toBeGreaterThan(0);
    expect(reads(40)).toEqual(one);
  });
});

describe("an EC2 instance behind an API", () => {
  it("is open through the listener an unauthenticated HTTP route of a deployed API points at, even when the balancer is internal", () => {
    const lb = balancer(ALB, { scheme: "internal" });
    const a = api("http/h1", { apiType: "http", openLambdaTargets_h: [], openListenerTargets_h: [keyed(LISTENER)] });
    const r = reach([instance(), group(GROUP, false), lb, a]).of(match(INSTANCE));
    expect(r?.graph).toEqual({ complete: true, internet: ["public_api_stage"] });
    expect(r?.path).toContain(a.eid);
  });

  it("is inside when the API has no stage or is private", () => {
    const base = { apiType: "http", openLambdaTargets_h: [], openListenerTargets_h: [keyed(LISTENER)] };
    const lb = balancer(ALB, { scheme: "internal" });
    for (const over of [{ stageCount: 0 }, { endpointType: "PRIVATE" }] as Record<string, JsonValue>[]) {
      expect(
        reach([instance(), group(GROUP, false), lb, api("http/h1", { ...base, ...over })]).of(match(INSTANCE))?.graph,
      ).toEqual({ complete: true, internet: [] });
    }
  });
});

describe("a Lambda function behind a front end", () => {
  const fn = (material: Record<string, JsonValue> = {}) =>
    record("lambda.function", FUNCTION, { PolicyRead: "absent", ...material });
  const apigwPolicy = {
    Statement: [
      {
        Effect: "Allow",
        Action: ["lambda:InvokeFunction"],
        Principal: { Service: ["apigateway.amazonaws.com"] },
        Condition: [],
      },
    ],
  };

  it("is open through a deployed API's unauthenticated method, with the API cited", () => {
    const a = api("rest/r1");
    const r = reach([fn(), a]).of(match(FUNCTION));
    expect(r?.graph).toEqual({ complete: true, internet: ["public_api_stage"] });
    expect(r?.path).toContain(a.eid);
  });

  it("is open through an internet-facing balancer that targets it", () => {
    const lb = balancer(ALB, { instanceTargets_h: [], lambdaTargets_h: [keyed(FUNCTION)] });
    expect(reach([fn(), lb, world(FRONT)]).of(match(FUNCTION))?.graph).toEqual({
      complete: true,
      internet: ["load_balancer"],
    });
  });

  it("is open through a function URL and an API at once, listing both", () => {
    const url = record("ai.endpoint", FUNCTION, { AuthType: "NONE", Tooling: "mcp-server", CorsOpen: false });
    expect(reach([fn(), url, api("rest/r1")]).of(match(FUNCTION))?.graph).toEqual({
      complete: true,
      internet: ["lambda_url_auth_none", "public_api_stage"],
    });
  });

  it("is inside when a policy lets a front end invoke it but every API and balancer was read and none reaches it", () => {
    const other = api("rest/r2", { openLambdaTargets_h: [keyed("arn:aws:lambda:x:1:function:other")] });
    expect(reach([fn({ PolicyRead: "present", Policy: apigwPolicy }), other]).of(match(FUNCTION))?.graph).toEqual({
      complete: true,
      internet: [],
    });
  });

  it("is unknown when a policy lets a front end invoke it and an API's targets were not read, or the APIs were not", () => {
    const f = fn({ PolicyRead: "present", Policy: apigwPolicy });
    expect(
      reach([f, api("rest/r2", { openLambdaTargets_h: [], targetsRead: false })]).of(match(FUNCTION))?.graph,
    ).toEqual({ complete: false, reason: "targets_unread" });
    const unread = [receipt("ec2"), receipt("elb"), receipt("lambda"), receipt("apigateway", { status: "FAILED" })];
    expect(reach([f], { receipts: unread }).of(match(FUNCTION))?.graph).toEqual({
      complete: false,
      reason: "targets_unread",
    });
  });

  it("is unknown when an API whose default endpoint is disabled reaches it, since a domain may still serve it", () => {
    const a = api("rest/r1", { executeApiDisabled: true });
    expect(reach([fn(), a]).of(match(FUNCTION))?.graph).toEqual({ complete: false, reason: "targets_unread" });
  });

  it("is not reached by a private API, one with no stage, or one that requires an authorizer on its method", () => {
    for (const over of [{ endpointType: "PRIVATE" }, { stageCount: 0 }, { openLambdaTargets_h: [] }] as Record<
      string,
      JsonValue
    >[]) {
      expect(reach([fn(), api("rest/r1", over)]).of(match(FUNCTION))?.graph).toEqual({ complete: true, internet: [] });
    }
  });
});

// ---- the role a pod holds ----

describe("the role a pod holds", () => {
  const iam = { run_id: RUN_ID as never, hub: ACCOUNT as never, now: NOW as never };
  const quiet = service("api", { type: "ClusterIP", lb_scheme: "none", external_ips_count: 0 });
  const NS = "payments";
  const join = (over: Record<string, JsonValue> = {}) => ({ ns: keyed(NS), ...over });
  // The collector writes the namespace and account names as the join keys: a reserved name literally, else keyed.
  const podAs = (sa: string) => {
    const p = pod("api-1");
    p.volatile = { join: join(), runs_as: sa === "default" ? sa : keyed(sa) };
    return p;
  };
  const account = (sa: string, material: Record<string, JsonValue>, cluster = CLUSTER) => {
    const r = record(
      "k8s.serviceaccount",
      `${cluster}:${NS}/${sa}`,
      { irsa_role_arn_h: null, ...material },
      { cluster },
    );
    r.volatile = { join: { ns: keyed(NS), name: keyed(sa) } };
    return r;
  };
  const association = (sa: string, role: string, cluster = CLUSTER, ns = NS) => {
    const r = record("eks.pod_identity_assoc", `${cluster}/${ns}/${sa}`, {
      roleArn_h: h(roleArn(role)),
      clusterName_h: keyed(cluster),
      namespace_h: keyed(ns),
      serviceAccount_h: keyed(sa),
    });
    r.cluster_attribution = { cluster, basis: "eks_api" } as never;
    return r;
  };
  const admin = roleRecord("deploy", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
  const reader = roleRecord("reader", { trust: EC2_TRUST, inline: [READ_ONLY_DOC] });
  const power = (records: EvidenceRecord[]) => reach(records, { iam }).of(match(DIGEST))?.power;

  it("an administrator role bound by a Pod Identity association is an admin path, and the role and association are cited", () => {
    const a = association("api", "deploy");
    const r = reach([podAs("api"), quiet, admin, a], { iam }).of(match(DIGEST));
    expect(r?.power).toMatchObject({ admin_paths: 1, privileged_workload: false });
    expect(r?.path).toEqual(expect.arrayContaining([admin.eid, a.eid]));
    expect(r?.subjects).toContain(admin.eid);
  });

  it("a role named by the service account's IRSA annotation is judged the same way", () => {
    const sa = account("api", { irsa_role_arn_h: h(roleArn("deploy")) });
    const r = reach([podAs("api"), quiet, admin, sa], { iam }).of(match(DIGEST));
    expect(r?.power.admin_paths).toBe(1);
    expect(r?.path).toEqual(expect.arrayContaining([admin.eid, sa.eid]));
  });

  it("a role that reads data reaches data and no administrator", () => {
    expect(power([podAs("api"), quiet, reader, association("api", "reader")])).toMatchObject({
      admin_paths: 0,
      data_stores: 1,
    });
  });

  it("a pod with no service account named runs as the namespace's default account", () => {
    const a = association("default", "deploy");
    // the default service account's name is kept literal in the join keys.
    a.material = { ...a.material, serviceAccount: "default" };
    delete (a.material as Record<string, JsonValue>).serviceAccount_h;
    expect(power([podAs("default"), quiet, admin, a])?.admin_paths).toBe(1);
  });

  it("holds nothing from an association for another service account, namespace or cluster", () => {
    expect(power([podAs("api"), quiet, admin, association("other", "deploy")])?.admin_paths).toBe(0);
    expect(power([podAs("api"), quiet, admin, association("api", "deploy", CLUSTER, "elsewhere")])?.admin_paths).toBe(
      0,
    );
    expect(power([podAs("api"), quiet, admin, association("api", "deploy", "another-cluster")])?.admin_paths).toBe(0);
  });

  it("holds nothing when the role was not read, or when no scope judges it", () => {
    expect(power([podAs("api"), quiet, association("api", "deploy")])?.admin_paths).toBe(0);
    expect(reach([podAs("api"), quiet, admin, association("api", "deploy")]).of(match(DIGEST))?.power.admin_paths).toBe(
      0,
    );
  });

  it("counts each role once when both an association and an annotation name it", () => {
    const sa = account("api", { irsa_role_arn_h: h(roleArn("deploy")) });
    expect(power([podAs("api"), quiet, admin, sa, association("api", "deploy")])?.admin_paths).toBe(1);
  });
});

it("joins a running ECS image to an exact ENI, its subnet route, ingress group and the task role", () => {
  const role = roleRecord("task-app", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
  const roleHash = role.material.Arn_h;
  expect(typeof roleHash).toBe("string");
  const eni = "eni-0123456789abcdef0";
  const vpc = keyed("vpc-0123456789abcdef0");
  const subnet = keyed("subnet-0123456789abcdef0");
  const image = record("sw.image", DIGEST, {
    digest: DIGEST,
    ecs_tasks: [
      {
        task_h: keyed("task"),
        cluster_h: keyed("cluster"),
        created_at: NOW,
        eni_h: keyed(eni),
        task_role_h: roleHash ?? "",
      },
    ],
  });
  const eniRecord = record("ec2.eni", eni, {
    Status: "in-use",
    OwnerId: ACCOUNT,
    VpcId_h: vpc,
    SubnetId_h: subnet,
    Association: { PublicIp_h: keyed("203.0.113.7") },
    Groups: [{ GroupId_h: keyed(GROUP) }],
  });
  const publicEni = {
    ...eniRecord,
    volatile: {
      SubnetNetwork: {
        vpc_h: vpc,
        subnet_h: subnet,
        inventory_sha256: sha256Hex("network"),
        route: "direct",
        routeReason: "DefaultInternetGatewayRoute",
        aclReason: "Read",
        entries: [false, true].map((egress) => ({ number: 100, egress, protocol: "-1", action: "allow", world: true })),
      },
    },
  };
  const securityGroup = group(GROUP, true);
  securityGroup.material.VpcId_h = vpc;
  const index = reach([image, publicEni, securityGroup, role], {
    iam: { run_id: RUN_ID as never, hub: ACCOUNT as never, now: NOW as never },
  });
  expect(index.of(match(DIGEST), image)).toMatchObject({
    graph: { complete: true, internet: ["public_address_open_sg"] },
    power: { admin_paths: 1 },
    path: [image.eid, publicEni.eid, securityGroup.eid, role.eid],
  });
  expect(reach([image, eniRecord, securityGroup]).of(match(DIGEST), image)?.graph).toEqual({
    complete: false,
    reason: "network_unread",
  });
  expect(
    reach([image, publicEni, securityGroup]).of(match(DIGEST), {
      ...image,
      source: { ...image.source, region: "us-west-1" as never },
    }),
  ).toBeUndefined();
});

it.each([
  ["internet-facing", ["load_balancer"]],
  ["internal-public-api", ["public_api_stage"]],
  ["internal-api-unread", null],
  ["internal-listener-unread", null],
  ["internal-nlb", null],
  ["internal-api-in-another-region", []],
] as const)(
  "M1 counts the supported path to an ECS task through the attached interface, listener and backend port (%s)",
  (mode, paths) => {
    const eni = "eni-0123456789abcdef0";
    const address = keyed("10.0.0.25");
    const vpc = keyed("vpc-0123456789abcdef0");
    const frontend = "sg-0123456789abcdef1";
    const listener = keyed("listener");
    const image = record("sw.image", DIGEST, {
      digest: DIGEST,
      ecs_tasks: [
        {
          task_h: keyed("task"),
          cluster_h: keyed("cluster"),
          created_at: NOW,
          eni_h: keyed(eni),
        },
      ],
    });
    const iface = record("ec2.eni", eni, {
      Status: "in-use",
      OwnerId: ACCOUNT,
      VpcId_h: vpc,
      SubnetId_h: keyed("subnet-0123456789abcdef0"),
      PrivateIpAddress_h: address,
      Groups: [{ GroupId_h: keyed(GROUP) }],
    });
    const lb = record("elb.load_balancer", "balancer", {
      type: mode === "internal-nlb" ? "network" : "application",
      scheme: mode === "internet-facing" ? mode : "internal",
      securityGroups_h: [keyed(frontend)],
      listenersRead: mode !== "internal-listener-unread",
      targetsRead: true,
      listeners: mode === "internal-listener-unread" ? [] : [{ arn_h: listener, port: 443, protocol: "HTTPS" }],
      ipTargets_h: [address],
      ipTargetPaths:
        mode === "internal-nlb" ? [] : [{ address_h: address, vpc_h: vpc, port: 8080, listener_h: listener }],
    });
    const backend = (port: number) =>
      record("ec2.security_group", GROUP, {
        VpcId_h: vpc,
        IpPermissions: [
          { IpProtocol: "tcp", FromPort: port, ToPort: port, UserIdGroupPairs: [{ GroupId_h: keyed(frontend) }] },
        ],
      });
    const api = record(
      "apigw.api",
      "front-api",
      {
        endpointType: "REGIONAL",
        stageCount: 1,
        stagesRead: true,
        targetsRead: true,
        openListenerTargets_h: [listener],
      },
      mode === "internal-api-in-another-region" ? { region: "us-west-2" } : {},
    );
    const ports = mode === "internal-api-unread" ? READ.filter((r) => r.collector !== "apigateway") : READ;
    const routes = mode === "internet-facing" || mode === "internal-api-unread" ? [] : [api];
    const ofPort = (port: number) =>
      reach([image, iface, lb, group(frontend, true), backend(port), ...routes], { receipts: ports }).of(
        match(DIGEST),
        image,
      )?.graph;
    expect(ofPort(8080)).toEqual(
      paths === null ? { complete: false, reason: "targets_unread" } : { complete: true, internet: paths },
    );
    expect(ofPort(8888)).toEqual(
      paths?.length === 0 ? { complete: true, internet: [] } : { complete: false, reason: "targets_unread" },
    );
  },
);

const TASK_ENI = "eni-0123456789abcdef0";
const TASK_VPC = "vpc-0123456789abcdef0";
const TASK_IP = "10.0.0.25";
const ALB_GROUP = "sg-0123456789abcdef1";
const R2_IAM = { run_id: RUN_ID, hub: ACCOUNT, now: NOW };

function taskImage(role?: EvidenceRecord) {
  return record("sw.image", DIGEST, {
    digest: DIGEST,
    ecs_tasks: [
      {
        task_h: keyed("task"),
        cluster_h: keyed("cluster"),
        created_at: NOW,
        eni_h: keyed(TASK_ENI),
        ...(role === undefined ? {} : { task_role_h: role.material.Arn_h ?? "" }),
      },
    ],
  });
}

function taskEni() {
  return normalized("ec2.eni", {
    NetworkInterfaceId: TASK_ENI,
    Status: "in-use",
    OwnerId: ACCOUNT,
    VpcId: TASK_VPC,
    SubnetId: "subnet-0123456789abcdef0",
    PrivateIpAddress: TASK_IP,
    Groups: [{ GroupId: GROUP }],
  });
}

function normalized(kind: "ec2.eni" | "ec2.security_group" | "elb.load_balancer", raw: object) {
  const result = normaliseEvidence(kind, raw, normaliseCtx({ keyed: (v) => keyed(v) as never }));
  if (!result.ok) throw new Error(result.reason);
  return result.record;
}

it("H1 proves ALB-fronted ECS reach from the ELB XML response through the installed read adapter", async () => {
  const base = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}`;
  const alb = `${base}:loadbalancer/app/front/50dc6c495c0c9188`;
  const listener = `${base}:listener/app/front/50dc6c495c0c9188/f2f7dc8efc522ab2`;
  const target = `${base}:targetgroup/web/73e2d6bc24d8a067`;
  const answers = new Map([
    [
      "DescribeLoadBalancers",
      `<LoadBalancers><member><LoadBalancerArn>${alb}</LoadBalancerArn><VpcId>${TASK_VPC}</VpcId><Type>application</Type><Scheme>internet-facing</Scheme><SecurityGroups><member>${ALB_GROUP}</member></SecurityGroups></member></LoadBalancers>`,
    ],
    [
      "DescribeListeners",
      `<Listeners><member><ListenerArn>${listener}</ListenerArn><LoadBalancerArn>${alb}</LoadBalancerArn><Protocol>HTTPS</Protocol><Port>443</Port><DefaultActions><member><Type>forward</Type><TargetGroupArn>${target}</TargetGroupArn></member></DefaultActions></member></Listeners>`,
    ],
    [
      "DescribeTargetGroups",
      `<TargetGroups><member><TargetGroupArn>${target}</TargetGroupArn><TargetType>ip</TargetType><Protocol>HTTP</Protocol><VpcId>${TASK_VPC}</VpcId><LoadBalancerArns><member>${alb}</member></LoadBalancerArns></member></TargetGroups>`,
    ],
    [
      "DescribeTargetHealth",
      `<TargetHealthDescriptions><member><Target><Id>${TASK_IP}</Id><Port>8080</Port></Target><TargetHealth><State>healthy</State></TargetHealth></member></TargetHealthDescriptions>`,
    ],
  ]);
  const wire = new Fake((req) => {
    const op = new URLSearchParams(req.body.toString("utf8")).get("Action") ?? "";
    const answer = answers.get(op);
    if (answer === undefined) throw new Error(`Unexpected request ${op}`);
    return xmlAnswer(`<${op}Response><${op}Result>${answer}</${op}Result></${op}Response>`);
  });
  const { ctx, pages, sink } = makeCtx({ account: ACCOUNT, region: REGION });
  const adapter = elbReadsFrom(elbV2Client(serviceOptions(wire.transport, { region: REGION })), () =>
    Promise.resolve(),
  );
  expect((await collectElb(ctx, { clients: { elb: () => adapter } }, sink)).receipt.status).toBe("OK");
  const balancers = pages
    .flatMap((page) => (page.body as { loadBalancers: object[] }).loadBalancers)
    .map((raw) => normalized("elb.load_balancer", raw));
  expect(balancers).toHaveLength(1);
  const backend = normalized("ec2.security_group", {
    GroupId: GROUP,
    VpcId: TASK_VPC,
    IpPermissions: [{ IpProtocol: "tcp", FromPort: 8080, ToPort: 8080, UserIdGroupPairs: [{ GroupId: ALB_GROUP }] }],
  });
  const image = taskImage();
  expect(
    reach([image, taskEni(), backend, group(ALB_GROUP, true), ...balancers]).of(match(DIGEST), image)?.graph,
  ).toEqual({ complete: true, internet: ["load_balancer"] });
});

function viewComposition(extra: Partial<Composition>): Composition {
  return {
    keyed,
    packages: [],
    packageEids: new Map(),
    platforms: [],
    platformEids: new Map(),
    vulnInspector: [],
    vulnBlindSeen: [],
    vulnCells: [],
    vulnSources: { eks: [], rds: [], data: [] },
    jewelReach: null,
    ...extra,
  } as Composition;
}

it("H2 retains exposure, execution-role power, graph reach and Inspector exploit evidence for a published Lambda version", () => {
  const resource = `${FUNCTION}:7`;
  const pkg = packageRaw({
    resource,
    name: "left-pad",
    version: "1.3.0",
    ecosystem: "npm",
    source: "inspector",
    reported_by: "scanner",
    captured_at: NOW,
  });
  if (pkg === null) throw new Error("Inspector package");
  const role = roleRecord("lambda-app", { trust: EC2_TRUST, inline: [READ_ONLY_DOC] });
  const fn = record("lambda.function", FUNCTION, { PolicyRead: "absent", Role_h: role.material.Arn_h ?? "" });
  const url = record("ai.endpoint", FUNCTION, { AuthType: "NONE" });
  const software = record("sw.package", pkg.key, { resource_h: keyed(resource) });
  const inspector: InspectorSeen[] = [{ resource: FUNCTION, type: "flaw", vuln_id: adv.id, exploit_available: "YES" }];
  const m = matchOf({
    resource,
    advisory: adv.id,
    identity: "purl:pkg:npm/left-pad",
    installed: "1.3.0",
    source: "inspector",
  });
  const c = viewComposition({
    packages: [pkg],
    packageEids: new Map([[pkg.key, software.eid]]),
    vulnInspector: inspector,
    jewelReach: (requests) => new Map(requests.filter((r) => r.refs.includes(role.eid)).map((r) => [r.case_id, 2])),
  });
  const evidence = [fn, url, role, software];
  const index = reach(evidence, { inspector, iam: R2_IAM });
  expect(index.of(m)?.power.data_stores).toBe(1);
  const build = { matches: [m], advisories: new Map([[adv.id, { ...adv, impact: "takeover" as const }]]) };
  expect(
    vulnViewOf({ ...c, jewelReach: null }, build, READ, evidence, { iam: R2_IAM }).view.items[0]?.facts.power,
  ).toBe("data");
  const { view } = vulnViewOf(c, build, READ, evidence, { iam: R2_IAM });
  expect(view.items[0]?.facts).toMatchObject({
    exposure: "internet",
    exploited: "public",
    power: "admin_or_jewel",
    path: [fn.eid, url.eid, role.eid],
  });
  const exact = reach(evidence, {
    inspector: [...inspector, { resource, type: "flaw", vuln_id: adv.id, exploit_available: "NO" }],
  });
  expect(exact.inspector(m, adv)?.exploit_available).toBe("NO");
});

it("H3 treats a normalized zero-ingress task group as isolated", () => {
  const closed = normalized("ec2.security_group", { GroupId: GROUP, VpcId: TASK_VPC, IpPermissions: [] });
  expect(closed.material).not.toHaveProperty("IpPermissions");
  const image = taskImage();
  expect(reach([image, taskEni(), closed]).of(match(DIGEST), image)?.graph).toEqual({ complete: true, internet: [] });
});

it.each(["jewel", "Inspector"] as const)("M2 counts %s reach on EC2 blind rows", (via) => {
  const host = instance(via === "Inspector" ? { PublicIpAddress_h: keyed("203.0.113.5") } : {});
  const coverage = record("insp.coverage", "coverage", {
    account: ACCOUNT,
    resource_h: keyed(INSTANCE),
    resource_type: "AWS_EC2_INSTANCE",
    scan_type: "PACKAGE",
    scan_status: "INACTIVE",
    reason: "UNMANAGED_EC2_INSTANCE",
  });
  const c = viewComposition({
    vulnBlindSeen:
      via === "Inspector"
        ? [
            {
              row: "none",
              eid: coverage.eid,
              resource: "instance",
              reason: "inspector_not_scanning",
              scan_status: "UNMANAGED_EC2_INSTANCE",
            },
          ]
        : [{ row: "none", eid: host.eid, resource: "instance", reason: "ssm_unmanaged" }],
    jewelReach:
      via === "jewel"
        ? (requests) => new Map(requests.filter((r) => r.refs.includes(host.eid)).map((r) => [r.case_id, 1]))
        : null,
  });
  const evidence = [host, coverage, group(GROUP, via === "Inspector")];
  const built = vulnViewOf(c, { matches: [], advisories: new Map() }, READ, evidence);
  expect(built.view.blind).toMatchObject([{ reach: true }]);
  const ctx = buildRuleCtx(
    RuleCtxInput.parse(
      vulnInput(
        evidence,
        { blind: built.view.blind ?? [] },
        {
          vulnEc2BlindInternet: built.ec2BlindInternet,
        },
      ),
    ),
  );
  expect(V050.evaluate(ctx)).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        facts: expect.objectContaining({ check: "INSTANCE_NOT_MANAGED", reach: 1 }),
        exposure: expect.objectContaining({ internet: via === "Inspector" }),
      }),
    ]),
  );
});

it("L1 keeps mixed ECS and EKS image exposure unknown when the powerful private task's pods are unread", () => {
  const role = roleRecord("task-app", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
  const image = taskImage(role);
  const closed = group(GROUP, false);
  closed.material.VpcId_h = keyed(TASK_VPC);
  const frontend = service("web", { type: "LoadBalancer", lb_scheme: "internet-facing", external_ips_count: 0 });
  expect(
    reach([image, taskEni(), closed, role, pod("api"), frontend], { iam: R2_IAM }).of(match(DIGEST), image),
  ).toMatchObject({
    graph: { complete: false, reason: "targets_unread" },
    power: { admin_paths: 1 },
  });
});

it.each([
  ["public VPC link", "REGIONAL", "NONE", true, true, true],
  ["private API", "PRIVATE", "NONE", true, true, false],
  ["authenticated method", "REGIONAL", "AWS_IAM", true, true, false],
  ["undeployed API", "REGIONAL", "NONE", false, true, false],
  ["unrelated targets", "REGIONAL", "NONE", true, false, false],
  ["API in another Region", "REGIONAL", "NONE", true, true, false],
] as const)(
  "M1 REST API VPC link reach for ECS and EC2 (%s)",
  async (_case, endpoint, authorizationType, deployed, targeted, unresolved) => {
    const api = "abc123";
    const methodIntegration = {
      type: "HTTP_PROXY",
      connectionType: "VPC_LINK",
      connectionId: "link7",
      uri: "https://backend.example.invalid/",
    };
    const wire = new Fake((req) => {
      switch (req.path) {
        case "/restapis":
          return jsonAnswer(
            { item: [{ id: api, endpointConfiguration: { types: [endpoint] } }] },
            200,
            "application/json",
          );
        case "/v2/apis":
          return jsonAnswer({ items: [] }, 200, "application/json");
        case "/domainnames":
          return jsonAnswer({ item: [] }, 200, "application/json");
        case "/v2/domainnames":
          return jsonAnswer({ items: [] }, 200, "application/json");
        case `/restapis/${api}/stages`:
          return jsonAnswer({ item: deployed ? [{ stageName: "prod" }] : [] }, 200, "application/json");
        case `/restapis/${api}/resources`:
          return jsonAnswer({ item: [{ id: "r1", resourceMethods: { GET: {} } }] }, 200, "application/json");
        case `/restapis/${api}/resources/r1/methods/GET`:
          return jsonAnswer({ authorizationType, methodIntegration }, 200, "application/json");
        default:
          throw new Error(`Unexpected request ${req.path}`);
      }
    });
    const apiRegion = _case === "API in another Region" ? "us-west-2" : REGION;
    const { ctx, pages, sink } = makeCtx({ account: ACCOUNT, region: apiRegion });
    const opts = serviceOptions(wire.transport, { region: apiRegion });
    const read = apiGatewayReadsFrom(apiGatewayClient(opts), apiGatewayV2Client(opts), () => Promise.resolve());
    expect((await collectApiGateway(ctx, { clients: { apigateway: () => read } }, sink)).receipt.status).toBe("OK");
    const apis = pages.flatMap((page) =>
      (page.body as { apis: object[] }).apis.map((raw) => {
        const result = normaliseEvidence(
          "apigw.api",
          raw,
          normaliseCtx({ region: apiRegion, keyed: (v) => keyed(v) as never, source: page.source }),
        );
        if (!result.ok) throw new Error(result.reason);
        return result.record;
      }),
    );
    expect(apis).toHaveLength(1);
    const hostEni = "eni-0123456789abcdef9";
    const hostAddress = "10.0.0.27";
    const host = { ...instance(), volatile: { NetworkInterfaces: [{ NetworkInterfaceId_h: keyed(hostEni) }] } };
    const image = taskImage();
    const nlb = normalized("elb.load_balancer", {
      arn: `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}:loadbalancer/net/service/50dc6c495c0c9188`,
      type: "network",
      scheme: "internal",
      listenersRead: true,
      targetsRead: true,
      ipTargets: targeted ? [TASK_IP, hostAddress] : ["10.0.0.29"],
    });
    const idx = reach([
      host,
      normalized("ec2.eni", { NetworkInterfaceId: hostEni, PrivateIpAddress: hostAddress }),
      image,
      taskEni(),
      normalized("ec2.security_group", { GroupId: GROUP, VpcId: TASK_VPC, IpPermissions: [] }),
      nlb,
      ...apis,
    ]);
    const expected = unresolved ? { complete: false, reason: "targets_unread" } : { complete: true, internet: [] };
    expect([idx.of(match(DIGEST), image)?.graph, idx.of(match(INSTANCE))?.graph]).toEqual([expected, expected]);
    expect(apis[0]?.material.openRestVpcLink).toBe(
      endpoint !== "PRIVATE" && deployed && authorizationType === "NONE" ? true : undefined,
    );
    // A connection ID and Host header are neither a target proof nor part of the stored projection.
    expect(JSON.stringify(pages)).not.toMatch(/link7|backend\.example\.invalid/);
  },
);

it("L-lambda shares versioned exploit availability with bare Lambda matches and keeps versions exact", () => {
  const items: InspectorSeen[] = [
    { resource: `${FUNCTION}:7`, type: "flaw", vuln_id: adv.id, exploit_available: "NO" },
    { resource: `${FUNCTION}:8`, type: "flaw", vuln_id: adv.id, exploit_available: "YES" },
    { resource: `${FUNCTION}:7`, type: "flaw", vuln_id: "CVE-2026-9999", exploit_available: "YES" },
  ];
  const idx = reach([], { inspector: items });
  expect(idx.inspector(match(FUNCTION, { source: "sbom" }), adv)?.exploit_available).toBe("YES");
  expect(idx.inspector(match(`${FUNCTION}:7`), adv)?.exploit_available).toBe("NO");
  expect(idx.inspector(match(`${FUNCTION}:8`), adv)?.exploit_available).toBe("YES");
  expect(idx.inspector(match(`${FUNCTION}:9`), adv)).toBeUndefined();
  expect(idx.inspector(match(FUNCTION), advisory({ id: "CVE-2026-4444" }))?.exploit_available).not.toBe("YES");
  expect(idx.inspector(match(FUNCTION.replace("billing", "other")), adv)).toBeUndefined();
});

it("L1 prefers the incomplete pod graph over an unresolved ECS target", () => {
  const role = roleRecord("task-app", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
  const otherEni = "eni-0123456789abcdef8";
  const otherIp = keyed("10.0.0.49");
  const image = taskImage(role);
  const tasks = image.material.ecs_tasks;
  if (!Array.isArray(tasks)) throw new Error("ECS task fixture missing");
  tasks.push({ task_h: keyed("other task"), cluster_h: keyed("cluster"), created_at: NOW, eni_h: keyed(otherEni) });
  const primary = taskEni();
  const other = record("ec2.eni", otherEni, { ...primary.material, PrivateIpAddress_h: otherIp });
  const closed = group(GROUP, false);
  closed.material.VpcId_h = keyed(TASK_VPC);
  const balancer = record("elb.load_balancer", "unresolved-target", {
    type: "network",
    scheme: "internet-facing",
    listenersRead: true,
    targetsRead: true,
    listeners: [{ port: 443, protocol: "TLS" }],
    ipTargets_h: [otherIp],
  });
  const receipts = READ.filter((r) => r.collector !== "k8s");
  expect(
    reach([image, primary, other, closed, role, balancer, pod("api")], { receipts, iam: R2_IAM }).of(
      match(DIGEST),
      image,
    )?.graph,
  ).toEqual({ complete: false, reason: "graph_incomplete" });
});

describe("what the ranking must not call inside, and what it must call open", () => {
  const PUBLIC = { PublicIpAddress_h: keyed("203.0.113.9") };
  const inside = { complete: true, internet: [] };
  const unread = (reason: string) => ({ complete: false, reason });
  const opens = (id: string, permission: Record<string, JsonValue>) =>
    record("ec2.security_group", id, { GroupId_h: keyed(id), VpcId_h: keyed(TASK_VPC), IpPermissions: [permission] });
  const listed = (id: string, over: Record<string, JsonValue> = {}) =>
    opens(id, {
      IpProtocol: "tcp",
      FromPort: 443,
      ToPort: 443,
      PrefixListIds: [{ PrefixListId_h: keyed("pl-3b927c52") }],
      ...over,
    });
  const graphOf = (resource: string, ...evidence: EvidenceRecord[]) => reach(evidence).of(match(resource))?.graph;

  it("joins what Inspector says of $LATEST to the function, and places the finding on it", () => {
    const latest = `${FUNCTION}:$LATEST`;
    const idx = reach([record("lambda.function", FUNCTION, { PolicyRead: "absent" }), api("rest/r1")], {
      inspector: [{ resource: latest, type: "flaw", vuln_id: adv.id, exploit_available: "YES" }],
    });
    expect(idx.inspector(match(FUNCTION), adv)?.exploit_available).toBe("YES");
    expect(idx.inspector(match(latest), adv)?.exploit_available).toBe("YES");
    expect(idx.of(match(latest))?.graph).toEqual({ complete: true, internet: ["public_api_stage"] });
    // No other unqualified word is a version.
    expect(idx.of(match(`${FUNCTION}:$OLDEST`))).toBeUndefined();
  });

  describe("a function an API names by version or alias", () => {
    const fn = record("lambda.function", FUNCTION, { PolicyRead: "absent" });
    const on = (resource: string, ...targets: string[]) => graphOf(resource, fn, api("rest/r1", {}, targets));
    const open = { complete: true, internet: ["public_api_stage"] };
    const latest = [FUNCTION, `${FUNCTION}:$LATEST`];

    const versionUnread = { ...open, version_unread: true };

    it("is open in the version the API runs, and a match on another published version is inside", () => {
      expect(on(`${FUNCTION}:7`, `${FUNCTION}:7`)).toEqual(open);
      for (const target of [...latest, `${FUNCTION}:8`]) expect(on(`${FUNCTION}:7`, target)).toEqual(inside);
    });

    it("stays open for a match on the function alone when the API runs a published version, and says so", () => {
      const seven = `${FUNCTION}:7`;
      for (const resource of latest) {
        for (const target of latest) expect(on(resource, target)).toEqual(open);
        expect(on(resource, seven)).toEqual(versionUnread);
        // A route to the code deployed now settles it, in the same API or in another.
        expect(on(resource, seven, FUNCTION)).toEqual(open);
        const both = [api("rest/r1", {}, [seven]), api("rest/r2", {}, [FUNCTION])];
        expect(graphOf(resource, fn, ...both)).toEqual(open);
        // Nobody outside can call an API with no stage, or one that names another function's version.
        expect(graphOf(resource, fn, api("rest/r1", { stageCount: 0 }, [seven]))).toEqual(inside);
        expect(on(resource, `${FUNCTION}-other:7`)).toEqual(inside);
      }
    });

    it("is open behind an alias in every version, and says that the version the alias runs was not read", () => {
      for (const resource of [...latest, `${FUNCTION}:7`]) {
        expect(on(resource, `${FUNCTION}:live`)).toEqual(versionUnread);
        // A route that names the version itself settles it, whichever is read first.
        expect(on(resource, resource, `${FUNCTION}:live`)).toEqual(open);
        expect(on(resource, `${FUNCTION}:live`, resource)).toEqual(open);
        // An alias of an API nobody can call reaches nothing.
        expect(graphOf(resource, fn, api("rest/r1", { stageCount: 0 }, [`${FUNCTION}:live`]))).toEqual(inside);
        expect(on(resource, `${FUNCTION}-other:live`)).toEqual(inside);
        // Whether anybody can call the API at all is another question, and that one is still open.
        const domainOnly = api("rest/r1", { executeApiDisabled: true }, [`${FUNCTION}:live`]);
        expect(graphOf(resource, fn, domainOnly)).toEqual(unread("targets_unread"));
      }
    });

    it("drops the note only where a path settles the version", () => {
      const alias = api("rest/r1", {}, [`${FUNCTION}:live`]);
      const url = record("ai.endpoint", FUNCTION, { AuthType: "NONE" });
      const both = { complete: true, internet: ["lambda_url_auth_none", "public_api_stage"] };
      // The function's own URL runs the code deployed now, so it says nothing of a published version.
      expect(graphOf(FUNCTION, fn, alias, url)).toEqual(both);
      expect(graphOf(`${FUNCTION}:7`, fn, alias, url)).toEqual({ ...both, version_unread: true });
      // The function's record also holds what the policies of its aliases grant, so a grant names no version.
      const granted = record("lambda.function", FUNCTION, {
        PolicyRead: "present",
        Policy: {
          Statement: [
            { Effect: "Allow", Action: ["lambda:InvokeFunctionUrl"], Principal: { Any: true }, Condition: [] },
          ],
        },
      });
      expect(graphOf(FUNCTION, granted, alias)).toEqual({ ...both, version_unread: true });
      // A balancer's target is kept without its version. Alone it says nothing of one.
      const lb = balancer(ALB, { instanceTargets_h: [], lambdaTargets_h: [keyed(FUNCTION)] });
      expect(graphOf(FUNCTION, fn, alias, lb, world(FRONT))).toEqual({
        complete: true,
        internet: ["load_balancer", "public_api_stage"],
        version_unread: true,
      });
      expect(graphOf(FUNCTION, fn, lb, world(FRONT))).toEqual({ complete: true, internet: ["load_balancer"] });
    });

    it("is open on a record that names the function and not which code of it", () => {
      for (const resource of [...latest, `${FUNCTION}:7`])
        expect(graphOf(resource, fn, api("rest/r1", { openLambdaTargets_h: [keyed(FUNCTION)] }))).toEqual(
          versionUnread,
        );
    });

    describe("ranks", () => {
      const role = (admin: boolean) =>
        roleRecord("lambda-app", { trust: EC2_TRUST, inline: [admin ? WILDCARD_ADMIN_DOC : READ_ONLY_DOC] });
      const ranked = (target: string, admin: boolean, exploit = true, resource = `${FUNCTION}:7`) => {
        const held = role(admin);
        const holder = record("lambda.function", FUNCTION, {
          PolicyRead: "absent",
          Role_h: held.material.Arn_h ?? "",
        });
        const m = matchOf({ resource, advisory: adv.id });
        const r = reach([holder, held, api("rest/r1", {}, [target])], { iam: R2_IAM }).of(m);
        if (r === undefined) throw new Error("the function was not placed");
        const f = factsOf({
          match: m,
          advisory: {
            ...adv,
            impact: "takeover",
            exploitation: { refs: exploit ? [{ source: "metasploit", date: "2026-01-01" }] : [] },
          },
          running: "running",
          evidence: [],
          graph: r.graph,
          power: r.power,
        });
        const { band, row, exposure_unknown } = rank(f, { confidence: "confirmed", basis: "ecosystem_advisory" });
        return { band, row, exposure_unknown, exposure: f.exposure, reason: f.exposure_reason };
      };

      it.each([
        [true, true, "fix_now", "F3_public_takeover_internet_admin"],
        [false, true, "this_week", "W2_public_takeover_reach"],
        [false, false, "plan", "P1_public_or_takeover_internet"],
      ] as const)(
        "with an admin role %s and a public exploit %s: %s, by alias as by version",
        (admin, exploit, band, row) => {
          const internet = { band, row, exposure_unknown: undefined, exposure: "internet" };
          expect(ranked(`${FUNCTION}:7`, admin, exploit)).toEqual({ ...internet, reason: undefined });
          expect(ranked(`${FUNCTION}:live`, admin, exploit)).toEqual({ ...internet, reason: "targets_unread" });
        },
      );

      it("keeps an exploitable flaw with an admin role at fix_now when the API runs a published version", () => {
        for (const resource of latest)
          expect(ranked(`${FUNCTION}:7`, true, true, resource)).toEqual({
            band: "fix_now",
            row: "F3_public_takeover_internet_admin",
            exposure_unknown: undefined,
            exposure: "internet",
            reason: "targets_unread",
          });
        // A match on a published version keeps its exact version: the API runs another one.
        expect(ranked(`${FUNCTION}:8`, true)).toMatchObject({ band: "this_week", exposure: "inside" });
      });
    });
  });

  describe("a group that admits CloudFront's own prefix list", () => {
    const named = (id: string, family = "IPv4", over: Record<string, JsonValue> = {}) => ({
      ...listed(id, over),
      volatile: { CloudFrontPrefixLists: [{ PrefixListId_h: keyed("pl-3b927c52"), AddressFamily: family }] },
    });
    const direct = { complete: true, internet: ["public_address_open_sg"] };

    it("opens a public instance to whoever puts a distribution in front of it, and no private one", () => {
      const guard = named(GROUP);
      expect(graphOf(INSTANCE, instance(PUBLIC), guard)).toEqual(direct);
      expect(reach([instance(PUBLIC), guard]).of(match(INSTANCE))?.path).toContain(guard.eid);
      expect(graphOf(INSTANCE, instance(), guard)).toEqual(inside);
      // Each list holds one family of addresses.
      expect(graphOf(INSTANCE, instance(PUBLIC), named(GROUP, "IPv6"))).toEqual(inside);
      expect(graphOf(INSTANCE, instance({ has_public_ipv6: true }), named(GROUP, "IPv6"))).toEqual(direct);
    });

    it("opens a balancer on the listener's port alone", () => {
      const behind = (guard: EvidenceRecord, scheme = "internet-facing") =>
        graphOf(INSTANCE, instance(), group(GROUP, false), balancer(ALB, { scheme }), guard);
      expect(behind(named(FRONT))).toEqual({ complete: true, internet: ["load_balancer"] });
      expect(behind(named(FRONT, "IPv4", { FromPort: 8443, ToPort: 8443 }))).toEqual(inside);
      expect(behind(named(FRONT), "internal")).toEqual(inside);
    });

    it("opens a task with a public address the subnet routes to, or leaves it unknown, and never calls it inside", () => {
      const eni = taskEni();
      const own = { ...eni, material: { ...eni.material, Association: { PublicIp_h: keyed("203.0.113.10") } } };
      const image = taskImage();
      const graph = (guard: EvidenceRecord) => reach([image, own, guard]).of(match(DIGEST), image)?.graph;
      const anywhere = opens(GROUP, {
        IpProtocol: "tcp",
        FromPort: 443,
        ToPort: 443,
        IpRanges: [{ CidrIp: "0.0.0.0/0" }],
      });
      expect(graph(named(GROUP))).toEqual(graph(anywhere));
      expect(graph(named(GROUP))).not.toEqual(inside);
    });

    it("says nothing of another list on the same group", () => {
      const both = named(GROUP, "IPv4", {
        PrefixListIds: [{ PrefixListId_h: keyed("pl-0fedcba9876543210") }],
      });
      expect(graphOf(INSTANCE, instance(PUBLIC), both)).toEqual(unread("network_unread"));
    });
  });

  describe("a group that admits a prefix list", () => {
    it("leaves a public instance unknown on any port, and changes nothing for a private one", () => {
      expect(graphOf(INSTANCE, instance(PUBLIC), listed(GROUP))).toEqual(unread("network_unread"));
      expect(graphOf(INSTANCE, instance(PUBLIC), listed(GROUP, { IpProtocol: "-1" }))).toEqual(
        unread("network_unread"),
      );
      expect(graphOf(INSTANCE, instance(), listed(GROUP))).toEqual(inside);
      // ICMP has no port to reach.
      expect(
        graphOf(INSTANCE, instance(PUBLIC), listed(GROUP, { IpProtocol: "icmp", FromPort: -1, ToPort: -1 })),
      ).toEqual(inside);
    });

    it("leaves what stands behind a balancer unknown when the list covers a listener's port, and only then", () => {
      const behind = (guard: EvidenceRecord) =>
        graphOf(INSTANCE, instance(), group(GROUP, false), balancer(ALB), guard);
      expect(behind(listed(FRONT))).toEqual(unread("network_unread"));
      expect(behind(listed(FRONT, { FromPort: 8443, ToPort: 8443 }))).toEqual(inside);
      expect(behind(listed(FRONT, { IpProtocol: "udp" }))).toEqual(inside);
      expect(behind(world(FRONT))).toEqual({ complete: true, internet: ["load_balancer"] });
      // An internal balancer has no address on the internet for the list to admit.
      expect(
        graphOf(INSTANCE, instance(), group(GROUP, false), balancer(ALB, { scheme: "internal" }), listed(FRONT)),
      ).toEqual(inside);
    });

    it("leaves a task with a public address unknown", () => {
      const eni = taskEni();
      const task = (association: boolean) => {
        const image = taskImage();
        const own = association
          ? { ...eni, material: { ...eni.material, Association: { PublicIp_h: keyed("203.0.113.10") } } }
          : eni;
        return reach([image, own, listed(GROUP)]).of(match(DIGEST), image)?.graph;
      };
      expect(task(true)).toEqual(unread("network_unread"));
      expect(task(false)).toEqual(inside);
    });
  });

  describe("an instance's address family", () => {
    const v6 = { IpProtocol: "tcp", FromPort: 443, ToPort: 443, Ipv6Ranges: [{ CidrIpv6: "::/0" }] };
    const v4 = { IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }] };
    const open = { complete: true, internet: ["public_address_open_sg"] };

    it.each<[string, Record<string, JsonValue>, Record<string, JsonValue>, unknown]>([
      ["IPv6 only, open to IPv6", { has_public_ipv6: true }, v6, open],
      ["IPv6 only, open to IPv4", { has_public_ipv6: true }, v4, inside],
      ["IPv4 only, open to IPv6", PUBLIC, v6, inside],
      ["IPv4 only, open to IPv4", PUBLIC, v4, open],
      ["both, open to IPv6", { ...PUBLIC, has_public_ipv6: true }, v6, open],
    ])("%s", (_name, address, permission, want) => {
      expect(graphOf(INSTANCE, instance(address), opens(GROUP, permission))).toEqual(want);
    });
  });

  describe("an internal application balancer behind a network balancer", () => {
    const EDGE = "sg-0aaaaaaaaaaaaaaaa";
    const inner = balancer(ALB, { scheme: "internal" });
    // Each relay: a listener of the front, and the port of the inner balancer it sends to.
    const edge = (over: Record<string, JsonValue> = {}, relays: [string, number][] = [["edge-listener", 443]]) => ({
      ...balancer(NLB, {
        type: "network",
        securityGroups_h: [],
        listeners: [{ arn_h: keyed("edge-listener"), port: 443, protocol: "TCP" }],
        instanceTargets_h: [],
        balancerTargets_h: [keyed(ALB)],
        ...over,
      }),
      volatile: {
        balancerTargetPaths: relays.map(([listener, port]) => ({
          balancer_h: keyed(ALB),
          port,
          listener_h: keyed(listener),
        })),
      },
    });
    const host = [instance(), group(GROUP, false)];

    it("is open when the front is and its own group admits the world, with both balancers cited", () => {
      const n = edge();
      const r = reach([...host, inner, n, world(FRONT)]).of(match(INSTANCE));
      expect(r?.graph).toEqual({ complete: true, internet: ["load_balancer"] });
      expect(r?.path).toEqual(expect.arrayContaining([inner.eid, n.eid]));
    });

    it("is open when its own group admits the front's group", () => {
      const admits = opens(FRONT, {
        IpProtocol: "tcp",
        FromPort: 443,
        ToPort: 443,
        UserIdGroupPairs: [{ GroupId_h: keyed(EDGE) }],
      });
      const n = edge({ securityGroups_h: [keyed(EDGE)] });
      expect(graphOf(INSTANCE, ...host, inner, n, world(EDGE), admits)).toEqual({
        complete: true,
        internet: ["load_balancer"],
      });
      expect(graphOf(INSTANCE, ...host, inner, n, group(EDGE, false), admits)).toEqual(inside);
    });

    it("is inside when the front is internal, leads elsewhere, or its own group admits only the office", () => {
      expect(graphOf(INSTANCE, ...host, inner, edge({ scheme: "internal" }), world(FRONT))).toEqual(inside);
      expect(graphOf(INSTANCE, ...host, inner, edge({ balancerTargets_h: [keyed("other")] }), world(FRONT))).toEqual(
        inside,
      );
      expect(graphOf(INSTANCE, ...host, inner, edge(), group(FRONT, false))).toEqual(inside);
    });

    it("is unknown when the front's listeners or targets, or its own group, were not read", () => {
      expect(graphOf(INSTANCE, ...host, inner, edge({ listenersRead: false }), world(FRONT))).toEqual(
        unread("network_unread"),
      );
      expect(
        graphOf(INSTANCE, ...host, inner, edge({ balancerTargets_h: [], targetsRead: false }), world(FRONT)),
      ).toEqual(unread("targets_unread"));
      expect(graphOf(INSTANCE, ...host, inner, edge())).toEqual(unread("network_unread"));
    });

    describe("with listeners that lead to different places", () => {
      const TWO = [
        { arn_h: keyed("edge-listener"), port: 443, protocol: "TCP" },
        { arn_h: keyed("admin-listener"), port: 8443, protocol: "TCP" },
      ];
      const open = { complete: true, internet: ["load_balancer"] };

      it("needs one open listener that leads on to a port the inner balancer listens on", () => {
        const graph = (n: EvidenceRecord, ...more: EvidenceRecord[]) =>
          graphOf(INSTANCE, ...host, inner, n, world(FRONT), ...more);
        expect(graph(edge({ listeners: TWO }))).toEqual(open);
        // The front sends to a port nothing listens on.
        expect(graph(edge({ listeners: TWO }, [["edge-listener", 8080]]))).toEqual(inside);
        // The world reaches one listener, and the other is the one that leads here.
        const guarded = { listeners: TWO, securityGroups_h: [keyed(EDGE)] };
        expect(graph(edge(guarded, [["edge-listener", 443]]), world(EDGE, 443))).toEqual(open);
        expect(graph(edge(guarded, [["admin-listener", 443]]), world(EDGE, 443))).toEqual(inside);
        expect(graph(edge(guarded, [["admin-listener", 443]]), world(EDGE, 8443))).toEqual(open);
      });

      it("is unknown when the front names the inner balancer and not which listener leads to it", () => {
        expect(graphOf(INSTANCE, ...host, inner, edge({}, []), world(FRONT))).toEqual(unread("network_unread"));
        expect(graphOf(INSTANCE, ...host, inner, edge({ scheme: "internal" }, []), world(FRONT))).toEqual(inside);
      });

      it("carries an API only through the listener it enters by", () => {
        const into = (over: Record<string, JsonValue>) =>
          graphOf(
            INSTANCE,
            ...host,
            inner,
            edge({ scheme: "internal", listeners: TWO }),
            group(FRONT, false),
            api("http/h1", { apiType: "http", openLambdaTargets_h: [], ...over }),
          );
        const served = { complete: true, internet: ["public_api_stage"] };
        expect(into({ openListenerTargets_h: [keyed("edge-listener")] })).toEqual(served);
        expect(into({ openListenerTargets_h: [keyed("admin-listener")] })).toEqual(inside);
        // It names the front alone, which leads elsewhere as well.
        expect(into({ openBalancerTargets_h: [keyed(NLB)] })).toEqual(unread("targets_unread"));
      });
    });

    it("carries an API that hands traffic to the front", () => {
      const a = api("http/h1", {
        apiType: "http",
        openLambdaTargets_h: [],
        openListenerTargets_h: [keyed("edge-listener")],
      });
      expect(graphOf(INSTANCE, ...host, inner, edge({ scheme: "internal" }), group(FRONT, false), a)).toEqual({
        complete: true,
        internet: ["public_api_stage"],
      });
    });

    it("reaches a task the inner balancer hands traffic to", () => {
      const image = taskImage();
      const behind = balancer(ALB, {
        scheme: "internal",
        instanceTargets_h: [],
        ipTargets_h: [keyed(TASK_IP)],
        ipTargetPaths: [{ address_h: keyed(TASK_IP), vpc_h: keyed(TASK_VPC), port: 8080, listener_h: keyed(LISTENER) }],
      });
      const backend = opens(GROUP, {
        IpProtocol: "tcp",
        FromPort: 8080,
        ToPort: 8080,
        UserIdGroupPairs: [{ GroupId_h: keyed(FRONT) }],
      });
      const task = (...front: EvidenceRecord[]) =>
        reach([image, taskEni(), backend, behind, world(FRONT), ...front]).of(match(DIGEST), image)?.graph;
      expect(task(edge())).toEqual({ complete: true, internet: ["load_balancer"] });
      expect(task(edge({ scheme: "internal" }))).toEqual(inside);
      expect(task()).toEqual(inside);
    });

    describe("whose own group admits a range that was not read", () => {
      const RANGES: Record<string, JsonValue>[] = [
        { IpRanges: [{ CidrIp_h: keyed("10.0.0.0/16"), CidrIp_v4prefixlen: 16 }] },
        { Ipv6Ranges: [{ CidrIpv6_h: keyed("2001:db8::/56"), CidrIpv6_v6prefixlen: 56 }] },
        { IpRanges: [{ CidrIp: "0.0.0.0/1", CidrIp_v4prefixlen: 1 }] },
      ];
      const image = taskImage();
      const backend = opens(GROUP, {
        IpProtocol: "tcp",
        FromPort: 8080,
        ToPort: 8080,
        UserIdGroupPairs: [{ GroupId_h: keyed(FRONT) }],
      });
      const fn = record("lambda.function", FUNCTION, {
        PolicyRead: "present",
        Policy: {
          Statement: [
            {
              Effect: "Allow",
              Action: ["lambda:InvokeFunction"],
              Principal: { Service: ["elasticloadbalancing.amazonaws.com"] },
            },
          ],
        },
      });
      const every = balancer(ALB, {
        scheme: "internal",
        ipTargets_h: [keyed(TASK_IP)],
        ipTargetPaths: [{ address_h: keyed(TASK_IP), vpc_h: keyed(TASK_VPC), port: 8080, listener_h: keyed(LISTENER) }],
        lambdaTargets_h: [keyed(FUNCTION)],
      });
      const graphs = (permission: Record<string, JsonValue>, ...front: EvidenceRecord[]) => {
        const guard = opens(FRONT, { IpProtocol: "tcp", FromPort: 443, ToPort: 443, ...permission });
        const idx = reach([instance(), image, taskEni(), backend, fn, every, guard, ...front]);
        return {
          instance: idx.of(match(INSTANCE))?.graph,
          task: idx.of(match(DIGEST), image)?.graph,
          function: idx.of(match(FUNCTION))?.graph,
        };
      };
      const all = (graph: unknown) => ({ instance: graph, task: graph, function: graph });

      it.each(RANGES)(
        "leaves an instance, a task and a function unknown on the port the front sends to (%j)",
        (range) => {
          expect(graphs(range, edge())).toEqual(all(unread("network_unread")));
          expect(graphs({ ...range, FromPort: 0, ToPort: 65535 }, edge())).toEqual(all(unread("network_unread")));
          expect(graphs({ ...range, IpProtocol: "-1" }, edge())).toEqual(all(unread("network_unread")));
          const guarded = edge({ securityGroups_h: [keyed(EDGE)] });
          expect(graphs(range, guarded, world(EDGE))).toEqual(all(unread("network_unread")));
        },
      );

      it.each(RANGES)("keeps them inside on another port, or when the world does not reach the front (%j)", (range) => {
        expect(graphs({ ...range, FromPort: 22, ToPort: 22 }, edge())).toEqual(all(inside));
        expect(graphs({ ...range, IpProtocol: "udp" }, edge())).toEqual(all(inside));
        expect(graphs(range, edge({ scheme: "internal" }))).toEqual(all(inside));
        expect(graphs(range, edge({ securityGroups_h: [keyed(EDGE)] }), group(EDGE, false))).toEqual(all(inside));
        expect(graphs(range)).toEqual(all(inside));
      });
    });
  });

  describe("an API's backends", () => {
    const FRONTED = {
      PolicyRead: "present",
      Policy: {
        Statement: [
          { Effect: "Allow", Action: ["lambda:InvokeFunction"], Principal: { Service: ["apigateway.amazonaws.com"] } },
        ],
      },
    };
    const elsewhere = (r: EvidenceRecord, over: { account?: string; region?: string }): EvidenceRecord => ({
      ...r,
      source: { ...r.source, ...over } as EvidenceRecord["source"],
    });

    it("reach a function from another account or Region by its ARN", () => {
      const fn = record("lambda.function", FUNCTION, FRONTED);
      for (const place of [{ account: "444455556666" }, { region: "eu-west-1" }]) {
        expect(graphOf(FUNCTION, fn, elsewhere(api("rest/r1"), place))).toEqual({
          complete: true,
          internet: ["public_api_stage"],
        });
        expect(graphOf(FUNCTION, fn, elsewhere(api("rest/r1", { openLambdaTargets_h: [] }), place))).toEqual(inside);
        // One whose targets were not read may name it too.
        expect(
          graphOf(FUNCTION, fn, elsewhere(api("rest/r1", { openLambdaTargets_h: [], targetsRead: false }), place)),
        ).toEqual(unread("targets_unread"));
      }
    });

    it("leave a task and an instance of the Region unknown when one is a Cloud Map service", () => {
      const discovery = api("http/h1", { apiType: "http", openLambdaTargets_h: [], openDiscoveryTarget: true });
      const image = taskImage();
      const closed = opens(GROUP, { IpProtocol: "tcp", FromPort: 22, ToPort: 22 });
      const both = (a: EvidenceRecord) => {
        const idx = reach([image, taskEni(), closed, instance(), a]);
        return [idx.of(match(DIGEST), image)?.graph, idx.of(match(INSTANCE))?.graph];
      };
      expect(both(discovery)).toEqual([unread("targets_unread"), unread("targets_unread")]);
      expect(both(elsewhere(discovery, { region: "eu-west-1" }))).toEqual([inside, inside]);
      expect(both(api("http/h1", { ...discovery.material, stageCount: 0 }))).toEqual([inside, inside]);
      // A function is never registered there.
      expect(graphOf(FUNCTION, record("lambda.function", FUNCTION, FRONTED), discovery)).toEqual(inside);
    });

    it("name the balancer of a REST VPC link, and leave the other balancers of the Region alone", () => {
      const inner = balancer(ALB, { scheme: "internal" });
      const linked = (arn: string) => api("rest/r1", { openLambdaTargets_h: [], openBalancerTargets_h: [keyed(arn)] });
      const behind = (a: EvidenceRecord) => graphOf(INSTANCE, instance(), group(GROUP, false), inner, a);
      expect(behind(linked(ALB))).toEqual({ complete: true, internet: ["public_api_stage"] });
      expect(behind(linked(NLB))).toEqual(inside);
    });
  });

  describe("the order the records came in", () => {
    const BASE = `arn:aws:elasticloadbalancing:${REGION}:${ACCOUNT}`;
    const orders = <T>(xs: readonly T[]): T[][] =>
      xs.length < 2
        ? [[...xs]]
        : xs.flatMap((x, i) => orders(xs.filter((_, j) => j !== i)).map((rest) => [x, ...rest]));
    const front = (name: string, over: Record<string, JsonValue>) =>
      balancer(`${BASE}:loadbalancer/app/${name}/50dc6c495c0c9188`, {
        listeners: [{ arn_h: keyed(`${name}-listener`), port: 443, protocol: "HTTPS" }],
        lambdaTargets_h: [keyed(FUNCTION)],
        ...over,
      });
    // Its group was not read.
    const guarded = front("guarded", { securityGroups_h: [keyed("sg-unread")] });
    // The one API into it may still be served by a domain that was not read.
    const linked = front("linked", { scheme: "internal" });
    const domain = api("http/h1", {
      apiType: "http",
      executeApiDisabled: true,
      openLambdaTargets_h: [],
      openListenerTargets_h: [keyed("linked-listener")],
    });
    const open = front("open", {});
    const fn = record("lambda.function", FUNCTION, { PolicyRead: "absent" });

    it.each([
      ["an EC2 instance", INSTANCE, [instance(), group(GROUP, false)]],
      ["a Lambda function", FUNCTION, [fn]],
    ])("does not change what is told of %s behind two balancers", (_name, resource, own) => {
      const told = (...fronts: EvidenceRecord[]) =>
        orders(fronts).map((order) => graphOf(resource, ...own, world(FRONT), domain, ...order));
      expect(told(guarded)).toEqual([unread("network_unread")]);
      expect(told(linked)).toEqual([unread("targets_unread")]);
      expect(told(guarded, linked)).toEqual([unread("network_unread"), unread("network_unread")]);
      const served = { complete: true, internet: ["load_balancer"] };
      expect(told(guarded, linked, open)).toEqual(Array(6).fill(served));
    });

    it("tells a function's own unread policy before the targets of what stands in front of it", () => {
      const unjudged = record("lambda.function", FUNCTION, {});
      expect(graphOf(FUNCTION, unjudged, world(FRONT), domain, linked)).toEqual(unread("network_unread"));
      expect(graphOf(FUNCTION, unjudged, world(FRONT), domain, linked, open)).toMatchObject({ complete: true });
    });

    describe("does not change what is told of an image several ECS tasks run", () => {
      const EDGE = "sg-0aaaaaaaaaaaaaaaa";
      const backend = opens(GROUP, {
        IpProtocol: "tcp",
        FromPort: 8080,
        ToPort: 8080,
        UserIdGroupPairs: [{ GroupId_h: keyed(ALB_GROUP) }, { GroupId_h: keyed(EDGE) }],
      });
      const address = (name: string) => keyed(`address-${name}`);
      const eniOf = (name: string) =>
        record("ec2.eni", `eni-${name}`, { ...taskEni().material, PrivateIpAddress_h: address(name) });
      const taskOf = (name: string, role?: EvidenceRecord): Record<string, JsonValue> => ({
        task_h: keyed(name),
        cluster_h: keyed("cluster"),
        created_at: NOW,
        eni_h: keyed(`eni-${name}`),
        ...(role === undefined ? {} : { task_role_h: role.material.Arn_h ?? "" }),
      });
      const behind = (name: string, over: Record<string, JsonValue>) =>
        front(name, {
          instanceTargets_h: [],
          lambdaTargets_h: [],
          ipTargets_h: [address(name)],
          ipTargetPaths: [
            { address_h: address(name), vpc_h: keyed(TASK_VPC), port: 8080, listener_h: keyed(`${name}-listener`) },
          ],
          ...over,
        });
      // A network balancer relays to it, and its own group admits a range that was kept as a hash.
      const relayed = behind("relayed", { scheme: "internal", securityGroups_h: [keyed(ALB_GROUP)] });
      const relay = {
        ...balancer(NLB, {
          type: "network",
          securityGroups_h: [],
          listeners: [{ arn_h: keyed("edge-listener"), port: 443, protocol: "TCP" }],
          instanceTargets_h: [],
          balancerTargets_h: [relayed.resource.stable_id_h],
        }),
        volatile: {
          balancerTargetPaths: [
            { balancer_h: relayed.resource.stable_id_h, port: 443, listener_h: keyed("edge-listener") },
          ],
        },
      };
      const ranged = opens(ALB_GROUP, {
        IpProtocol: "tcp",
        FromPort: 443,
        ToPort: 443,
        IpRanges: [{ CidrIp_h: keyed("10.0.0.0/16"), CidrIp_v4prefixlen: 16 }],
      });
      // The port it sends to was not read.
      const unplaced = behind("unplaced", { ipTargetPaths: [] });
      const served = behind("served", { securityGroups_h: [keyed(EDGE)] });
      const estate = [backend, relayed, relay, ranged, unplaced, served, world(FRONT), world(EDGE)];
      const enis = ["relayed", "unplaced", "served", "closed"].map(eniOf);
      const told = (...tasks: Record<string, JsonValue>[]) =>
        orders(tasks).map((order) => {
          const image = record("sw.image", DIGEST, { digest: DIGEST, ecs_tasks: order as JsonValue[] });
          return reach([image, ...enis, ...estate], { iam: R2_IAM }).of(match(DIGEST), image);
        });
      const graphsOf = (...tasks: Record<string, JsonValue>[]) => told(...tasks).map((r) => r?.graph);

      it("a gap in the network over one in the targets, and either over inside", () => {
        expect(graphsOf(taskOf("relayed"))).toEqual([unread("network_unread")]);
        expect(graphsOf(taskOf("unplaced"))).toEqual([unread("targets_unread")]);
        expect(graphsOf(taskOf("closed"))).toEqual([inside]);
        expect(graphsOf(taskOf("closed"), taskOf("unplaced"))).toEqual(Array(2).fill(unread("targets_unread")));
        expect(graphsOf(taskOf("relayed"), taskOf("unplaced"))).toEqual(Array(2).fill(unread("network_unread")));
        expect(graphsOf(taskOf("relayed"), taskOf("unplaced"), taskOf("closed"))).toEqual(
          Array(6).fill(unread("network_unread")),
        );
      });

      it("a path from the internet over every gap", () => {
        expect(graphsOf(taskOf("relayed"), taskOf("unplaced"), taskOf("served"))).toEqual(
          Array(6).fill({ complete: true, internet: ["load_balancer"] }),
        );
      });

      it("the same copy and records each time, and the widest gap beside the most powerful copy", () => {
        const role = roleRecord("task-app", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
        estate.push(role);
        const [first, ...rest] = told(taskOf("relayed"), taskOf("unplaced", role), taskOf("closed"));
        expect(first).toMatchObject({ graph: unread("network_unread"), power: { admin_paths: 1 } });
        for (const r of rest) expect(r).toEqual(first);
        const [one, other] = told(taskOf("relayed"), taskOf("unplaced"));
        expect(one).toEqual(other);
      });
    });
  });
});
