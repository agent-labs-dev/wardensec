import { describe, expect, it } from "vitest";
import { LANE_FOOTPRINT_BUDGETS } from "../install/footprint-size.js";
import { costWordsIssues, HUB_ENDPOINT_SERVICES, PRICES } from "../setup/cost.js";
import { installQuoteBasis } from "./list-prices.js";
import {
  LANE_PRICE_POINTS,
  laneCapacityTable,
  laneCost,
  laneCostTable,
  modelCeilingPrice,
  PRICED_KINDS,
  priceOf,
} from "./prices.js";

// and 10: every footprint row's monthly price comes from src/setup/cost.ts PRICES, so the install card and the
// Footprint page never disagree; the event lane is priced at 2, 50 and 200 million write events.

const month = (hourly: number) => hourly * PRICES.hoursPerMonth;

it("states the EKS lane memory in the customer price basis, from the one budget table", () => {
  const eks = installQuoteBasis("eks");
  expect(eks).toContain(`${LANE_FOOTPRINT_BUDGETS.standard.memoryMib} MiB`);
  expect(eks).toContain(`${LANE_FOOTPRINT_BUDGETS.small.memoryMib} MiB`);
  expect(eks.toLowerCase()).toContain("event lane");
  // The ECS basis hears nothing of EKS sizing.
  expect(installQuoteBasis("ecs")).not.toContain("EKS");
});

describe("resource prices from PRICES", () => {
  it("an interface endpoint is about $7.30 per zone a month; the hub's 16 at two zones are about $234", () => {
    const one = priceOf("AWS::EC2::VPCEndpoint", { endpointType: "Interface", zones: 1 });
    expect(one?.usd_month).toBeCloseTo(month(PRICES.interfaceEndpointHourPerAz), 2);
    expect(one?.usd_month).toBeCloseTo(7.3, 2);
    const two = priceOf("AWS::EC2::VPCEndpoint", { endpointType: "Interface", zones: 2 });
    expect((two?.usd_month ?? 0) * HUB_ENDPOINT_SERVICES.length).toBeCloseTo(233.6, 1);
    expect(one?.usd_basis).toMatch(/per GB/);
    // A count of one is said in the singular.
    expect(one?.usd_basis).toContain("at 1 zone,");
    expect(two?.usd_basis).toContain("at 2 zones,");
  });

  // The edge stack's words were renamed to the console endpoint once, and a sentence that already said "the console's"
  // came out doubled.
  it("names the console endpoint once in every sentence the install and Footprint show", async () => {
    const { whyIds, whySentence } = await import("./why.js");
    const { whereItLives } = await import("./where.js");
    const { ANSWER_QUESTIONS } = await import("../setup/answers.js");
    const texts = [
      ...whyIds().map((id) => whySentence(id)),
      JSON.stringify(whereItLives()),
      ...Object.values(ANSWER_QUESTIONS),
    ];
    for (const t of texts) expect(t).not.toMatch(/console's console endpoint/i);
  });

  // The ECS stack's own kinds. A running task has a charge, but its size is not known to the row, so the row says so
  // rather than showing a figure it cannot stand behind.
  it("prices the ECS stack's kinds: a private name space is a hosted zone, a service names how it is billed, the rest are free", () => {
    expect(priceOf("AWS::ServiceDiscovery::PrivateDnsNamespace")?.usd_month).toBeCloseTo(PRICES.hostedZoneMonth, 2);
    const service = priceOf("AWS::ECS::Service");
    expect(service?.usd_month).toBeNull();
    expect(service?.usd_basis).toMatch(/per vCPU-hour and per GB-hour/);
    for (const kind of [
      "AWS::ECS::Cluster",
      "AWS::ECS::TaskDefinition",
      "AWS::ServiceDiscovery::Service",
      "AWS::EC2::SecurityGroupEgress",
    ])
      expect(priceOf(kind)?.usd_month, kind).toBe(0);
  });

  it("a gateway endpoint has no hourly charge", () => {
    expect(priceOf("AWS::EC2::VPCEndpoint", { endpointType: "Gateway" })?.usd_month).toBe(0);
  });

  it("an interface endpoint with no zone count is not priced, and says what is missing", () => {
    const p = priceOf("AWS::EC2::VPCEndpoint", { endpointType: "Interface" });
    expect(p?.usd_month).toBeNull();
    expect(p?.usd_basis).toMatch(/zones/);
    expect(priceOf("AWS::EC2::VPCEndpoint")?.usd_month).toBeNull();
  });

  it("with Defend: the NAT gateway is about $33 and the STS endpoint in one zone about $7", () => {
    expect(priceOf("AWS::EC2::NatGateway")?.usd_month).toBeCloseTo(32.85, 2);
    expect(priceOf("AWS::EC2::VPCEndpoint", { endpointType: "Interface", zones: 1 })?.usd_month).toBeCloseTo(7.3, 2);
    expect(priceOf("AWS::EC2::EIP")?.usd_month).toBeCloseTo(month(PRICES.publicIpv4Hour), 2);
  });

  it("prices load balancer hours and node storage", () => {
    expect(priceOf("AWS::ElasticLoadBalancingV2::LoadBalancer")?.usd_month).toBeCloseTo(month(PRICES.albHour), 2);
    expect(priceOf("AWS::ElasticLoadBalancingV2::LoadBalancer")?.usd_basis).toMatch(/capacity units/);
    expect(priceOf("AWS::EKS::Nodegroup", { nodes: 1, diskGib: 22 })?.usd_month).toBeCloseTo(
      month(PRICES.nodeHour) + 22 * PRICES.gp3GibMonth,
      2,
    );
    expect(priceOf("AWS::EKS::Nodegroup", { nodes: 3 })?.usd_month).toBeCloseTo(3 * month(PRICES.nodeHour), 2);
    expect(priceOf("AWS::EKS::Nodegroup")?.usd_month).toBeNull();
  });

  it("keys, secrets, alarms, the dashboard and the zone are per month", () => {
    expect(priceOf("AWS::KMS::Key")?.usd_month).toBe(PRICES.kmsKeyMonth);
    expect(priceOf("AWS::SecretsManager::Secret")?.usd_month).toBe(PRICES.secretMonth);
    expect(priceOf("AWS::CloudWatch::Alarm")?.usd_month).toBe(PRICES.alarmMonth);
    expect(priceOf("AWS::CloudWatch::Dashboard")?.usd_month).toBe(PRICES.dashboardMonth);
    expect(priceOf("AWS::Route53::HostedZone")?.usd_month).toBe(PRICES.hostedZoneMonth);
    expect(priceOf("AWS::Logs::MetricFilter")?.usd_month).toBe(PRICES.customMetricMonth);
  });

  it("the web firewall is its ACL plus its rules", () => {
    expect(priceOf("AWS::WAFv2::WebACL", { webAclRules: 4 })?.usd_month).toBeCloseTo(
      PRICES.wafWebAclMonth + 4 * PRICES.wafRuleMonth,
      2,
    );
    expect(priceOf("AWS::WAFv2::WebACL")?.usd_month).toBeNull();
  });

  it("the unused-access analyzer is per principal; the external-access one has no charge", () => {
    expect(priceOf("AWS::AccessAnalyzer::Analyzer", { analyzerType: "ACCOUNT" })?.usd_month).toBe(0);
    expect(
      priceOf("AWS::AccessAnalyzer::Analyzer", { analyzerType: "ACCOUNT_UNUSED_ACCESS", principals: 50 })?.usd_month,
    ).toBeCloseTo(50 * PRICES.unusedAccessPrincipalMonth, 2);
    expect(priceOf("AWS::AccessAnalyzer::Analyzer", { analyzerType: "ACCOUNT_UNUSED_ACCESS" })?.usd_month).toBeNull();
  });

  it("a role, a route or a Kubernetes object costs nothing of its own and says so", () => {
    for (const k of ["AWS::IAM::Role", "AWS::EC2::Route", "k8s:apps/v1/Deployment", "k8s:v1/ConfigMap"]) {
      const p = priceOf(k);
      expect(p?.usd_month, k).toBe(0);
      expect(p?.usd_basis.length, k).toBeGreaterThan(10);
    }
  });

  it("an unknown kind has no price rule, rather than a guessed zero", () => {
    expect(priceOf("AWS::RDS::DBInstance")).toBeNull();
    expect(priceOf("constructor")).toBeNull();
    expect(priceOf("k8s:")).toBeNull();
    expect(priceOf("k8s:apps/v1/")).toBeNull();
  });

  it("every basis is set, figures are whole cents, and no basis calls running it costless", () => {
    for (const kind of PRICED_KINDS) {
      const p = priceOf(kind, {
        zones: 2,
        endpointType: "Interface",
        nodes: 1,
        webAclRules: 3,
        analyzerType: "ACCOUNT_UNUSED_ACCESS",
        principals: 7,
      });
      expect(p, kind).not.toBeNull();
      expect(p?.usd_basis.length, kind).toBeGreaterThan(10);
      expect(costWordsIssues(p?.usd_basis ?? ""), kind).toEqual([]);
      if (p?.usd_month !== null && p?.usd_month !== undefined)
        expect(Math.round(p.usd_month * 100) / 100, kind).toBe(p.usd_month);
    }
  });

  it("the model calls are shown as the agents' daily ceiling, the most they can cost", () => {
    const p = modelCeilingPrice(5);
    expect(p.usd_month).toBe(155);
    expect(p.usd_basis).toMatch(/ceiling/);
    expect(modelCeilingPrice(0).usd_month).toBe(0);
    expect(() => modelCeilingPrice(-1)).toThrow();
    expect(() => modelCeilingPrice(Number.NaN)).toThrow();
  });
});

describe("the live-event reader priced at 2, 50 and 200 million write events", () => {
  it("prices exactly the three points", () => {
    expect(LANE_PRICE_POINTS).toEqual([2_000_000, 50_000_000, 200_000_000]);
    expect(laneCostTable().map((r) => r.writeEvents)).toEqual([...LANE_PRICE_POINTS]);
  });

  it("2 million write events: EventBridge about $2, SQS about $1, S3 objects about $1", () => {
    const c = laneCost(2_000_000);
    const at = (s: string) => c.lines.find((l) => l.item.startsWith(s))?.usd_month;
    expect(at("EventBridge")).toBeCloseTo(2 * PRICES.eventBridgeCrossAccountPerMillion, 2);
    expect(at("SQS")).toBeCloseTo(2.4 * PRICES.sqsPerMillionRequests, 2);
    expect(at("S3")).toBeCloseTo((200_000 / 1000) * PRICES.s3PutPerThousand, 2);
    expect(at("EventBridge")).toBeCloseTo(2, 2);
    expect(at("SQS")).toBeCloseTo(0.96, 2);
    expect(at("S3")).toBeCloseTo(1, 2);
    expect(c.usd_month).toBeCloseTo(3.96, 2);
  });

  it("scales with the events: 50 and 200 million", () => {
    expect(laneCost(50_000_000).usd_month).toBeCloseTo(99, 2);
    expect(laneCost(200_000_000).usd_month).toBeCloseTo(396, 2);
  });

  it("says what the figures assume and leave out", () => {
    const c = laneCost(2_000_000);
    expect(c.basis).toMatch(/ten/);
    expect(c.basis).toMatch(/storage/);
    expect(costWordsIssues(c.basis)).toEqual([]);
    for (const l of c.lines) expect(costWordsIssues(l.basis)).toEqual([]);
  });

  it("refuses a count that is not a whole, non-negative number", () => {
    expect(() => laneCost(-1)).toThrow();
    expect(() => laneCost(1.5)).toThrow();
    expect(() => laneCost(Number.POSITIVE_INFINITY)).toThrow();
    expect(laneCost(0).usd_month).toBe(0);
  });

  it("publishes distinct sustained lane capacities for small and standard footprints", () => {
    const rows = laneCapacityTable();
    expect(rows.map((r) => r.size)).toEqual(["standard", "small"]);
    const [std, sm] = rows;
    expect(std?.memoryMib).toBeGreaterThan(sm?.memoryMib ?? 0);
    expect(std?.rssCeilingMib).toBeGreaterThan(sm?.rssCeilingMib ?? 0);
    expect(std?.ratedEventsPerSec).toBeGreaterThan(sm?.ratedEventsPerSec ?? 0);
    expect(std?.ratedEventsPerSec).toBeGreaterThanOrEqual(60);
  });
});
