import { describe, expect, it } from "vitest";
import { quotedCost, quotedRows } from "../../tools/acts/pricing.js";
import type { CfnObject } from "../../tools/cfn.js";
import { renderStack } from "../../tools/stack-render.js";
import { homeCosts } from "../console/home/costs.js";
import { regionCost } from "../setup/act.js";
import { nameAccepted } from "../setup/uninstall/names.js";
import { namesOfPlan } from "../setup/uninstall-entry.js";
import { expectedRows, HUB, inventory, liveOf, templateBody } from "./__fixtures__/uninstall.js";
import { expectedFromListing, expectedFromTemplate } from "./expected.js";
import { buildInventory } from "./inventory.js";
import { AWS_KEEPS, LEFT_BY_DELETE } from "./survivors.js";
import { type UninstallPlan, uninstallPlan, uninstallPlanText } from "./uninstall-plan.js";
import { whySentence } from "./why.js";

// The footprint and the uninstall plan of an ECS install: every resource wardensec-ecs.yaml makes is a row with its
// reason; the plan deletes the stack where the cluster stack goes and its task definition revisions after it; and what
// AWS itself keeps is named, never counted as Warden's cost and never on an EKS install.

const ecsInv = () => inventory({ defend: false, members: false, ecs: true });
const plan = (inv = ecsInv()): UninstallPlan => uninstallPlan({ inventory: inv, defend: { on: false, live_items: 0 } });
const at = (p: UninstallPlan, action: string, target: string) =>
  p.steps.findIndex((s) => s.action === action && s.target === target);

describe("the footprint of an ECS install", () => {
  it("prices the same Fargate stack topology on the plan and in the console inventory", () => {
    const template = "ecs";
    const stack = "wardensec-ecs";
    const planned = quotedRows(template, templateBody(template) as CfnObject, { Workload: "on" });
    const expected = expectedFromListing({
      template,
      stack,
      place: HUB,
      resources: planned.map(({ name, kind }) => ({ logical_id: name, type: kind })),
    });
    const observed = buildInventory({
      install_id: "q2r3s4t5",
      at: "2026-10-20T08:00:00.000Z",
      release: "v1.4.0",
      expected,
      live: liveOf(expected),
    }).inventory;
    const planCents = quotedCost(planned).reduce(
      (total, row) => total + Math.round(regionCost({ ...row, usdPerMonth: 0 }, HUB.region).usdPerMonth * 100),
      0,
    );
    expect(planCents).toBeGreaterThan(0);
    expect(homeCosts({ inventory: observed.totals, footprint: null }).fixed?.usd).toBe(planCents / 100);
  });

  it("lists the live ECS Defend enclave and its reasons, with no peering or cross-VPC routes to remove", () => {
    const template = "defend";
    const stack = "wardensec-defend";
    const rendered = renderStack(templateBody(template) as CfnObject, { Hosting: "ecs" }, {}).resources;
    const resources = Object.entries(rendered).map(([logical_id, r]) => ({
      logical_id,
      type: String((r as CfnObject).Type),
    }));
    const rows = expectedFromListing({ template, stack, place: HUB, resources });
    expect(rows.map((row) => row.name)).toEqual(Object.keys(rendered));
    for (const row of rows) {
      expect(row.why, row.name).not.toBeNull();
      expect(whySentence(row.why as NonNullable<typeof row.why>), row.name).not.toBe("");
    }
    const descriptions = Object.fromEntries(rows.map((row) => [row.name, row.why && whySentence(row.why)]));
    expect(descriptions.ConfirmKey).toBeUndefined();
    const foundation = expectedFromTemplate({
      template: "boundaries",
      stack: "wardensec-boundaries",
      place: HUB,
      body: templateBody("boundaries"),
      parameters: { DefendProduct: "defend" },
    }).find((r) => r.name === "ConfirmKey");
    expect(foundation?.why && whySentence(foundation.why)).toBe(
      "Produces the four words in Defend confirmation mail and stays pending deletion until the date shown in KMS after a creation rollback.",
    );
    expect(descriptions.InternetGateway).toBe(
      "Provides the verifier's public IPv4 route on port 443 through NAT, with no private route to customer networks on ECS.",
    );
    expect(rows.filter((row) => row.kind === "AWS::EC2::Route").map((row) => row.name)).toEqual([
      "PublicDefaultRoute",
      "PrivateDefaultRoute",
    ]);
    expect(rows.some((row) => row.kind === "AWS::EC2::VPCPeeringConnection")).toBe(false);
  });

  it("names every resource the ECS template makes, each with its reason, and no cluster stack or chart object", () => {
    const inv = ecsInv();
    const body = templateBody("ecs") as { Resources: Record<string, { Type: string }> };
    const rows = inv.rows.filter((r) => r.origin === "stack:wardensec-ecs");
    expect(rows.map((r) => r.name).sort()).toEqual(Object.keys(body.Resources).sort());
    for (const r of rows) {
      expect(r.kind, r.name).toBe(body.Resources[r.name]?.Type);
      expect(r.why, r.name).not.toBeNull();
      expect(whySentence(r.why as NonNullable<typeof r.why>).length, r.name).toBeGreaterThan(20);
    }
    // The cluster, its services, task definitions, schedule, NAT, endpoints and log groups are all listed.
    for (const kind of [
      "AWS::ECS::Cluster",
      "AWS::ECS::Service",
      "AWS::ECS::TaskDefinition",
      "AWS::Scheduler::Schedule",
      "AWS::EC2::NatGateway",
      "AWS::EC2::VPCEndpoint",
      "AWS::Logs::LogGroup",
    ])
      expect(
        rows.some((r) => r.kind === kind),
        kind,
      ).toBe(true);
    expect(inv.rows.some((r) => r.origin === "stack:wardensec-cluster" || r.origin === "chart")).toBe(false);
    // No parked ECS stack is a part the footprint knows.
    expect(inv.rows.some((r) => /ecs-bootstrap|ecs-network/.test(r.origin))).toBe(false);
    expect(LEFT_BY_DELETE).toEqual(
      new Set(rows.filter((r) => r.kind === "AWS::ECS::TaskDefinition").map((r) => `ecs/${r.name}`)),
    );
  });
});

describe("the uninstall plan of an ECS install", () => {
  it("deletes the ECS hub's plain A17b stack before the enclave", () => {
    const stack = "wardensec-member-defend";
    const template = "member-defend";
    const expected = [
      ...expectedRows({ ecs: true, members: false, defend: false }),
      ...expectedFromTemplate({ stack, template, place: HUB, body: templateBody(template) }),
    ];
    const { inventory } = buildInventory({
      install_id: "q2r3s4t5",
      at: "2026-10-20T08:00:00.000Z",
      release: "v1.4.0",
      expected,
      live: liveOf(expected),
    });
    const p = plan(inventory);
    const hands = at(p, "delete_stack", stack);
    expect(hands).toBeGreaterThanOrEqual(0);
    expect(hands).toBeLessThan(at(p, "delete_stack", "wardensec-defend"));
    expect(at(p, "delete_stackset", stack)).toBe(-1);
    expect(at(p, "delete_stackset_instances", stack)).toBe(-1);
  });

  it("deletes wardensec-ecs last of the retired stacks, after the hub that stands in its VPC, with no cluster step", () => {
    const p = plan();
    const ecs = at(p, "delete_stack", "wardensec-ecs");
    expect(ecs).toBeGreaterThan(at(p, "delete_stack", "wardensec-edge"));
    expect(ecs).toBeGreaterThan(at(p, "delete_stack", "wardensec-address"));
    expect(ecs).toBeGreaterThan(at(p, "delete_stack", "wardensec-defend"));
    expect(ecs).toBeGreaterThan(at(p, "delete_stack", "wardensec-hub-global"));
    expect(ecs).toBeGreaterThan(at(p, "delete_stack", "wardensec-hub"));
    expect(ecs).toBeLessThan(at(p, "delete_stack", "wardensec-gate"));
    expect(p.steps[ecs]?.by).toBe("retire");
    expect(p.steps.some((s) => s.phase === "kubernetes")).toBe(false);
  });

  it("deletes every revision of the five task definition families right after the stack, held to the stack by id", () => {
    const p = plan();
    const ecs = at(p, "delete_stack", "wardensec-ecs");
    const tds = p.steps.filter((s) => s.kind === "AWS::ECS::TaskDefinition");
    expect(tds.map((s) => s.target).sort()).toEqual([
      "ConsoleTaskDefinition",
      "EgressTaskDefinition",
      "LaneTaskDefinition",
      "PreviewTaskDefinition",
      "ScannerTaskDefinition",
    ]);
    for (const s of tds) {
      expect(s.action).toBe("delete_retained");
      expect(s.n - 1).toBeGreaterThan(ecs);
      expect(s.n - 1).toBeLessThan(at(p, "delete_stack", "wardensec-gate"));
      expect(s.id).toMatch(/^arn:aws:ecs:us-east-1:111111111111:task-definition\/wardensec-[a-z]+:3$/);
    }
    const text = uninstallPlanText(p).join("\n");
    expect(text).toContain(
      "Deregister and delete approved revisions of task definition wardensec-scanner in 111111111111/us-east-1",
    );
    // What a run that stops after the hub must still finish is written to the names file, and read back.
    const rows = namesOfPlan(p, "us-east-1").filter((r) => r.kind === "AWS::ECS::TaskDefinition");
    expect(rows).toHaveLength(5);
    for (const r of rows)
      expect(nameAccepted(r, { install: "q2r3s4t5", account: "111111111111", region: "us-east-1" })).toBe(true);
    // A revision of another family, Region or account is never one the file holds.
    for (const name of [
      "arn:aws:ecs:us-east-1:111111111111:task-definition/customer-app:1",
      "arn:aws:ecs:eu-west-1:111111111111:task-definition/wardensec-scanner:1",
      "arn:aws:ecs:us-east-1:222222222222:task-definition/wardensec-scanner:1",
    ])
      expect(
        nameAccepted(
          { verb: "remove", kind: "AWS::ECS::TaskDefinition", name },
          { install: "q2r3s4t5", account: "111111111111", region: "us-east-1" },
        ),
        name,
      ).toBe(false);
  });

  it("names what AWS itself keeps, and counts none of it as cost that stays", () => {
    const p = plan();
    const kept = p.survivors.filter((s) => AWS_KEEPS.has(s.reason));
    expect(kept.map((s) => `${s.reason} ${s.kind} ${s.name}`).sort()).toEqual([
      "canceled_signing_profile AWS::Signer::SigningProfile CodeSigningProfile",
      ...(ecsInv().rows.some((row) => row.name === "ImageCacheRule")
        ? ["ecr_service_linked_role AWS::IAM::ServiceLinkedRole AWSServiceRoleForECRPullThroughCache"]
        : []),
      "inactive_record AWS::ECS::Cluster Cluster",
      "scheduled_secrets_key AWS::KMS::Key LogsKey",
      "scheduled_secrets_key AWS::KMS::Key SecretsKey",
      "service_linked_role AWS::IAM::ServiceLinkedRole AWSServiceRoleForECS",
    ]);
    const without = uninstallPlan({
      inventory: { ...ecsInv(), rows: ecsInv().rows.filter((r) => r.kind !== "AWS::SecretsManager::Secret") },
      defend: { on: false, live_items: 0 },
    });
    // The secrets' list price is not kept money: the hub stack's delete removes them with no recovery window.
    expect(p.usd_month_kept).toBeCloseTo(without.usd_month_kept, 6);
    const text = uninstallPlanText(p).join("\n");
    expect(text).toContain("AWSServiceRoleForECS (service-linked role) in 111111111111: AWS made this role");
    // CloudFormation deletes the hub's secrets with no recovery window: none of them is said to stay.
    expect(text).not.toMatch(/\(secret\)|recovery window/);
  });

  it("names the canceled signing profile on EKS", () => {
    const inv = inventory({ defend: false, members: false });
    const eks = uninstallPlan({
      inventory: inv,
      defend: { on: false, live_items: 0 },
    });
    expect(
      eks.survivors
        .filter((s) => AWS_KEEPS.has(s.reason))
        .map((s) => s.reason)
        .sort(),
    ).toEqual([
      "canceled_signing_profile",
      ...(inv.rows.some((row) => row.name === "ImageCacheRule") ? ["ecr_service_linked_role"] : []),
      "scheduled_secrets_key",
      "scheduled_secrets_key",
    ]);
    expect(eks.steps.some((s) => s.kind === "AWS::ECS::TaskDefinition")).toBe(false);
    expect(at(eks, "delete_stack", "wardensec-ecs")).toBe(-1);
  });
});
