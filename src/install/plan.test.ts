import { describe, expect, it } from "vitest";
import type { CapabilityManifest, CapabilityPlan, CapabilityPlanBlocker } from "../model/capabilities.js";
import { MANIFEST } from "./__fixtures__/estate.js";
import { fillResidue, planOf, planSummary, residueStep, residueSteps } from "./plan.js";

// The product's side of the plan set: it reads the plans out of the release's capability manifest, never out of a
// template, because the responder may not read templates. What it must get right is the residue path - the person
// whose first install failed reads these commands with no Warden surface of their own running.

const blocker = (over: Partial<CapabilityPlanBlocker> = {}): CapabilityPlanBlocker => ({
  resource: "Alb",
  type: "AWS::ElasticLoadBalancingV2::LoadBalancer",
  why: "it refuses its own delete while deletion protection is on",
  at_create: false,
  once_finished: true,
  retained: false,
  fills: "ALB_ARN",
  find: ["aws cloudformation describe-stack-resources --region ${REGION} --stack-name ${STACK_NAME} \\"],
  command: ["aws elbv2 modify-load-balancer-attributes --region ${REGION} --load-balancer-arn ${ALB_ARN}"],
  ...over,
});

const plan = (over: Partial<CapabilityPlan> = {}): CapabilityPlan => ({
  template: "edge",
  template_sha256: "a".repeat(64),
  creates: [{ type: "AWS::ElasticLoadBalancingV2::LoadBalancer", count: 1, note: "the front door" }],
  modifies: [],
  retains: [],
  actions: ["elasticloadbalancing:CreateLoadBalancer"],
  cost: [
    { line: "the front door", unit: "load balancer", unit_usd: 16.43, count: 1, monthly_usd: 16.43, derived: true },
    {
      line: "sign-in",
      unit: "person",
      unit_usd: 0.015,
      count: 0,
      monthly_usd: 0,
      derived: false,
      note: "this release cannot know how many people you will add",
    },
  ],
  monthly_usd: 16.43,
  irreversible: [],
  failure: [],
  blockers: [blocker()],
  will_not: ["touch anything in any other AWS account"],
  ...over,
});

// MANIFEST without the plans the fixture carries, so `undefined` is a release that carries none.
const { plan: _fixturePlans, ...BARE } = MANIFEST;
const manifest = (plans: CapabilityPlan[] | undefined): CapabilityManifest =>
  ({ ...BARE, ...(plans === undefined ? {} : { plan: plans }) }) as CapabilityManifest;

describe("reading the plans out of the manifest", () => {
  it("finds one by name, and says nothing rather than guessing when there is none", () => {
    expect(planOf(manifest([plan()]), "edge")?.template).toBe("edge");
    expect(planOf(manifest([plan()]), "hub")).toBeUndefined();
    expect(planOf(manifest(undefined), "edge")).toBeUndefined();
    expect(residueSteps(manifest(undefined), {})).toEqual([]);
  });

  it("summarizes without pretending a release that carries no plans carries some", () => {
    expect(planSummary([plan(), plan({ template: "hub", monthly_usd: 125.4, blockers: [] })])).toEqual({
      templates: 2,
      blockers: 1,
      stranding: 0,
    });
    expect(planSummary([])).toEqual({ templates: 0, blockers: 0, stranding: 0 });
  });
});

describe("the residue path", () => {
  it("fills every placeholder it knows and leaves the ones it does not", () => {
    const step = residueStep(blocker(), { REGION: "us-west-1", STACK_NAME: "wardensec-edge" });
    expect(step.find.join("\n")).toContain("--region us-west-1 --stack-name wardensec-edge");
    expect(step.command.join("\n")).toContain("--region us-west-1");
    // The id it cannot know stays a placeholder beside the read that prints it: a guessed ARN in a command somebody
    // will paste into their own admin session is worse than an honest gap.
    expect(step.command.join("\n")).toContain("--load-balancer-arn ${ALB_ARN}");
  });

  it("fills the id too, when the page already holds it", () => {
    const step = residueStep(blocker(), { REGION: "us-west-1", ALB_ARN: "arn:aws:elasticloadbalancing:x" });
    expect(step.command.join("\n")).toContain("--load-balancer-arn arn:aws:elasticloadbalancing:x");
    expect(step.command.join("\n")).not.toContain("${");
  });

  it("leaves a placeholder it has no value for untouched rather than emptying it", () => {
    expect(fillResidue(["a ${NOPE} b ${REGION}"], { REGION: "eu-west-1" })).toEqual(["a ${NOPE} b eu-west-1"]);
  });

  it("says when the protection starts, and whether a rollback dies on it", () => {
    expect(residueStep(blocker(), {}).when).toContain("once setup is finished");
    expect(residueStep(blocker(), {}).when).toContain("a rollback of this stack fails with it");
    expect(residueStep(blocker(), {}).blocksFirstInstall).toBe(false);
    const kept = residueStep(blocker({ at_create: true, retained: true }), {});
    expect(kept.when).toContain("kept rather than deleted with the stack");
    expect(kept.blocksFirstInstall).toBe(false);
  });

  it("names a protection that would strand a first install as exactly that", () => {
    const stranding = residueStep(blocker({ at_create: true, retained: false }), {});
    expect(stranding.blocksFirstInstall).toBe(true);
    expect(stranding.when).toContain("from the moment it is created");
    expect(planSummary([plan({ blockers: [blocker({ at_create: true })] })]).stranding).toBe(1);
  });

  it("walks every plan when no template is named", () => {
    const both = manifest([plan(), plan({ template: "hub", blockers: [blocker({ resource: "StateBucket" })] })]);
    expect(residueSteps(both, {}).map((s) => s.resource)).toEqual(["Alb", "StateBucket"]);
    expect(residueSteps(both, {}, "hub").map((s) => s.resource)).toEqual(["StateBucket"]);
  });
});
