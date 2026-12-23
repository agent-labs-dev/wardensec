import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { actorHandle, planBlocks, testRunPreviewLine } from "../../console/plan/words.js";
import { actionWords, planWords, targetNoun, targetWords } from "../../defend/plan-words.js";
import { linesOf, open, refused, settled } from "../../signer/__fixtures__/plan-page.js";
import { DEFEND_ACTIONS, LISTENER_POLICIES } from "../actions/table.js";
import { AWS_TARGET_TYPES, K8S_KINDS, readTarget } from "../parse.js";
import { PLAN_ACTION_IDS, parsePlan, planCaps, type ResponsePlan, type Step } from "../plan/records.js";
import { net, target as task } from "../testing/__fixtures__/ecs-network.js";
import {
  ACCOUNT,
  actor,
  BLOCK_V4,
  caseOf,
  instanceTarget,
  inventory,
  keyTarget,
  PLAIN_USER,
  podTarget,
  RANGES,
  roleTarget,
  userTarget,
} from "../testing/case-input.js";
import { build, observation } from "../testing/response-plan.js";
import { buildPlan } from "./plan.js";

// Every catalogue row gets a real binding and a linked step, so the short handle, reading layer and
// independently verified preview must all identify the same resource.
const regional = { cloud: "aws", account: ACCOUNT, region: "us-east-1" };
const pod = podTarget("web");
const targets = {
  "iam.role": [roleTarget("ci"), "role ‹ci›"],
  "iam.user": [userTarget("ci"), "user ‹ci›"],
  "iam.access_key": [keyTarget("ci", "key"), "0000"],
  "ec2.instance": [instanceTarget("i-0123456789abcdef0"), "i-0123456789abcdef0"],
  "ecs.task": [task, "a".repeat(32)],
  "s3.bucket": [
    { ...regional, region: "global", type: "s3.bucket", bucket: "assets", arn: "arn:aws:s3:::assets" },
    "bucket ‹assets›",
  ],
  "eks.access_entry": [
    {
      ...regional,
      type: "eks.access_entry",
      cluster: "prod",
      principal_arn: String(roleTarget("ci").arn),
      arn: `arn:aws:eks:us-east-1:${ACCOUNT}:access-entry/prod/role/${ACCOUNT}/ci/1`,
    },
    "access entry of ‹ci›",
  ],
  "wafv2.ipset": [{ cloud: "aws", type: "wafv2.ipset", ...BLOCK_V4, address: "198.50.113.9/32" }, "198.50.113.9/32"],
  "ec2.snapshot": [
    {
      ...regional,
      type: "ec2.snapshot",
      arn: "arn:aws:ec2:us-east-1::snapshot/snap-0123456789abcdef0",
      snapshot_id: "snap-0123456789abcdef0",
    },
    "snap-0123456789abcdef0",
  ],
  "ec2.image": [
    {
      ...regional,
      type: "ec2.image",
      arn: "arn:aws:ec2:us-east-1::image/ami-0123456789abcdef0",
      image_id: "ami-0123456789abcdef0",
    },
    "ami-0123456789abcdef0",
  ],
  "elbv2.listener": [
    {
      ...regional,
      type: "elbv2.listener",
      arn: `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:listener/app/web/0123456789abcdef/fedcba9876543210`,
      tls_before: "ELBSecurityPolicy-TLS13-1-2-2021-06",
      tls_policy: String(LISTENER_POLICIES.application[0]),
      tls_clients: ["TLSv1.3/TLS_AES_256_GCM_SHA384"],
    },
    "fedcba9876543210",
  ],
  Pod: [pod, "pod ‹default›/‹web›"],
  Node: [
    { cloud: "k8s", cluster_arn: String(pod.cluster_arn), uid: String(pod.uid), kind: "Node", name: "worker" },
    "node ‹worker›",
  ],
  CronJob: [{ ...pod, kind: "CronJob" }, "cron job ‹default›/‹web›"],
} as const;

const origin = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: targets["iam.access_key"][0] },
  { role_in_case: "origin" },
);
const base = build(caseOf([origin]), {
  inventory: inventory({ users: { [String(targets["iam.user"][0].unique_id)]: PLAIN_USER } }),
});

function linkedPlan(
  action: (typeof DEFEND_ACTIONS)[number],
  target = readTarget(targets[action.target][0]),
): ResponsePlan {
  const first = base.steps[0];
  if (!first) throw new Error("missing base plan");
  const { observed } = observation(target);
  const prior: Record<string, Json> =
    target.type === "ecs.task" ? net : target.type === "elbv2.listener" ? { SslPolicy: String(target.tls_before) } : {};
  const time_box_s = action.boxes.default_s;
  const result = buildPlan({
    install: base.instance_id,
    plan_id: base.plan_id,
    request_sha256: "4".repeat(64),
    at: base.created,
    verifier_build: base.verifier_build,
    intent: "apply",
    evidence_check: "held",
    census: 2,
    second_path: "mail",
    addresses: { block_sets: true, guards: RANGES },
    items: [
      {
        action,
        target,
        time_box_s,
        observed: { ...observed, prior },
        cls: { cls: "critical", raises: ["live_cap"], raised_by_settings: false, class_inputs_sha256: "6".repeat(64) },
      },
    ],
  });
  if (!result.ok) throw new Error(result.why);
  const [item] = result.plan.items as unknown as { binding: Step["binding"] }[];
  if (!item) throw new Error("missing action");
  const steps: Step[] = [
    {
      ...first,
      entry: "linked",
      tranche: "held",
      class: "critical",
      act: action.id,
      target,
      facts: {},
      caveats: [],
      binding: item.binding,
      time_box_s,
      effective: target.type === "ecs.task" ? "partial" : "complete",
      undo: { inverse_rule: item.binding.inverse_rule, preview: actionWords(action.id).undo },
    },
  ];
  const body = {
    ...base,
    steps,
    class: "critical",
    follow: null,
    keeper_tasks: [],
    caps: planCaps(steps, null),
  } as const;
  return { ...body, preview: planWords(body) };
}

describe("all Defend plan targets", () => {
  it("covers every action and every target kind", () => {
    expect(DEFEND_ACTIONS.map((a) => a.id)).toEqual(PLAN_ACTION_IDS);
    expect(Object.keys(targets).sort()).toEqual([...AWS_TARGET_TYPES, ...K8S_KINDS].sort());
    expect(() => targetWords({ cloud: "aws", type: "unknown" })).toThrow();
  });

  it.each([
    ["ecs.task", { region: "us-east-1" }],
    ["wafv2.ipset", { ipset_id: "0".repeat(36) }],
    ["wafv2.ipset", { address: "198.50.113.009/32" }],
    ["wafv2.ipset", { address: "2606:4700::9/128" }],
    ["ec2.snapshot", { snapshot_id: "snap-aaaaaaaa" }],
    ["ec2.image", { image_id: "ami-aaaaaaaa" }],
  ] as const)("refuses mismatched %s fields even with a matching preview", async (kind, patch) => {
    const action = DEFEND_ACTIONS.find((a) => a.target === kind);
    if (!action) throw new Error(kind);
    const plan = linkedPlan(action);
    const steps = plan.steps.map((s) => ({ ...s, target: { ...s.target, ...patch } }));
    const body = { ...plan, steps };
    const text = canon({ ...body, preview: planWords(body) } as unknown as Json);
    expect(parsePlan(text).ok).toBe(false);
    const tab = open(text);
    await settled(tab);
    expect(refused(tab)).toBe(true);
    expect(tab.gets).toHaveLength(0);
  });

  it.each(["ecs.task", "wafv2.ipset", "ec2.snapshot", "ec2.image"])(
    "refuses an operation on a different %s even with a matching preview",
    async (kind) => {
      const action = DEFEND_ACTIONS.find((a) => a.target === kind);
      if (!action) throw new Error(kind);
      const plan = linkedPlan(action);
      const steps = plan.steps.map((s) => ({
        ...s,
        binding: { ...s.binding, target_identity: "another-target" },
      }));
      const text = canon({ ...plan, steps } as unknown as Json);
      if (kind === "ecs.task") expect(parsePlan(text).ok).toBe(false);
      const tab = open(text);
      await settled(tab);
      expect(refused(tab)).toBe(true);
      expect(tab.gets).toHaveLength(0);
    },
  );

  it("shows one IPv6 host in the IPv6 WAF IP set", async () => {
    const action = DEFEND_ACTIONS.find((a) => a.target === "wafv2.ipset");
    if (!action) throw new Error("missing WAF action");
    const target = readTarget({
      ...targets["wafv2.ipset"][0],
      arn: BLOCK_V4.arn.replace("-v4/", "-v6/"),
      address: "2606:4700::9/128",
    });
    const plan = linkedPlan(action, target);
    const text = canon(plan as unknown as Json);
    expect(parsePlan(text).ok).toBe(true);
    const tab = open(text);
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
    expect(linesOf(tab).join("\n")).toContain("2606:4700::9/128");
  });

  it.each(DEFEND_ACTIONS)("identifies $id in both reading layers and the signed preview", async (action) => {
    const plan = linkedPlan(action);
    const step = plan.steps[0] as Step;
    const id = targets[action.target][1];
    const { target } = step;
    const full = targetWords(target);
    const handle = actorHandle(plan.steps, String(step.actor_ids[0]));
    expect(full).toContain(id);
    expect(full).not.toContain("undefined");
    if (target.cloud === "aws") {
      expect(full).toContain(String(target.account));
      if (target.region !== "global") expect(full).toContain(String(target.region));
    }
    if (action.target === "ecs.task") expect(full).toContain("on cluster ‹web›");
    if (action.target === "wafv2.ipset") expect(full).toContain(BLOCK_V4.ipset_id);
    if (action.target === "elbv2.listener") expect(full).toContain("on load balancer ‹web›");
    expect(handle).toContain(id);
    expect(full).toContain(targetNoun(target));
    expect(planBlocks(plan).steps[0]?.target).toBe(full);
    expect(plan.preview.join("\n")).toContain(full);
    const text = canon(plan as unknown as Json);
    expect(parsePlan(text)).toMatchObject({ ok: true });
    const tab = open(text);
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
    expect(linesOf(tab)).toEqual(planWords(plan).map(testRunPreviewLine));
    expect(tab.root.all("p").find((p) => p.className === "step-target")?.textContent).toBe(full);
    expect(tab.root.all("p").find((p) => p.className === "line linked")?.textContent).toContain(handle);
  });
});
