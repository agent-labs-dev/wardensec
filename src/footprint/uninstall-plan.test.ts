import { readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FOOTPRINT_DEPS } from "../cli/footprint.js";
import { ACTION_WORDS, INVERSE_RULE_WORDS } from "../defend/words.js";
import { administratorSignInConfiguration } from "../gate/cognito-settings.js";
import { RETIRE_LABEL, RETIRE_STACK_ORDER } from "../gate/retire/index.js";
import { DEFEND_ACCESS } from "../install/kube/identity.js";
import { FENCE_POLICY_PATH } from "../verifier/actions/fence.js";
import {
  asInstances,
  eksRemovalScan,
  HUB,
  inventory,
  MANAGEMENT,
  MEMBER_A,
  MEMBER_B,
  partialEksRemoval,
  ROOT,
  templateBody,
} from "./__fixtures__/uninstall.js";
import { type InstallInventory, parseInventory } from "./record.js";
import { KEEP_CONTROLLERS, KEEP_CONTROLLERS_FOR_NAMESPACE, progressWords } from "./uninstall-controllers.js";
import { withChartInventory } from "./uninstall-kube.js";
import { namespaceCleanup } from "./uninstall-namespace.js";
import {
  DELETION_PROTECTED,
  EMPTY_BEFORE_DELETE,
  frontDoorSteps,
  type PlanStep,
  REMOVAL_ORDER,
  stepText,
  type UninstallPlan,
  uninstallPlan,
  uninstallPlanLines,
  uninstallPlanText,
  WARDEN_LABEL,
} from "./uninstall-plan.js";
import { type Progress, stepLine } from "./uninstall-progress.js";
import { SURVIVOR_SENTENCES } from "./uninstall-words.js";

const KEPT = new Set(["Retain", "RetainExceptOnCreate"]);

// (and 4.4; 2.7): the inventory becomes an ordered removal. Live Defend items refuse it (and the bulk revert is
// offered); Defend disable and the signed decommission come next; then Kubernetes by label, the
// stacks in reverse with StackSet instances before StackSets and wardensec-base last; the survivors are
// stated before anything starts; the after-uninstall proof runs last.

const TRAIL = {
  place: HUB,
  arn: "arn:aws:cloudtrail:us-east-1:111111111111:trail/wardensec-trail",
  warden_created: true,
};
const clear = { on: false, live_items: 0 };
const plan = (over: Partial<Parameters<typeof uninstallPlan>[0]> = {}): UninstallPlan =>
  uninstallPlan({ inventory: inventory(), defend: clear, ...over });
const idx = (p: UninstallPlan, f: (s: PlanStep) => boolean): number => p.steps.findIndex(f);
const stackStep = (p: UninstallPlan, action: PlanStep["action"], target: string) =>
  idx(p, (s) => s.action === action && s.target === target);

it.each([false, true])("keeps regional forwarders and the hub executor out of StackSets (ECS %s)", (ecs) => {
  const inv = inventory({ ecs, members: false, defend: false });
  const executor = "wardensec-member-defend";
  const member = inventory({ chart: false }).rows;
  const regions = ["ap-northeast-1", "eu-west-1"];
  const forwarders = regions.map((region) => [`wardensec-member-audit-${region}`, region] as const);
  const stacks = [...forwarders, [executor, HUB.region] as const];
  const targets = Object.fromEntries(
    stacks.map(([name, region]) => [
      name,
      `arn:aws:cloudformation:${region}:${HUB.account}:stack/${name}/00000000-0000-0000-0000-${"1".repeat(12)}`,
    ]),
  );
  const rows = [
    ...inv.rows,
    ...member.filter((r) => r.part === "member-defend").map((row) => ({ ...row, place: HUB })),
    ...forwarders.flatMap(([name, region]) =>
      member
        .filter(
          (r) =>
            r.part === "member" &&
            r.kind === "AWS::Events::Rule" &&
            "account" in r.place &&
            r.place.account === MEMBER_A.account,
        )
        .map((row) => ({ ...row, origin: `stack:${name}` as const, place: { ...HUB, region } })),
    ),
  ];
  const scan = { ...inv, rows };
  for (const p of [
    plan({ inventory: scan }),
    plan({ inventory: scan, stack_targets: targets }),
    plan({ inventory: inv, stack_targets: targets }),
  ]) {
    expect(p.steps.filter((s) => s.action.startsWith("delete_stackset"))).toEqual([]);
    for (const [name, region] of stacks) {
      expect(p.steps.filter((s) => s.target === name)).toEqual([
        expect.objectContaining({ action: "delete_stack", by: "retire", place: { ...HUB, region } }),
      ]);
    }
    const unprotect = stackStep(p, "turn_off_deletion_protection", "Alb");
    expect(unprotect).toBeGreaterThan(-1);
    for (const [name] of forwarders) expect(stackStep(p, "delete_stack", name)).toBeGreaterThan(unprotect);
  }
  const signed = plan({ inventory: scan, stack_targets: targets });
  for (const [name] of stacks) expect(signed.steps.find((s) => s.target === name)?.id).toBe(targets[name]);
});

it.each([false, true])(
  "numbers Defend's StackSet once when the executor the scan records here is gone (ECS %s)",
  (ecs) => {
    const inv = asInstances(inventory({ ecs, defend: false }));
    const executor = inventory({ chart: false }).rows.filter((r) => r.part === "member-defend");
    const scan = { ...inv, rows: [...inv.rows, ...executor.map((row) => ({ ...row, place: HUB }))] };
    const stack_targets = { "wardensec-member-defend": null };
    const steps = plan({ inventory: scan, stack_targets }).steps;
    expect(steps).toEqual(plan({ inventory: inv, stack_targets }).steps);
    expect(steps.filter((s) => s.target === "wardensec-member-defend").map((s) => s.action)).toEqual([
      "delete_stackset_instances",
      "delete_stackset",
    ]);
  },
);

it("puts a verified Defend cluster before the edge even when the scan predates its stack", () => {
  const name = "wardensec-defend-cluster-blue";
  const id =
    "arn:aws:cloudformation:ap-northeast-1:111111111111:stack/wardensec-defend-cluster-blue/00000000-0000-0000-0000-000000000001";
  const result = plan({ stack_targets: { [name]: id } });
  const at = stackStep(result, "delete_stack", name);
  expect(result.steps[at]).toMatchObject({ by: "retire", id, place: { region: "ap-northeast-1" } });
  expect(at).toBeLessThan(stackStep(result, "delete_stack", "wardensec-edge"));
});

it("puts the applier in the administrator's reverse removal order", () => {
  const id = "arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-applier/id";
  const result = plan({ stack_targets: { "wardensec-applier": id } });
  const at = stackStep(result, "delete_stack", "wardensec-applier");
  expect(at).toBeGreaterThan(stackStep(result, "delete_stack", "wardensec-gate"));
  expect(at).toBeLessThan(stackStep(result, "delete_stack", "wardensec-release"));
  expect(result.steps[at]).toMatchObject({ by: "administrator", id });
});

describe("live Defend items refuse the uninstall", () => {
  it("refuses while any Defend item is live and offers the bulk revert first", () => {
    const p = plan({ defend: { on: true, live_items: 3 } });
    expect(p.refusal).toBe("DEFEND_ITEMS_LIVE");
    expect(p.offer).toBe("defend.undo_all");
    expect(p.steps[0]).toMatchObject({ n: 1, phase: "defend", action: "undo_defend_holds", count: 3, by: "keeper" });
    expect(uninstallPlanText(p)[0]).toMatch(/^Refused: Defend is holding 3 items\./);
    expect(uninstallPlanText(p)).toContain(
      "1. Undo everything Defend is holding: 3 items (critical, 30-minute solo hold).",
    );
  });

  it("says one held item as one item", () => {
    const text = uninstallPlanText(plan({ defend: { on: true, live_items: 1 } }));
    expect(text[0]).toMatch(/^Refused: Defend is holding 1 item\./);
    expect(text).toContain("1. Undo everything Defend is holding: 1 item (critical, 30-minute solo hold).");
    expect(text.join("\n")).not.toContain("1 items");
  });

  it("refuses when the holds were not read: proof or silence, never an assumed zero", () => {
    const p = plan({ defend: null });
    expect(p.refusal).toBe("DEFEND_NOT_READ");
    expect(p.steps[0]).toMatchObject({ action: "undo_defend_holds", count: null });
  });

  it("previews the AWS scan on either hosting and names the separate live Kubernetes check", () => {
    const chart = inventory().rows.filter((r) => r.origin === "chart");
    expect(chart.some((r) => r.kind.endsWith("/Deployment"))).toBe(true);
    expect(chart.some((r) => r.kind.endsWith("/Namespace") || r.name === "wardensec-retire")).toBe(false);
    expect(plan({ inventory: inventory({ chart: false }) }).refusal).toBeNull();
    expect(uninstallPlanLines(inventory({ chart: false }), { defend: clear })[0]).toContain(
      "Warden reads the installed chart",
    );
    expect(plan({ inventory: inventory({ ecs: true }) }).refusal).toBeNull();
  });

  it("goes ahead with nothing held; Defend on or off, the one signature asked is the decommission", () => {
    const off = plan();
    expect(off.refusal).toBeNull();
    expect(off.offer).toBeNull();
    expect(off.steps.some((s) => s.action === "undo_defend_holds" || s.action === "sign_defend_disable")).toBe(false);
    // A live removal with Defend installed was signed once, by its decommission, and removed Defend's stacks with the
    // rest: the card asks for that one signature and no defend.disable.
    const on = plan({ defend: { on: true, live_items: 0 } });
    expect(on.refusal).toBeNull();
    expect(idx(on, (s) => s.action === "sign_defend_disable")).toBe(-1);
    expect(on.steps.filter((s) => s.by === "keeper").map((s) => s.target)).toEqual(["install.decommission"]);
    const dec = idx(on, (s) => s.action === "sign_decommission");
    const param = idx(on, (s) => s.action === "confirm_decommission");
    expect(dec).toBe(0);
    expect(param).toBe(1);
    expect(on.steps[param]).toMatchObject({ by: "administrator", target: "install.decommission" });
    const card = uninstallPlanText(on).join("\n");
    expect(card).not.toContain("defend.disable");
    expect(card).toContain("1. An approver signs install.decommission");
  });
});

describe("the order", () => {
  const p = plan();
  const phases = p.steps.map((s) => s.phase);

  it("runs the phases in B3.7's order and numbers the steps", () => {
    const firsts = ["decommission", "kubernetes", "stacks", "proof"].map((ph) => phases.indexOf(ph as never));
    expect(firsts.every((v) => v >= 0)).toBe(true);
    expect([...firsts].sort((a, b) => a - b)).toEqual(firsts);
    // Phases never interleave.
    const seen = phases.filter((ph, i) => i === 0 || phases[i - 1] !== ph);
    expect(new Set(seen).size).toBe(seen.length);
    expect(p.steps.map((s) => s.n)).toEqual(p.steps.map((_, i) => i + 1));
  });

  it("removes Kubernetes by label: the namespace, then the cluster-scoped objects", () => {
    const k = p.steps.filter((s) => s.phase === "kubernetes");
    expect(k.map((s) => s.action)).toEqual(["remove_namespaced_objects", "keep_cluster_scoped"]);
    expect(k[0]).toMatchObject({ place: { cluster: "prod", namespace: null }, target: "wardensec" });
    expect(k[1]?.target).toBe(WARDEN_LABEL);
    expect(k[0]?.count).toBeGreaterThan(0);
    expect(WARDEN_LABEL).toBe(RETIRE_LABEL);
  });

  it("pins only the four Defend cluster objects in the removal approval", () => {
    const rows = DEFEND_ACCESS.map((ref, i) => ({ ...ref, uid: `uid-${i}` }));
    const inv = withChartInventory(inventory(), "prod", [
      ...rows,
      {
        kind: "ClusterRole",
        namespace: null,
        apiVersion: "rbac.authorization.k8s.io/v1",
        name: "other",
        uid: "other-id",
      },
    ]);
    const step = plan({ inventory: inv }).steps.find((s) => s.action === "delete_cluster_scoped");
    expect(step?.kube_objects).toEqual(rows.map((r) => `prod/${r.kind}//${r.name}/${r.uid}`).sort());
  });

  it("plans no step for what Defend made on demand, which no act removes", () => {
    const made = inventory().rows.filter((r) => r.origin.startsWith("defend:"));
    expect(made.map((r) => r.name).sort()).toEqual([
      "BlockSetAddress",
      "FencePolicy",
      "IsolationGroup",
      "QuarantinePolicy",
    ]);
    expect(p.steps).toEqual(plan({ inventory: inventory({ defend: false }) }).steps);
  });

  it("calls the session cutoff policy by one name in our lines, and keeps the signed undo lines' own words (the display layer draws them plainly)", () => {
    const signed = [
      ACTION_WORDS["aws.iam.role.fence"].undo,
      ACTION_WORDS["aws.iam.user.fence"].undo,
      INVERSE_RULE_WORDS.remove_fence,
    ];
    for (const line of signed) expect(line).not.toContain("containment policy");
    // Only a progress record an older release saved can still name this step.
    const step = p.steps.find((s) => s.action === "after_uninstall_proof");
    if (step === undefined) throw new Error("no last step");
    const line = stepLine({ ...step, action: "delete_fence_policy", quarantined: false, status: "pending" });
    expect(line).toContain("session cutoff policy");
    expect(line).not.toContain("containment policy");
    expect(FENCE_POLICY_PATH).toMatch(/Defend-Fence$/);
  });

  it("deletes StackSet instances before their StackSet, StackSets before the hub stacks, wardensec-base last", () => {
    // wardensec-member goes with wardensec-org, in the management account: it is no step of this removal.
    expect(p.steps.filter((s) => s.target === "wardensec-member")).toEqual([]);
    const dinst = stackStep(p, "delete_stackset_instances", "wardensec-member-defend");
    const dset = stackStep(p, "delete_stackset", "wardensec-member-defend");
    expect(dinst).toBeGreaterThan(-1);
    expect(dinst).toBeLessThan(dset);
    expect(p.steps[dinst]?.count).toBe(1); // the one member account Defend acts in
    // An EKS install: wardensec-ecs is not among its stacks.
    const hubStacks = RETIRE_STACK_ORDER.filter((n) => n !== "wardensec-ecs" && n !== "wardensec-member-defend").map(
      (n) => stackStep(p, "delete_stack", n),
    );
    expect(hubStacks.every((i) => i > dset)).toBe(true);
    expect([...hubStacks].sort((a, b) => a - b)).toEqual(hubStacks);
    const gate = stackStep(p, "delete_stack", "wardensec-gate");
    const base = stackStep(p, "delete_stack", "wardensec-base");
    expect(gate).toBeGreaterThan(Math.max(...hubStacks));
    expect(p.steps.filter((s) => s.action === "delete_stack").at(-1)?.target).toBe("wardensec-base");
    expect(p.steps[base]?.by).toBe("administrator");
    expect(p.steps[gate]?.by).toBe("retire");
  });

  // CloudFormation names each instance's stack after its StackSet, with an id of its own.
  it("plans the instances AWS names as their StackSets, apart from the stack of that name in Warden's account", () => {
    const bare = inventory();
    const named = asInstances(bare);
    const steps = (inv: ReturnType<typeof inventory>) =>
      plan({ inventory: inv }).steps.map(({ usd_month: _, ...s }) => s);
    expect(steps(named)).toEqual(steps(bare));
    expect(plan({ inventory: named }).handoff).toEqual(plan({ inventory: bare }).handoff);
    expect(plan({ inventory: named }).handoff?.member_accounts).toEqual([MEMBER_A.account, MEMBER_B.account].sort());
    // Beside Warden's own stack of that name, the instances stay the StackSet administrator's.
    const executor = bare.rows.filter((r) => r.part === "member-defend").map((r) => ({ ...r, place: HUB }));
    const both = plan({ inventory: { ...named, rows: [...named.rows, ...executor] } }).steps.filter(
      (s) => s.target === "wardensec-member-defend",
    );
    expect(both.map((s) => [s.action, s.by, s.count])).toEqual([
      ["delete_stackset_instances", "retire", 1],
      ["delete_stackset", "retire", null],
      ["delete_stack", "retire", executor.length],
    ]);
  });

  // A removal approved under v0.1.0 is bound to its sequence. These are the steps v0.1.0's own planner numbered here.
  it("numbers the organization's work as v0.1.0 did for a removal approved under it, and says whose it is", () => {
    const inv = asInstances(inventory({ orgStack: true }));
    const now = plan({ inventory: inv });
    const earlier = plan({ inventory: inv, earlier_steps: true });
    const set = (name: string) => `StackSet-${name}-2f1c5a80-0000-4000-8000-000000000001`;
    const work = ({ action, by, target, count }: (typeof now.steps)[number]) => [action, by, target, count];
    const from = earlier.steps.findIndex((s) => s.phase === "stacks");
    expect(earlier.steps.slice(from, from + 5).map(work)).toEqual([
      ["delete_stack", "administrator", "wardensec-org", 6],
      ["delete_stackset_instances", "retire", set("wardensec-member-defend"), 1],
      ["delete_stackset", "retire", set("wardensec-member-defend"), null],
      ["delete_stackset_instances", "retire", set("wardensec-member"), 2],
      ["delete_stackset", "retire", set("wardensec-member"), null],
    ]);
    // Every other step is the one this release plans, in the same order.
    const rest = (steps: typeof now.steps) =>
      steps.filter((s) => !/^(StackSet-)?wardensec-(org|member)/.test(s.target)).map(({ n: _, ...s }) => s);
    expect(rest(earlier.steps)).toEqual(rest(now.steps));
    expect(earlier.handoff).toEqual(now.handoff);

    const text = uninstallPlanText(earlier).join("\n");
    // The stack that guards the hub is never one to delete, or to take member stacks from, while the hub stands.
    expect(text).toMatch(/Leave stack wardensec-org .*in place while wardensec-hub stands: its policies guard it\./);
    expect(text).toContain("It goes with wardensec-org, which stays in place while wardensec-hub stands.");
    expect(text).not.toMatch(/Delete stack wardensec-org|administrator of the wardensec-member StackSet deletes/);
    expect(text).toContain("Once this approval has ended, run warden uninstall again");
    expect(text).toContain("with some of this work among its numbered steps");
    expect(text).not.toContain("none of it is a numbered step");
    expect(uninstallPlanText(now).join("\n")).toContain("none of it is a numbered step");
  });

  it.each([false, true])("the administrator removes all measurement resources with the base (ECS %s)", (ecs) => {
    const inv = inventory({ ecs });
    const removal = uninstallPlan({ inventory: inv, defend: clear });
    const ids = ["GateMeasurementBoundary", "GateMeasurementPolicy", "GateMeasurementRole"];
    for (const name of ids) {
      expect(inv.rows.filter((r) => r.name === name)).toMatchObject([
        { origin: "stack:wardensec-base", uninstall: "removed" },
      ]);
      expect(removal.survivors.some((r) => r.name === name)).toBe(false);
    }
    expect(removal.steps.find((s) => s.action === "delete_stack" && s.target === "wardensec-base")?.by).toBe(
      "administrator",
    );
  });

  it("deletes wardensec-release and then wardensec-base-deploy as the administrator's acts, after the install service and before the base", () => {
    const gate = stackStep(p, "delete_stack", "wardensec-gate");
    const store = stackStep(p, "delete_stack", "wardensec-release");
    const policies = stackStep(p, "delete_stack", "wardensec-base-deploy");
    const base = stackStep(p, "delete_stack", "wardensec-base");
    expect(store).toBeGreaterThan(gate);
    expect(policies).toBe(store + 1);
    expect(stackStep(p, "delete_stack", "wardensec-boundaries")).toBe(policies + 1);
    expect(stackStep(p, "delete_stack", "wardensec-base-sign-in")).toBe(policies + 2);
    expect(base).toBe(policies + 4);
    expect(p.steps[store]).toMatchObject({ by: "administrator", place: HUB });
    expect(p.steps[policies]).toMatchObject({ by: "administrator", place: HUB });
    expect(REMOVAL_ORDER.gate).toBeLessThan(REMOVAL_ORDER.release);
    expect(REMOVAL_ORDER.release).toBeLessThan(REMOVAL_ORDER["base-deploy"]);
    expect(REMOVAL_ORDER["base-deploy"]).toBeLessThan(REMOVAL_ORDER.base);
    // The release store runs as Wardensec-Deploy: its delete is the last that opens a window, so the
    // policies are attached to nothing when their stack goes, and the base, the administrator's own, needs none.
    const storeText = uninstallPlanText(p).find((l) => l.includes("Delete stack wardensec-release"));
    expect(storeText).toContain("it runs as Wardensec-Deploy, so the uninstall opens their deploy window for it.");
    const text = uninstallPlanText(p).find((l) => l.includes("Delete stack wardensec-base-deploy"));
    expect(text).toContain(
      "An AWS administrator does this once wardensec-gate and wardensec-release are deleted and no deploy window is open.",
    );
    expect(text).not.toContain("management account");
    expect(text).not.toContain("last act");
  });

  it("hands the organization's stack to its administrator after the hub, and makes none of it a step", () => {
    const inv = inventory({ orgStack: true });
    const o = uninstallPlan({ inventory: inv, defend: clear });
    expect(o.steps.filter((s) => /^wardensec-(org|member)$/.test(s.target))).toEqual([]);
    expect(
      o.steps.filter((s) => s.place !== null && "account" in s.place && s.place.account === MANAGEMENT.account),
    ).toEqual([]);
    expect(o.handoff?.stack).toMatchObject({ place: MANAGEMENT });
    expect(o.handoff?.policies.map((x) => x.name).sort()).toEqual([
      "Wardensec-Guard-Hub",
      "Wardensec-Guard-Member",
      "Wardensec-Install-Guard",
      "Wardensec-NoData",
    ]);
    expect(o.handoff?.member_accounts).toHaveLength(2);
    // The guards stay while the hub stands: lifting them, then deleting the stack, follow it in that order.
    const text = uninstallPlanText(o, inv).join("\n");
    expect(text).not.toContain("Delete stack wardensec-org");
    const order = [
      "Keep the stack as it is while wardensec-hub stands",
      "Once wardensec-hub is gone",
      "HubGuards to lifted",
      "you finish this uninstall",
      "then they delete wardensec-org",
      "inside a target OU, they delete wardensec-org as soon as wardensec-hub is gone",
    ].map((line) => text.indexOf(line));
    expect(order).not.toContain(-1);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // The rest of the removal is the same with and without the organization's stack in the scan.
    expect(o.steps.map((s) => [s.action, s.target])).toEqual(plan().steps.map((s) => [s.action, s.target]));
  });

  it("turns off deletion protection, and empties what CloudFormation cannot delete full, before the stack", () => {
    const edge = stackStep(p, "delete_stack", "wardensec-edge");
    for (const name of ["Alb", "UserPool"]) {
      const i = idx(p, (s) => s.action === "turn_off_deletion_protection" && s.target === name);
      expect(i).toBeGreaterThan(-1);
      expect(i).toBeLessThan(name === "UserPool" ? stackStep(p, "delete_stack", "wardensec-base") : edge);
    }
    const pool = idx(p, (s) => s.action === "delete_retained" && s.target === "UserPool");
    expect(pool).toBeGreaterThan(stackStep(p, "delete_stack", "wardensec-base"));
    const store = stackStep(p, "delete_stack", "wardensec-release");
    for (const name of ["ReleaseBucket", "ImageRepository", "ChartRepository"]) {
      const i = idx(p, (s) => s.action === "empty_before_delete" && s.target === name);
      // Emptied by the retire functions before their last act, deleting wardensec-gate (A04 2.7 step 6).
      expect(i).toBeGreaterThan(stackStep(p, "delete_stack", "wardensec-hub"));
      expect(i).toBeLessThan(stackStep(p, "delete_stack", "wardensec-gate"));
      expect(i).toBeLessThan(store);
    }
  });

  it("schedules the same UserPool retained delete in the stacks phase after base deletion", () => {
    const base = stackStep(p, "delete_stack", "wardensec-base");
    const protectOff = p.steps.find((s) => s.action === "turn_off_deletion_protection" && s.target === "UserPool");
    const retainedIdx = idx(p, (s) => s.action === "delete_retained" && s.target === "UserPool");
    expect(protectOff).toBeDefined();
    expect(retainedIdx).toBeGreaterThan(base);
    expect(p.steps[retainedIdx]).toMatchObject({
      phase: "stacks",
      action: "delete_retained",
      target: "UserPool",
      kind: "AWS::Cognito::UserPool",
      id: protectOff?.id,
    });
  });

  it("deletes what a stack retains but uninstall removes, after its stack, and never a survivor", () => {
    const hub = stackStep(p, "delete_stack", "wardensec-hub");
    for (const name of ["SpoolBucket", "SignedCodeBucket", "LedgerLogGroup", "SecretsKeyAlias"]) {
      expect(idx(p, (s) => s.action === "delete_retained" && s.target === name)).toBeGreaterThan(hub);
    }
    expect(idx(p, (s) => s.action === "schedule_key_deletion" && s.target === "SecretsKey")).toBeGreaterThan(hub);
    expect(p.steps.some((s) => s.target === "EdgeLogBucket")).toBe(false);
    expect(idx(p, (s) => s.action === "delete_retained" && s.target === "PublicZone")).toBeGreaterThan(-1);
    for (const kept of [
      "StateBucket",
      "AuthorityBucket",
      "LedgerKey",
      "LedgerKeyAlias",
      "OidcProvider",
      "PodIdentityAgent",
    ]) {
      expect(p.steps.some((s) => s.target === kept)).toBe(false);
      expect(p.survivors.some((s) => s.name === kept)).toBe(true);
    }
  });

  it("ends with a search for what still carries the install's tag", () => {
    const last = p.steps.at(-1);
    expect(last).toMatchObject({ phase: "proof", action: "after_uninstall_proof", by: "administrator" });
    expect(
      uninstallPlanText(p)
        .filter((line) => /^\d+\. /.test(line))
        .at(-1),
    ).toBe(`${last?.n}. Run warden footprint --after-uninstall to check what still carries the install's tag.`);
  });
});

describe("the trail", () => {
  it("keeps wardensec-trail when it is the account's only trail and says so before anything starts", () => {
    const p = plan({ trail: { ...TRAIL, other_trails: 0 } });
    expect(p.steps.some((s) => s.action === "delete_trail")).toBe(false);
    expect(p.survivors.some((s) => s.name === "wardensec-trail" && s.reason === "only_trail")).toBe(true);
    const text = uninstallPlanText(p);
    const stays = text.findIndex((l) => l.startsWith("What stays"));
    const first = text.findIndex((l) => /^1\. /.test(l));
    expect(stays).toBeGreaterThan(-1);
    expect(stays).toBeLessThan(first);
  });

  it("removes it, before the install service and base, when the account has another trail", () => {
    const p = plan({ trail: { ...TRAIL, other_trails: 1 } });
    const t = idx(p, (s) => s.action === "delete_trail");
    expect(t).toBeGreaterThan(stackStep(p, "delete_stack", "wardensec-hub"));
    expect(t).toBeLessThan(stackStep(p, "delete_stack", "wardensec-gate"));
  });
});

describe("costs, gaps and words", () => {
  it("states what goes and what stays a month, from the inventory's prices", () => {
    const p = plan();
    const inv = inventory();
    const total = inv.rows.reduce((a, r) => a + (r.usd_month ?? 0), 0);
    expect(p.usd_month_removed + p.usd_month_kept).toBeCloseTo(total, 6);
    expect(p.usd_month_kept).toBeGreaterThanOrEqual(0);
    const hub = p.steps[stackStep(p, "delete_stack", "wardensec-hub")];
    expect(hub?.usd_month).toBeGreaterThan(0);
  });

  it("names the places the inventory did not read, and says the plan cannot name what is there", () => {
    const p = uninstallPlan({ inventory: inventory({ unread: ["wardensec-edge"] }), defend: clear });
    expect(p.complete).toBe(false);
    expect(p.refusal).toBe("INVENTORY_INCOMPLETE");
    expect(p.not_read.length).toBeGreaterThan(0);
    expect(uninstallPlanText(p).some((l) => l.startsWith("Not read in "))).toBe(true);
    expect(plan().complete).toBe(true);
  });

  // Many places the scan could not read are one line with their count, grouped by what was not read and where, so the
  // account is named once, not once a line.
  it("folds the places not read into one line with a count, naming each account once", () => {
    const inv = inventory();
    const regions = ["ap-south-1", "eu-west-1", "eu-west-2", "sa-east-1", "us-west-2"];
    const unread = [
      { source: "stack" as const, place: { account: "111111111111", region: "us-east-1" } },
      ...regions.map((region) => ({ source: "tag" as const, place: { account: "111111111111", region } })),
    ];
    const p = uninstallPlan({ inventory: { ...inv, unread }, defend: clear });
    const lines = uninstallPlanText(p).filter((l) => l.includes("cannot name what is there"));
    expect(lines).toEqual([
      "Not read in 6 places, so the plan cannot name what is there: stacks in account 111111111111, us-east-1; tagged resources in account 111111111111, 5 regions (ap-south-1, eu-west-1, eu-west-2, sa-east-1, us-west-2).",
    ]);
  });

  // The inventory's release field is the scanner package's own version, not the release the install adopted; the plan
  // names the install and the scan, not a second version.
  it("does not name the scanner's package version as the install's release", () => {
    const p = uninstallPlan({ inventory: { ...inventory(), release: "v0.1.0" }, defend: clear });
    expect(uninstallPlanText(p).join("\n")).not.toContain("v0.1.0");
  });

  it("prints environment text fenced, never as Warden's words", () => {
    const stray = "arn:aws:sns:us-east-1:111111111111:evil\u001b[31mred";
    const p = uninstallPlan({ inventory: inventory({ tagged: [{ arn: stray }] }), defend: clear });
    const text = uninstallPlanText(p).join("\n");
    expect(text).not.toContain("\u001b");
    expect(p.survivors.some((s) => s.reason === "undeclared" && s.quarantined)).toBe(true);
    expect(text).toMatch(/‹[^›]*evil[^›]*›/);
  });

  it("is a pure function of its input: the same inventory gives the same plan", () => {
    expect(JSON.stringify(plan())).toBe(JSON.stringify(plan()));
  });
});

describe("the tables match the templates", () => {
  type R = { Type: string; DeletionPolicy?: string; Properties?: Record<string, unknown> };
  const all: [string, string, R][] = [];
  for (const f of readdirSync(join(ROOT, "infra/cloudformation"))) {
    const m = /^wardensec-(.+)\.yaml$/.exec(f);
    if (m === null) continue;
    const body = templateBody(m[1] as string) as { Resources: Record<string, R> };
    for (const [id, r] of Object.entries(body.Resources)) all.push([m[1] as string, id, r]);
  }

  it("knows every deletion-protected resource", () => {
    const got = all.filter(([stack, id, r]) => {
      const p = r.Properties ?? {};
      if (stack === "base" && id === "UserPool") {
        // A02 enables protection after CREATE_COMPLETE. Uninstall sees the installed sign-in contract.
        expect(r).toMatchObject({
          Type: "AWS::Cognito::UserPool",
          DeletionPolicy: "RetainExceptOnCreate",
          Properties: { DeletionProtection: "INACTIVE" },
        });
        expect(administratorSignInConfiguration("console.example.test").pool.DeletionProtection).toBe("ACTIVE");
        return true;
      }
      if (p.DeletionProtection === "ACTIVE" || p.DeletionProtection === true) return true;
      const attrs = Array.isArray(p.LoadBalancerAttributes) ? p.LoadBalancerAttributes : [];
      return attrs.some(
        (a) =>
          (a as { Key?: string; Value?: string }).Key === "deletion_protection.enabled" &&
          JSON.stringify((a as { Value?: unknown }).Value).includes('"true"'),
      );
    });
    expect([...DELETION_PROTECTED].sort()).toEqual(got.map(([t, id]) => `${t}/${id}`).sort());
  });

  it("knows every bucket and repository its stack must find empty", () => {
    const got = all.filter(
      ([, , r]) =>
        (r.Type === "AWS::S3::Bucket" && !KEPT.has(String(r.DeletionPolicy))) ||
        (r.Type === "AWS::ECR::Repository" &&
          r.Properties?.EmptyOnDelete !== true &&
          !KEPT.has(String(r.DeletionPolicy))),
    );
    expect([...EMPTY_BEFORE_DELETE].sort()).toEqual(got.map(([t, id]) => `${t}/${id}`).sort());
  });

  it("places every template, and keeps the retire order for the hub stacks", () => {
    const templates = new Set(all.map(([t]) => t));
    expect(Object.keys(REMOVAL_ORDER).sort()).toEqual([...templates].sort());
    const hubOrder = RETIRE_STACK_ORDER.filter((n) => n !== "wardensec-member-defend").map(
      (n) => REMOVAL_ORDER[n.replace(/^wardensec-/, "") as keyof typeof REMOVAL_ORDER],
    );
    expect([...hubOrder].sort((a, b) => a - b)).toEqual(hubOrder);
    expect(Math.max(...Object.values(REMOVAL_ORDER))).toBe(REMOVAL_ORDER["release-foundation"]);
    expect(
      Math.max(
        ...Object.entries(REMOVAL_ORDER)
          .filter(([name]) => name !== "release-foundation")
          .map(([, order]) => order),
      ),
    ).toBe(REMOVAL_ORDER.base);
  });

  it("freezes cached template bodies deeply so callers cannot mutate shared fixture state", () => {
    const first = templateBody("base") as {
      Resources: Record<string, { Type: string; Properties?: Record<string, unknown> }>;
    };
    const second = templateBody("base") as typeof first;
    expect(second).toBe(first);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.Resources)).toBe(true);
    const [logicalId, resource] = Object.entries(first.Resources)[0] as [string, { Type: string }];
    expect(Object.isFrozen(resource)).toBe(true);
    expect(() => {
      resource.Type = "AWS::Mutated::Resource";
    }).toThrow(TypeError);
    expect(second.Resources[logicalId]?.Type).not.toBe("AWS::Mutated::Resource");
  });
});

describe("warden footprint --uninstall-plan", () => {
  it.each(["none", "tag"] as const)("renders the nine-stack scan with %s tagging gaps", (gap) => {
    const inv = eksRemovalScan(HUB, gap);
    const lines = uninstallPlanLines(inv, { defend: clear });
    expect(lines.filter((line) => line.includes("Delete stack wardensec-"))).toHaveLength(11);
    expect(lines.some((line) => line.startsWith("Refused:"))).toBe(gap === "tag");
    expect(lines.join("\n")).toContain("NothingToCreate");
    expect(lines.join("\n")).toContain("id withheld (a presigned address)");
  });

  it("names the signing profile and qualifies survivors on a partial scan", () => {
    const partial = partialEksRemoval();
    expect(partial.totals.stacks).toBe(11);
    // OAuth uses the administrator-created client. Member deployment belongs to the applier.
    // The administrator stack includes the named Console boundary while scope is still unknown, and on EKS the sign-in
    // stack's two pod roles and their boundaries. The applier's grants are two policies of its own stack since the
    // boundary split, the edge has its sign-in help listener rule, and the window fuse adds its policy, watcher,
    // and dedicated fuse-clock boundary, role, and function. The single-account base omits the two member
    // administration resources and includes the shared model lane boundary. The hub adds the ledger and endpoint deletion watchers. The sign-in stack owns the
    // install log key and auditor role, and the deploy stack includes its temporary Defend policy.
    // Two reader resources and two function logs, without the optional export key and its managed policy.
    // The decoy EventBridge rule belongs to the hub stack on both hostings.
    // The signer sign-out rule is present without the optional third signing network. The global stack has the two
    // watchers of the service roles and of their boundaries.
    expect(partial.rows).toHaveLength(345);
    expect(partial.rows.some(({ name }) => name === "SignerSignOutThirdRangeRule")).toBe(false);
    expect(partial.rows.some(({ name }) => name === "SbomKey" || name === "SbomReadPolicy")).toBe(false);
    expect(partial.rows.some(({ name }) => name === "SignedModelEndpoint")).toBe(false);
    expect(partial.rows.some(({ name }) => name === "GateMemberDefendPolicy")).toBe(false);
    for (const [stack, name, kind] of [
      ["wardensec-hub", "FirstNoticeBucket", "AWS::S3::Bucket"],
      ["wardensec-hub", "FirstNoticeBucketPolicy", "AWS::S3::BucketPolicy"],
      ["wardensec-hub", "HubTrailDecoys", "AWS::Events::Rule"],
      ["wardensec-hub", "LedgerProtectionRule", "AWS::Events::Rule"],
      ["wardensec-edge", "ConsoleSignInRestartRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["wardensec-edge", "SignInHelpRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["wardensec-edge", "SignerSignOutRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["wardensec-gate", "GateRegionalAuditPolicy", "AWS::IAM::ManagedPolicy"],
      ["wardensec-gate", "GateMeasurementAccess", "AWS::IAM::ManagedPolicy"],
      ["wardensec-base", "GateMeasurementPolicy", "AWS::IAM::ManagedPolicy"],
      ["wardensec-base", "GateMeasurementBoundary", "AWS::IAM::ManagedPolicy"],
      ["wardensec-base", "ModelLaneBoundary", "AWS::IAM::ManagedPolicy"],
      ["wardensec-base-sign-in", "LogsKey", "AWS::KMS::Key"],
      ["wardensec-base-sign-in", "AuditorRole", "AWS::IAM::Role"],
      ["wardensec-boundaries", "ConsoleBoundary", "AWS::IAM::ManagedPolicy"],
      ["wardensec-base", "GateMeasurementRole", "AWS::IAM::Role"],
      ["wardensec-applier", "ApplierGrants", "AWS::IAM::ManagedPolicy"],
      ["wardensec-applier", "ApplierReadGrants", "AWS::IAM::ManagedPolicy"],
      ["wardensec-applier", "ApplierReadRole", "AWS::IAM::Role"],
      ["wardensec-applier", "ApplierReadBoundary", "AWS::IAM::ManagedPolicy"],
      ["wardensec-applier", "ApplierLogGroup", "AWS::Logs::LogGroup"],
      ["wardensec-applier", "FuseClockLogGroup", "AWS::Logs::LogGroup"],
    ]) {
      expect(
        partial.rows.filter((r) => r.origin === `stack:${stack}` && r.name === name && r.kind === kind),
      ).toHaveLength(1);
    }
    const survivors = uninstallPlan({ inventory: partial, defend: clear }).survivors;
    // No image pull-through rule is installed, so no ECR pull-through service-linked role survives. The logs key waits
    // out its deletion window like the other keys.
    expect(survivors).toHaveLength(13);
    expect(survivors).toContainEqual(expect.objectContaining({ name: "LogsKey", kind: "AWS::KMS::Key" }));
    expect(survivors.map(({ name }) => name)).toEqual(
      expect.arrayContaining([
        "DeploymentArtifacts",
        "DeploymentArtifactCustody",
        "ApplierJournal",
        "ApplierJournalCustody",
      ]),
    );
    expect(survivors.some((s) => s.reason === "ecr_service_linked_role")).toBe(false);
    expect(survivors).toContainEqual(
      expect.objectContaining({ kind: "AWS::Signer::SigningProfile", reason: "canceled_signing_profile" }),
    );
    const lines = uninstallPlanLines(partial, { defend: clear });
    expect(lines.some((line) => line.includes("Delete stack wardensec-address"))).toBe(false);
    expect(lines.join("\n")).toContain("stack wardensec-address in account");
    expect(lines.join("\n")).toContain("Not read in 18 places");
    expect(lines.join("\n")).toContain("Defend holds nothing.");
    expect(lines.join("\n")).not.toContain("it must list only");
  });

  it("is wired into the CLI command: a dry run that refuses until the holds are read", () => {
    const inv = inventory();
    const lines = uninstallPlanLines(inv);
    expect(lines[0]).toMatch(/^Refused: Warden could not read what Defend is holding\./);
    expect(lines.some((l) => l.includes("wardensec-base"))).toBe(true);
    // The production command carries the plan; the inventory reader is the entry's.
    expect(FOOTPRINT_DEPS.uninstallPlan).toBe(uninstallPlanLines);
    for (const name of ["wd-AuthorityBucket", "wd-StateBucket"]) {
      const row = lines.find((line) => line.startsWith(`  ${name} (S3 bucket)`));
      expect(row).toContain("When uninstall removes the stack, it also removes the bucket policy.");
      expect(row).toContain("Object Lock still prevents deletion of each locked version until its retention ends.");
      expect(row).toContain("your account permissions decide who can list the bucket and read its contents");
      expect(
        row?.startsWith(`  ${name} (S3 bucket) in ${HUB.account}/${HUB.region}: ${SURVIVOR_SENTENCES.object_lock}`),
      ).toBe(true);
    }
    expect(lines.join("\n")).toContain("1 GiB for 10 years costs $2.76 in storage");
    expect(lines.join("\n")).toContain("the designated reader can retrieve the required versions");
    expect(parseInventory(JSON.parse(JSON.stringify(inv)))).not.toBeNull();
  });
});

describe("the console endpoint's part of the uninstall (warden edge remove)", () => {
  const shape = (steps: readonly PlanStep[]) => steps.map((s) => `${s.action} ${s.target}`);

  it("removes the console endpoint as the uninstall does: deletion protection off on both, the stack, then what it retains", () => {
    const steps = frontDoorSteps(inventory(), "edge");
    const full = plan().steps.filter((s) => s.phase === "stacks");
    const edge = full.findIndex((s) => s.action === "delete_stack" && s.target === "wardensec-edge");
    // The same steps, in the same order, as the whole uninstall's edge group.
    const group = full.filter((s) => s.target !== "EdgeLogBucket").slice(edge - 1, edge - 1 + steps.length);
    expect(shape(steps)).toEqual(shape(group));
    expect(shape(steps).slice(0, 2).sort()).toEqual(
      ["delete_stack wardensec-edge", "turn_off_deletion_protection Alb"].sort(),
    );
    expect(steps.findIndex((s) => s.action === "delete_stack")).toBe(1);
    expect(steps.slice(2).every((s) => s.action === "delete_retained" || s.action === "schedule_key_deletion")).toBe(
      true,
    );
    expect(steps.some((s) => s.target === "EdgeLogBucket")).toBe(false);
  });

  it("removes the address after it: wardensec-address, then the zone it retained", () => {
    const steps = frontDoorSteps(inventory(), "address");
    expect(shape(steps)).toEqual(["delete_stack wardensec-address"]);
  });

  it("numbers each scope from 1 and touches no other stack", () => {
    for (const scope of ["edge", "address"] as const) {
      const steps = frontDoorSteps(inventory(), scope);
      expect(steps.map((s) => s.n)).toEqual(steps.map((_, i) => i + 1));
      expect(steps.every((s) => s.phase === "stacks")).toBe(true);
      for (const s of steps.filter((x) => x.action === "delete_stack")) expect(s.target).toBe(`wardensec-${scope}`);
      expect(steps.some((s) => s.action === "empty_before_delete" || s.action === "delete_trail")).toBe(false);
    }
    expect(frontDoorSteps(inventory({ orgStack: true }), "edge").some((s) => s.target === "wardensec-org")).toBe(false);
  });

  it("gives every step to the administrator, never the retire functions, and says nothing of the management account", () => {
    // In the whole uninstall the retire functions delete the edge; here the administrator runs each step.
    const whole = plan().steps.find((s) => s.action === "delete_stack" && s.target === "wardensec-edge");
    expect(whole?.by).toBe("retire");
    for (const scope of ["edge", "address"] as const) {
      const steps = frontDoorSteps(inventory(), scope);
      expect(steps.length).toBeGreaterThan(0);
      expect(steps.every((s) => s.by === "administrator")).toBe(true);
      const text = steps.map(stepText).join("\n");
      expect(text).not.toContain("management account");
      expect(text).not.toContain("last act");
    }
  });
});

describe("the retained administrator fence policy", () => {
  it("leaves an inventoried member policy and its owning stack to the member administrator", () => {
    const inv = inventory();
    const base = inv.rows.find((row) => row.name === "FenceDenyPolicy");
    if (!base) throw new Error("missing fence fixture");
    const account = "111122223333";
    const stack = "wardensec-member-fence-admin";
    const member = {
      ...base,
      part: "member-fence-admin" as const,
      origin: `stack:${stack}` as const,
      place: { ...HUB, account },
      id: `arn:aws:iam::${account}:policy/${FENCE_POLICY_PATH}-${inv.install_id}`,
    };
    const result = plan({ inventory: { ...inv, rows: [...inv.rows, member] }, fence_attachments: [] });
    expect(result.steps.filter((s) => s.target === stack || s.id === member.id)).toEqual([]);
    expect(result.survivors).toContainEqual(expect.objectContaining({ id: member.id, reason: "keeper_decides" }));
  });

  it("lists each attached principal and keeps the policy, including when attachments cannot be read", () => {
    const inv = inventory();
    const withFence = {
      ...inv,
      rows: inv.rows.map((row) =>
        row.name === "FenceDenyPolicy"
          ? { ...row, id: `arn:aws:iam::${HUB.account}:policy/${FENCE_POLICY_PATH}-${inv.install_id}` }
          : row,
      ),
    };
    const names = ["role RecoveryFixture", "user WorkerFixture", "role RecoveryFixture (permissions boundary)"];
    const keep = plan({ inventory: withFence, fence_attachments: names });
    expect(keep.survivors).toContainEqual(
      expect.objectContaining({ name: `Wardensec-Defend-Fence-${inv.install_id}` }),
    );
    expect(uninstallPlanText(keep, withFence)).toEqual(
      expect.arrayContaining(
        names.map((name) =>
          expect.stringContaining(`${name} stays fenced by Wardensec-Defend-Fence-${inv.install_id}`),
        ),
      ),
    );
    const release = uninstallPlanText(keep, withFence).join("\n");
    expect(release).toContain("Role.PermissionsBoundary.PermissionsBoundaryArn");
    expect(release).toContain(
      `= 'arn:aws:iam::${HUB.account}:policy/${FENCE_POLICY_PATH}-${inv.install_id}' ] && aws iam delete-role-permissions-boundary`,
    );
    expect(keep.steps.some((step) => step.target === "FenceDenyPolicy")).toBe(false);
    expect(
      plan({ inventory: withFence, fence_attachments: null }).steps.some((step) => step.target === "FenceDenyPolicy"),
    ).toBe(false);
    const remove = plan({ inventory: withFence, fence_attachments: [] });
    const step = remove.steps.find((step) => step.target === "FenceDenyPolicy");
    expect(step).toMatchObject({ action: "delete_retained", by: "administrator" });
    expect(step?.n).toBeGreaterThan(remove.steps.find((step) => step.target === "wardensec-base")?.n ?? Infinity);
  });
});

it("assigns protected receipt versions to their sole owner before emptying the release store", () => {
  const p = plan();
  const lines = uninstallPlanText(p);
  const owner = lines.findIndex(
    (line) => line.includes("gate/create-receipts/") && line.includes("Wardensec-Gate-Retire"),
  );
  const empty = lines.findIndex((line) => line.includes("Empty ReleaseBucket"));
  expect(owner).toBeGreaterThanOrEqual(0);
  expect(empty).toBeGreaterThan(owner);
  expect(empty).toBeLessThan(lines.findIndex((line) => line.includes("Delete stack wardensec-release")));
  expect(lines[empty]).toContain("administrator");
  expect(JSON.stringify(templateBody("release"))).toContain("ProtectOriginalCreateVersions");
});

it("groups multiple held items by act without losing distinct effects", () => {
  const act12 = "d3f012345678";
  const acts = ["aws.iam.role.quarantine", "aws.iam.role.quarantine", "aws.iam.user.quarantine"].map((action) => ({
    act12,
    action,
  }));
  const lines = uninstallPlanText(plan({ defend: { on: true, live_items: 3, acts } }));
  expect(lines.filter((line) => line.includes(`Defend is holding ${act12}`))).toHaveLength(1);
  expect(lines.filter((line) => line.includes(`warden defend undo --print ${act12}`))).toHaveLength(1);
  expect(lines.join("\n").match(/Contain role/g)).toHaveLength(1);
  expect(lines.join("\n")).toContain("Contain user");
});
it("binds the receipt cleanup to its owner and the approved release drain", () => {
  const p = plan();
  const confirm = p.steps.find((s) => s.action === "confirm_decommission");
  const drain = p.steps.find((s) => s.action === "empty_before_delete" && s.target === "ReleaseBucket");
  expect(drain?.by).toBe("administrator");
  expect(p.receipt_cleanup).toEqual({
    action: "drain_create_receipts",
    by: "retire",
    role: "Wardensec-Gate-Retire",
    prefix: "gate/create-receipts/",
    after_confirmation: confirm?.n,
    before_drain: drain?.n,
  });
});

it.each([true, false])("gives a ledger key decision after removing the ledger log group (ECS %s)", (ecs) => {
  const lines = uninstallPlanText(plan({ inventory: inventory({ ecs }) }));
  expect(lines.some((line) => line.includes("Delete LedgerLogGroup"))).toBe(true);
  for (const key of ["wd-LedgerKey ", "wd-LedgerKeyAlias "]) {
    const line = lines.find((line) => line.trimStart().startsWith(key));
    expect(line).toMatch(/protected the ledger log group.*schedule.*deletion.*Object Lock.*S3 encryption/);
  }
});

it("says before approval to keep the controllers a Kubernetes removal waits on, not on ECS or a resumed removal", () => {
  const card = (inv: InstallInventory) => uninstallPlanText(plan({ inventory: inv }), inv);
  const eks = card(inventory());
  const at = eks.indexOf(`${KEEP_CONTROLLERS}.`);
  expect(at).toBeGreaterThan(0);
  expect(at).toBeLessThan(eks.findIndex((line) => line.startsWith("1. ")));
  expect(card(inventory({ ecs: true })).join("\n")).not.toContain(KEEP_CONTROLLERS);
  // The resumes after the hub's deletion print the saved plan alone, when nothing in the cluster waits any more.
  expect(uninstallPlanText(plan()).join("\n")).not.toContain(KEEP_CONTROLLERS);
});

describe("the kept namespace's last lines", () => {
  const lines = (others: string[]) => {
    const namespace = { present: true, total: 2 + others.length, warden: 2, role: true, binding: true, others };
    return progressWords({ steps: [], state: "done", proof: null, namespace } as unknown as Progress);
  };
  // Kubernetes puts these two in every namespace, so a finished removal always reads them.
  const own = ["configmaps/kube-root-ca.crt", "serviceaccounts/default"];

  it("say to keep the controllers only while an object they clear is in it, before the command that deletes it", () => {
    expect(lines(own)).not.toContain(KEEP_CONTROLLERS_FOR_NAMESPACE);
    for (const held of [
      "externalsecrets/a",
      "ingresses/a",
      "networkpolicies/a",
      "secretstores/a",
      "services/a",
      "targetgroupbindings/a",
    ])
      expect(lines([...own, held].sort()).slice(-2)).toEqual([KEEP_CONTROLLERS_FOR_NAMESPACE, namespaceCleanup]);
  });
});
