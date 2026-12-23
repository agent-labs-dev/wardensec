import { expect, it } from "vitest";
import { planWordsMismatch } from "../../defend/plan-words.js";
import { actionOf, ECS_ISOLATE, taskNetwork } from "../actions/table.js";
import { identityProtected } from "../judge/protect.js";
import { observationKey } from "../judge/response-plan.js";
import { readTarget } from "../parse.js";
import { readResponsePlan } from "../plan/records.js";
import { arn, draft, fixture, forward, id, net, prefix, target } from "../testing/__fixtures__/ecs-network.js";
import { actor, caseOf } from "../testing/case-input.js";
import { build, observation } from "../testing/response-plan.js";
import { readTaskNetwork } from "./ecs.js";

it("follows sparse interface and rule pages before isolation and restoration", async () => {
  const { api, hand, fake, writes } = fixture();
  const interfaces = api.describeNetworkInterfaces;
  const rules = api.describeSecurityGroupRules;
  api.describeNetworkInterfaces = async (query, token) => {
    const page = await interfaces(query, token);
    if (query.ids) return page;
    if (token === null) return { items: [], next: "eni" };
    if (token === "eni") return { ...page, next: "end" };
    expect(token).toBe("end");
    return { items: [], next: null };
  };
  api.describeSecurityGroupRules = async (group, token) => {
    const page = await rules(group, token);
    if (token === null) return { items: page.items.slice(0, 1), next: "gap" };
    if (token === "gap") return { items: [], next: "egress" };
    expect(token).toBe("egress");
    return { items: page.items.slice(1), next: null };
  };
  expect(await readTaskNetwork(api, target)).toEqual({ network: net, isolated: false, full: false });
  const filtered = fake.requests.map((_, i) => fake.form(i)).filter((q) => q.get("Filter.1.Name") === "group-id");
  expect(filtered.map((q) => q.get("NextToken"))).toEqual([null, "eni", "end", null, "gap", "egress"]);
  for (const q of filtered) {
    expect(q.get("Filter.1.Value.1")).toBe(net.GroupId);
    expect(q.get("MaxResults")).toBe("100");
  }
  expect((await hand.call("", forward)).outcome).toBe("ok");
  expect(await hand.observe("", forward)).toBe("effect");
  expect(await readTaskNetwork(api, target)).toEqual({ network: net, isolated: true, full: true });
  expect((await hand.call("", { ...hand.inverse("", forward) })).outcome).toBe("ok");
  expect(await readTaskNetwork(api, target)).toEqual({ network: net, isolated: false, full: false });
  expect(writes).toHaveLength(2);
});

it.each(["interfaces", "rules"])("refuses excess, looping or incomplete %s before writing", async (which) => {
  for (const fault of ["extra", "loop", "endless", "unavailable"]) {
    const { api, hand, writes } = fixture();
    let calls = 0;
    function partial<T>(items: readonly T[], token: string | null) {
      calls++;
      if (token === null) return { items, next: "more" };
      if (fault === "unavailable") throw new Error("late page unavailable");
      if (fault === "extra") return { items: items.slice(0, 1), next: null };
      return { items: [], next: fault === "loop" ? "more" : String(calls) };
    }
    if (which === "interfaces") {
      const read = api.describeNetworkInterfaces;
      api.describeNetworkInterfaces = async (q, token) => {
        const page = await read(q, token);
        return q.ids ? page : partial(page.items, token);
      };
    } else {
      const read = api.describeSecurityGroupRules;
      api.describeSecurityGroupRules = async (group, token) => partial((await read(group, token)).items, token);
    }
    const result = hand.call("", forward);
    if (fault === "unavailable") await expect(result).rejects.toThrow("late page unavailable");
    else expect((await result).outcome, fault).toBe("TaskNetworkUnproven");
    expect(calls, fault).toBe(fault === "endless" ? 10 : 2);
    expect(writes).toHaveLength(0);
  }
});

it("holds the exact observed ECS task and signs its rule identities and inverse", async () => {
  const { api } = fixture();
  const { network } = await readTaskNetwork(api, target);
  const c = caseOf([actor("task", "workload", { kind: "ecs.task", target })]);
  const obs = observation(target);
  const observations = new Map([
    [
      observationKey(ECS_ISOLATE, target),
      {
        ...obs,
        observed: { ...obs.observed, prior: network, partial: true, caveats: actionOf(ECS_ISOLATE)?.caveats ?? [] },
      },
    ],
  ]);
  const plan = build(c, { observations });
  expect(plan.steps[0]).toMatchObject({
    act: ECS_ISOLATE,
    tranche: "held",
    class: "critical",
    time_box_s: 900,
    binding: {
      target_identity: arn,
      inverse_rule: "restore_recorded_task_rules",
      forward: [{ op: draft.op, params: net }],
    },
  });
  expect(readResponsePlan(plan).ok).toBe(true);
  const readWith = (change: { time_box_s?: number; tranche?: "now" }) =>
    readResponsePlan({ ...plan, steps: plan.steps.map((step) => ({ ...step, ...change })) });
  expect(readWith({ time_box_s: 3600 }).ok).toBe(true);
  // The task step must reject these itself, before the generic critical-step tranche check.
  for (const change of [{ time_box_s: 3601 }, { tranche: "now" }] as const)
    expect(readWith(change)).toMatchObject({ ok: false, reason: "schema", path: "plan.steps[0]" });
  expect(readResponsePlan({ ...plan, steps: plan.steps.map((step) => ({ ...step, effective: "complete" })) }).ok).toBe(
    false,
  );
  expect(planWordsMismatch(plan)).toBeNull();
  for (const k of Object.keys(net)) {
    const changed = structuredClone(plan);
    const first = changed.steps[0]?.binding.forward[0] as { params: Record<string, unknown> };
    first.params[k] = "bad";
    expect(readResponsePlan(changed).ok, k).toBe(false);
  }
  expect(taskNetwork({ ...net, other: "extra" })).toBeNull();
});
it.each(["ingress", "egress"])(
  "can restore a remaining %s rule without crediting a partial isolation",
  async (side) => {
    const { hand, api, state, writes } = fixture();
    state.cidr = side === "ingress" ? `${net.Address}/32` : "0.0.0.0/0";
    state.egressCidr = side === "egress" ? `${net.Address}/32` : "0.0.0.0/0";
    expect(await readTaskNetwork(api, target)).toMatchObject({ isolated: true, full: false });
    expect(await hand.observe("", forward)).toBe("effect");
    expect(await hand.readBack("", [forward])).toBe(false);
    await expect(hand.prior("", draft)).rejects.toThrow("TaskNetworkChanged");
    expect((await hand.call("", forward)).outcome).toBe("TaskNetworkChanged");
    const undo = { ...hand.inverse("", forward) };
    expect((await hand.call("", undo)).outcome).toBe("ok");
    expect(await hand.readBack("", [undo])).toBe(true);
    expect(await hand.observe("", forward)).toBe("none");
    expect(writes).toHaveLength(1);
    state.egressCidr = "192.0.2.0/24";
    expect((await hand.call("", undo)).outcome).toBe("TaskNetworkUnproven");
    expect(writes).toHaveLength(1);
  },
);

it("isolates in place, reads both rules back, then restores the exact prior once", async () => {
  const { hand, state, writes, fake } = fixture();
  const prior = await hand.prior("", draft);
  expect(prior).toEqual(net);
  expect(fake.json(0)).toEqual({ cluster: "web", tasks: [arn], include: ["TAGS"] });
  expect((await hand.call("", forward)).outcome).toBe("ok");
  expect(state.cidr).toBe(net.Address + "/32");
  expect(await hand.readBack("", [forward])).toBe(true);
  expect(await hand.observe("", forward)).toBe("effect");
  const undo = hand.inverse("", forward);
  expect(undo?.op).toBe("restore_task_rules");
  expect((await hand.call("", { ...undo })).outcome).toBe("ok");
  expect(await hand.observe("", forward)).toBe("none");
  expect((await hand.call("", { ...undo })).outcome).toBe("already");
  expect(await hand.prior("", draft)).toEqual(prior);
  expect(writes).toHaveLength(2);
  for (const [i, write] of writes.entries()) {
    expect(write.get("GroupId")).toBe(net.GroupId);
    for (const [j, rule] of [net.IngressId, net.EgressId].entries()) {
      const key = "SecurityGroupRule." + (j + 1);
      expect(write.get(key + ".SecurityGroupRuleId")).toBe(rule);
      expect(write.get(key + ".SecurityGroupRule.CidrIpv4")).toBe(i ? "0.0.0.0/0" : net.Address + "/32");
    }
  }
});
it("refuses Warden, shared groups, incomplete ownership and protected resources on both paths", async () => {
  for (const change of [
    { fenced: true },
    { shared: true },
    { next: true },
    { group: "service:wardensec-console" },
    { ruleMarker: "" },
    { protected: net.GroupId },
    { protected: net.InterfaceId },
    { port: 444 },
  ]) {
    const { hand, state, writes } = fixture();
    Object.assign(state, change);
    expect((await hand.call("", forward)).outcome, JSON.stringify(change)).not.toBe("ok");
    state.cidr = net.Address + "/32";
    expect((await hand.call("", { ...hand.inverse("", forward) })).outcome).not.toBe("ok");
    expect(writes).toHaveLength(0);
  }
  for (const pin of [arn, id, prefix + ":cluster/web"]) expect(identityProtected(target, new Set([pin]))).toBe(true);
  const invalid: Record<string, string | boolean>[] = [
    { arn: arn.replace("/web/", "/Wardensec-prod/") },
    { region: "us-east-1" },
    { arn: arn + "x" },
    { extra: true },
  ];
  for (const over of invalid) expect(() => readTarget({ ...target, ...over })).toThrow();
});
it.each([
  ["service task", { group: "service:web" }],
  // Keep the suffix identical to the task definition so only the family prefix distinguishes this group.
  ["custom task group", { group: "custom:web" }],
  ["restricted CIDR", { cidr: "203.0.113.0/24" }],
  ["TCP-only egress", { restrictedEgress: true }],
  ["stopped task", { lastStatus: "STOPPED" }],
  ["pending stop", { desiredStatus: "STOPPED" }],
  ["described ingress", { description: "Keep this rule" }],
  ["tagged default group", { groupName: "default" }],
] as const)("refuses a %s without writing on isolate or restore", async (_, change) => {
  for (const restore of [false, true]) {
    const { hand, state, writes } = fixture();
    if (restore) state.cidr = net.Address + "/32";
    Object.assign(state, change);
    const call = restore ? { ...hand.inverse("", forward) } : forward;
    expect((await hand.call("", call)).outcome).toBe(
      "lastStatus" in change ? "TargetIdentityMissing" : "TaskNetworkUnproven",
    );
    expect(writes).toHaveLength(0);
  }
});
it("never confirms stale reads and refuses changed or missing prior", async () => {
  const { hand, state, writes } = fixture();
  state.prevent = true;
  expect((await hand.call("", draft)).outcome).toBe("TaskPriorChanged");
  expect(() => hand.inverse("", { ...forward, recorded_prior: { ...net, ToPort: 444 } })).toThrow();
  await hand.call("", forward);
  expect(await hand.readBack("", [forward])).toBe(false);
  state.cidr = net.Address + "/32";
  await expect(hand.call("", { ...hand.inverse("", forward) })).rejects.toThrow(/unconfirmed/);
  expect(writes).toHaveLength(2);
});
it.each([1, 2, 3, 4, 5, 6])("a refusal on call %i cannot count as containment", async (fail) => {
  const { hand, state, writes } = fixture();
  state.fail = fail;
  const result = await hand.call("", forward).catch(() => null);
  expect(result?.outcome).not.toBe("ok");
  expect(writes).toHaveLength(0);
});
