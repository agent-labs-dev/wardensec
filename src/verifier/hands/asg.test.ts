import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { autoScalingClient } from "../../awslite/svc/autoscaling.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import { ACT12_MARK } from "../judge/plan.js";
import { executeAccepted } from "../reconcile.js";
import { actLedger } from "../testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { ASG_OPS, type AsgApi, asgHand, isolationCaveats } from "./asg.js";
import { routeHands } from "./common.js";
import { EC2_OPS, type Ec2Api, ec2Hand, ISOLATED_KEY, ISOLATION_KEY } from "./ec2.js";

// Part 2 of instance isolation: Auto Scaling standby (decrement above the minimum, a replacement at it), its revert
// only for an instance Warden put in Standby, the reclaim caveats, and the whole isolation reverted to exactly the
// state it recorded.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const VPC = "vpc-0123abcd4567ef890";
const ACT = "0123456789ab".padEnd(64, "c");
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const ACTOR: Caller = { name: "act", principal: SESSION.role_arn as string };

/** The isolation item of the instance a call names (EC2's and Auto Scaling's reads are not scoped to it). */
const itemOf = (arn: string, act_hash = ACT): Binding => ({
  act_hash,
  action: "aws.ec2.instance.isolate",
  target: {
    cloud: "aws",
    account: ACCOUNT,
    region: arn.split(":")[3] as string,
    type: "ec2.instance",
    arn,
    instance_id: arn.slice(arn.lastIndexOf("/") + 1),
  },
  actRole: ACTOR.principal,
});
// The writes whose literal policy does not bind the plan's step shape (hands/ec2.test.ts), and the standby writes,
// whose policy names the instance where AWS authorises the group: carried as their own finding.
const UNBOUND = ["prepare_isolation_group", "isolate_enis", "restore_eni_groups", "enter_standby", "exit_standby"];

// Every hand call runs under the session policy the verifier would assume it with (testing/session-gate.ts).
function world() {
  const gate = sessionGate();
  const fake = new FakeAws({ account: ACCOUNT, authorise: gate.authorise });
  // The act the step sessions are bound under: a ledger test binds them to its own body's hash.
  let act = ACT;
  const as = (c: Caller) => ({ region: fake.region, credentials: fake.credentialsFor(c), transport: fake.transport });
  const opts = as(ACTOR);
  const observe = as(observeCaller(itemOf(`arn:aws:ec2:${fake.region}:${ACCOUNT}:instance/i-0123456789abcdef0`)));
  const asg: AsgApi = autoScalingClient(observe);
  const ec2: Ec2Api = ec2Client(observe);
  const asgWriter = (c: Obj): AsgApi =>
    autoScalingClient(UNBOUND.includes(String(c.op)) ? opts : as(stepCaller(itemOf(String(c.resource_arn), act), c)));
  const ec2Writer = (c: Obj): Ec2Api =>
    ec2Client(UNBOUND.includes(String(c.op)) ? opts : as(stepCaller(itemOf(String(c.resource_arn), act), c)));
  const hand = asgHand({ reader: asg, writer: asgWriter, now: () => 0, sleep: () => Promise.resolve() });
  const web = fake.addSecurityGroup(VPC, "web");
  const box = () => fake.addInstance({ vpcId: VPC, subnetId: "subnet-0123abcd4567ef890", interfaces: [[web.id]] });
  const arnOf = (id: string) => `arn:aws:ec2:${fake.region}:${ACCOUNT}:instance/${id}`;
  const standby = (id: string): Obj => ({
    item: 0,
    step: 4,
    op: "enter_standby",
    account: ACCOUNT,
    region: fake.region,
    resource_arn: arnOf(id),
    params: {},
    session: SESSION,
  });
  const bindTo = (h: string) => {
    act = h;
  };
  return { fake, asg, ec2, asgWriter, ec2Writer, bindTo, hand, web, box, arnOf, standby, refused: gate.refused };
}

describe("Auto Scaling standby", () => {
  it("covers exactly the standby ops, and the awslite client satisfies its port", () => {
    expect([...ASG_OPS].sort()).toEqual(["enter_standby", "exit_standby"]);
  });

  it("above the minimum: decrements, records the prior, is `already` again, and exits back to the same size", async () => {
    const { fake, hand, box, standby } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 1, max: 4, instances: [i.id, "i-0aaaaaaaaaaaaaaaa"] });
    const fwd = standby(i.id);
    const prior = await hand.prior(ACT, fwd as never);
    expect(prior).toEqual({ AutoScalingGroupName: "web", LifecycleState: "InService" });
    const withPrior = { ...fwd, recorded_prior: prior as Json };
    expect(await hand.observe(ACT, withPrior)).toBe("none");
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "ok" });
    expect([g.instances.get(i.id), g.desired, g.replacementsLaunched]).toEqual(["Standby", 1, 0]);
    expect(await hand.call(ACT, withPrior)).toEqual({ outcome: "already" });
    expect(await hand.readBack(ACT, [withPrior])).toBe(true);
    const exit = hand.inverse(ACT, withPrior);
    expect(exit).toMatchObject({ op: "exit_standby", step: 4, recorded_prior: prior });
    expect(await hand.call(ACT, { ...exit, session: SESSION } as Obj)).toEqual({ outcome: "ok" });
    expect([g.instances.get(i.id), g.desired]).toEqual(["InService", 2]);
    expect(await hand.call(ACT, { ...exit, session: SESSION } as Obj)).toEqual({ outcome: "already" });
  });

  it("at the minimum: keeps the desired capacity, the group launches a replacement, and is one larger after", async () => {
    const { fake, hand, box, standby } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 1, max: 3, instances: [i.id] });
    const fwd = { ...standby(i.id), recorded_prior: { AutoScalingGroupName: "web", LifecycleState: "InService" } };
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "ok" });
    expect([g.desired, g.replacementsLaunched]).toEqual([1, 1]);
    expect(await hand.call(ACT, { ...hand.inverse(ACT, fwd), session: SESSION } as Obj)).toEqual({ outcome: "ok" });
    expect([g.instances.get(i.id), g.desired]).toEqual(["InService", 2]);
  });

  it("outside a group it is `already`, and it never takes out of Standby an instance it did not put there", async () => {
    const { fake, hand, box, standby } = world();
    const loose = box();
    const fwd = standby(loose.id);
    expect(await hand.prior(ACT, fwd as never)).toEqual({ AutoScalingGroupName: null, LifecycleState: null });
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "already" });
    expect(await hand.observe(ACT, fwd)).toBe("effect");

    const parked = box();
    const g = fake.addAsg("web", { min: 0, max: 3, instances: [parked.id] });
    g.instances.set(parked.id, "Standby");
    const exit = { ...standby(parked.id), op: "exit_standby" };
    expect(
      await hand.call(ACT, { ...exit, recorded_prior: { AutoScalingGroupName: "web", LifecycleState: "Standby" } }),
    ).toEqual({ outcome: "already" });
    expect(await hand.call(ACT, exit)).toEqual({ outcome: "NoRecordedPrior" });
    expect(
      await hand.call(ACT, { ...exit, recorded_prior: { AutoScalingGroupName: "other", LifecycleState: "InService" } }),
    ).toEqual({ outcome: "already" });
    expect(g.instances.get(parked.id)).toBe("Standby");
    expect(fake.calls.some((c) => /Standby$/.test(c.operation))).toBe(false);
  });

  it("an answer AWS gave is the outcome", async () => {
    const { fake, hand, box, standby } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 1, max: 1, instances: [i.id] });
    g.instances.set(i.id, "Standby");
    const exit = {
      ...standby(i.id),
      op: "exit_standby",
      recorded_prior: { AutoScalingGroupName: "web", LifecycleState: "InService" },
    };
    expect(await hand.call(ACT, exit)).toEqual({ outcome: "ValidationError" });
    expect(await hand.call(ACT, { ...exit, resource_arn: "arn:aws:ec2:x" })).toEqual({ outcome: "BadResource" });
  });
});

describe("reclaim caveats", () => {
  const row = DEFEND_ACTIONS.find((a) => a.id === "aws.ec2.instance.isolate");
  const tags = (...keys: string[]) => keys.map((key) => ({ key, value: "x" }));

  it("a plain instance above its group's minimum carries none and admits standing orders", () => {
    expect(isolationCaveats({ asg: { min: 1, desired: 3 }, node_group: null, instance_tags: tags("Name") })).toEqual({
      caveats: [],
      cluster_node: false,
      node_may_be_reclaimed: false,
      standing_allowed: true,
    });
  });

  it("at the minimum a replacement is launched", () => {
    expect(isolationCaveats({ asg: { min: 2, desired: 2 }, node_group: null, instance_tags: [] }).caveats).toEqual([
      "asg_replacement_launched",
    ]);
  });

  it("node auto repair or a provisioner's ownership tag may reclaim it: raised, and no standing order", () => {
    for (const f of [
      { asg: null, node_group: { auto_repair: true }, instance_tags: [] },
      { asg: null, node_group: null, instance_tags: tags("karpenter.sh/nodepool", "kubernetes.io/cluster/prod") },
    ]) {
      const r = isolationCaveats(f);
      expect(r).toMatchObject({ node_may_be_reclaimed: true, cluster_node: true, standing_allowed: false });
      expect(r.caveats).toEqual(["node_may_be_reclaimed", "pods_will_be_rescheduled"]);
    }
    const repairOff = isolationCaveats({ asg: null, node_group: { auto_repair: false }, instance_tags: [] });
    expect(repairOff).toMatchObject({ node_may_be_reclaimed: false, cluster_node: true, standing_allowed: true });
    expect(repairOff.caveats).toEqual(["pods_will_be_rescheduled"]);
  });

  it("names only caveats the action's row admits, in the row's order", () => {
    const all = isolationCaveats({
      asg: { min: 1, desired: 1 },
      node_group: { auto_repair: true },
      instance_tags: [],
    }).caveats;
    expect(all).toEqual((row?.caveats ?? []).filter((c) => all.includes(c)));
  });
});

describe("the whole isolation, through the ledger, and its revert", () => {
  it("isolates in order, reads back, and the inverses newest first restore exactly what was recorded", async () => {
    const { fake, ec2, asg, asgWriter, ec2Writer, bindTo, web, box, arnOf } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 1, max: 4, instances: [i.id, "i-0aaaaaaaaaaaaaaaa"] });
    const before = {
      groups: fake.enis.get(i.enis[0] as string)?.groups,
      metadata: { ...i.metadata },
      asg: [g.instances.get(i.id), g.desired],
    };
    const arn = arnOf(i.id);
    const forward = (
      [
        ["prepare_isolation_group", { VpcId: VPC }],
        ["tag_instance", { Key: ISOLATED_KEY, Value: ACT12_MARK }],
        ["isolate_enis", { Isolation: `${ISOLATION_KEY}=${VPC}`, MaxEnis: 16 }],
        ["disable_metadata", { HttpEndpoint: "disabled" }],
        ["enter_standby", {}],
      ] as const
    ).map(([op, params], n) => ({ i: n, op, account: ACCOUNT, region: fake.region, resource_arn: arn, params }));
    const L = await actLedger(
      forward as unknown as Obj[],
      (clock) =>
        routeHands([
          [EC2_OPS, ec2Hand({ reader: ec2, writer: ec2Writer, ...clock })],
          [ASG_OPS, asgHand({ reader: asg, writer: asgWriter, ...clock })],
        ]),
      { inverse_rule: "restore_recorded_groups", session: SESSION },
    );
    bindTo(L.act_hash);
    const ctx = { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true };
    await executeAccepted(ctx, L.accepted);
    expect(L.kinds().slice(-3)).toEqual([
      "intent:enter_standby",
      "applied:enter_standby",
      "read_back_ok:enter_standby",
    ]);
    const iso = [...fake.groups.values()].find((x) => x.tags.get(ISOLATION_KEY) === VPC)?.id;
    expect([fake.enis.get(i.enis[0] as string)?.groups, i.metadata.httpEndpoint, g.instances.get(i.id)]).toEqual([
      [iso],
      "disabled",
      "Standby",
    ]);

    // The revert: every forward intent's inverse, newest step first, from the prior its first intent recorded.
    const intents = L.entries().filter((e) => e.kind === "intent");
    expect(intents.map((e) => (e.call as Obj).recorded_prior ?? null)).toEqual([
      null,
      null,
      { IsolationGroupId: iso, Enis: [{ NetworkInterfaceId: i.enis[0], Groups: [web.id] }] },
      { HttpEndpoint: "enabled" },
      { AutoScalingGroupName: "web", LifecycleState: "InService" },
    ]);
    const inverses = intents
      .reverse()
      .map((e) => L.hands.inverse(L.act_hash, e.call as Obj))
      .filter((d) => d !== null);
    expect(inverses.map((d) => d.op)).toEqual([
      "exit_standby",
      "restore_metadata",
      "restore_eni_groups",
      "untag_instance",
    ]);
    for (const d of inverses) {
      expect(await L.hands.call(L.act_hash, { ...d, session: SESSION } as Obj), d.op).toEqual({ outcome: "ok" });
    }
    expect({
      groups: fake.enis.get(i.enis[0] as string)?.groups,
      metadata: { ...i.metadata },
      asg: [g.instances.get(i.id), g.desired],
    }).toEqual(before);
    expect([i.tags.has(ISOLATED_KEY), fake.enis.get(i.enis[0] as string)?.tags.size]).toEqual([false, 0]);
    expect(iso).toBeDefined();
    expect(fake.groups.has(iso as string)).toBe(true);
  });

  it("exhausts paginated membership reads and verifies the full Auto Scaling group ARN on execution and readback", async () => {
    const { fake, asg, asgWriter, box } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 1, max: 4, instances: [i.id, "i-0aaaaaaaaaaaaaaaa"] });
    let pages = true;
    const pagedReader: AsgApi = {
      ...asg,
      describeAutoScalingInstances: (ids, token) =>
        pages && token === null
          ? Promise.resolve({ items: [], next: "page-2" })
          : asg.describeAutoScalingInstances(ids, null),
    };
    let now = 0;
    const hand = asgHand({
      reader: pagedReader,
      writer: asgWriter,
      instanceId: i.id,
      now: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
    });
    const bound: Obj = {
      item: 0,
      step: 4,
      op: "enter_standby",
      account: ACCOUNT,
      region: fake.region,
      resource_arn: g.arn,
      params: {},
      session: SESSION,
    };
    const prior = await hand.prior(ACT, bound as never);
    expect(prior).toEqual({ AutoScalingGroupName: "web", LifecycleState: "InService", InstanceId: i.id });
    const fwd = { ...bound, recorded_prior: prior as Json };
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "ok" });
    expect(await hand.readBack(ACT, [fwd])).toBe(true);

    // A same-name replacement group with a different ARN fails closed on both execution and readback.
    const replaced = {
      ...bound,
      resource_arn: g.arn.replace(/:autoScalingGroup:[^:]+:/, ":autoScalingGroup:deadbeef:"),
    };
    expect(await hand.call(ACT, { ...replaced, recorded_prior: prior as Json })).toEqual({ outcome: "AsgMismatch" });
    expect(await hand.readBack(ACT, [{ ...replaced, recorded_prior: prior as Json }])).toBe(false);
    const exitReplaced = {
      ...hand.inverse(ACT, { ...replaced, recorded_prior: prior as Json }),
      session: SESSION,
    } as Obj;
    expect(await hand.call(ACT, exitReplaced)).toEqual({ outcome: "AsgMismatch" });

    // A host detached from all Auto Scaling groups satisfies standby, while membership in another group fails closed.
    pages = false;
    g.instances.delete(i.id);
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "already" });
    expect(await hand.readBack(ACT, [fwd])).toBe(true);
    fake.addAsg("other-asg", { min: 1, max: 4, instances: [i.id] });
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "AsgMismatch" });
    expect(await hand.readBack(ACT, [fwd])).toBe(false);
  });
});
