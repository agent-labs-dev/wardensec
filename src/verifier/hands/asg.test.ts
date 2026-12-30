import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { autoScalingClient } from "../../awslite/svc/autoscaling.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import { ACT12_MARK } from "../judge/plan.js";
import { executeAccepted, type Hands, reconcile } from "../reconcile.js";
import { revertDue } from "../revert.js";
import { ACT_START, actLedger } from "../testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws, type HttpResponse } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { ASG_OPS, type AsgApi, asgHand, isolationCaveats } from "./asg.js";
import { READ_BACK_MS, routeHands } from "./common.js";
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
  const hand = asgHand({
    host: async () => "ready",
    reader: asg,
    writer: asgWriter,
    now: () => 0,
    sleep: () => Promise.resolve(),
  });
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

  it("an instance still entering Standby is in place forward, and not yet undone back", async () => {
    const { fake, hand, box, standby } = world();
    const i = box();
    const g = fake.addAsg("web", { min: 0, max: 3, instances: [i.id] });
    const fwd = { ...standby(i.id), recorded_prior: { AutoScalingGroupName: "web", LifecycleState: "InService" } };
    g.instances.set(i.id, "EnteringStandby");
    expect(await hand.observe(ACT, fwd)).toBe("effect");
    expect(await hand.readBack(ACT, [fwd])).toBe(true);
    expect(await hand.call(ACT, fwd)).toEqual({ outcome: "already" });
    const exit = { ...hand.inverse(ACT, fwd), session: SESSION } as Obj;
    expect(await hand.call(ACT, exit)).toEqual({ outcome: "StandbyPending" });
    // One someone else was already moving out is not Warden's to bring back.
    const theirs = { AutoScalingGroupName: "web", LifecycleState: "EnteringStandby" };
    expect(await hand.call(ACT, { ...exit, recorded_prior: theirs })).toEqual({ outcome: "already" });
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
    expect(await hand.call(ACT, exit)).toEqual({ outcome: "AsgAtMaxSize" });
    expect(fake.calls.some((c) => c.operation === "ExitStandby")).toBe(false);
    // The group filled after it was read: AWS's own refusal is the outcome.
    g.max = 2;
    fake.intercept = (call, run) => {
      if (call.operation === "ExitStandby") g.max = 1;
      return run();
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
  const EXPIRY = ACT_START + 3_600_000;
  // Newest first, but the host leaves standby after its network and metadata, and its hold tag comes off last.
  const SERVICE_LAST = [
    "revert_intent:restore_metadata",
    "revert_intent:restore_eni_groups",
    "revert_intent:exit_standby",
    "revert_intent:untag_instance",
  ];

  /** One instance in a group of the given bounds, and its isolation accepted but not yet run. */
  async function isolation(o: { min: number; max: number; others?: string[]; lost?: boolean }) {
    const { fake, ec2, asg, asgWriter, ec2Writer, bindTo, web, box, arnOf } = world();
    const i = box();
    const g = fake.addAsg("web", { min: o.min, max: o.max, instances: [i.id, ...(o.others ?? [])] });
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
    let hostOf: Hands["host"];
    const L = await actLedger(
      forward as unknown as Obj[],
      (clock) => {
        const network = ec2Hand({ install: "prod", reader: ec2, writer: ec2Writer, ...clock });
        const host = async (h: string, n: number) => (await hostOf?.(h, n)) ?? null;
        const routes = routeHands([
          [EC2_OPS, network],
          [ASG_OPS, asgHand({ host, reader: asg, writer: asgWriter, ...clock })],
        ]);
        return { ...routes, host: network.host };
      },
      { inverse_rule: "restore_recorded_groups", session: SESSION },
    );
    hostOf = L.hands.host;
    bindTo(L.act_hash);
    // `lost`: the standby call lands, its answer never comes and the trail does not show it.
    const lost: Partial<Hands> = {
      call: async (h, c) => {
        const answer = await L.hands.call(h, c);
        if (c.op === "enter_standby") throw new Error("the answer was lost");
        return answer;
      },
      trail: () => Promise.resolve("not_seen"),
    };
    const hands: Hands = { ...L.hands, ...(o.lost === true ? lost : {}) };
    const ctx = {
      ledger: await L.open(),
      hands,
      now: L.clock.now,
      mayStartEffect: () => true,
      renewalPending: () => Promise.resolve(false),
      foreignWrites: () => Promise.resolve("none" as const),
    };
    const isolate = () => executeAccepted(ctx, L.accepted);
    const reconciled = () => reconcile(ctx, L.entries() as never);
    const undo = () => revertDue(ctx, L.entries() as never);
    const undone = () => L.kinds().filter((k) => k.startsWith("revert_intent"));
    return { fake, web, i, g, L, isolate, reconciled, undo, undone, ctx };
  }

  it("isolates in order, reads back, and the inverses restore exactly what was recorded, service last", async () => {
    const { fake, web, i, g, L, isolate, undo, undone } = await isolation({
      min: 1,
      max: 4,
      others: ["i-0aaaaaaaaaaaaaaaa"],
    });
    const before = {
      groups: fake.enis.get(i.enis[0] as string)?.groups,
      metadata: { ...i.metadata },
      asg: [g.instances.get(i.id), g.desired],
    };
    await isolate();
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

    // Each inverse restores the prior its forward step's first intent recorded.
    const intents = L.entries().filter((e) => e.kind === "intent");
    expect(intents.map((e) => (e.call as Obj).recorded_prior ?? null)).toEqual([
      null,
      null,
      { IsolationGroupId: iso, Enis: [{ NetworkInterfaceId: i.enis[0], Groups: [web.id] }] },
      { HttpEndpoint: "enabled" },
      { AutoScalingGroupName: "web", LifecycleState: "InService" },
    ]);
    // The host is back in service only once its network and metadata are.
    L.clock.set(EXPIRY);
    expect(await undo()).toMatchObject({ reverted: 1 });
    expect(undone()).toEqual(SERVICE_LAST);
    expect({
      groups: fake.enis.get(i.enis[0] as string)?.groups,
      metadata: { ...i.metadata },
      asg: [g.instances.get(i.id), g.desired],
    }).toEqual(before);
    expect([i.tags.has(ISOLATED_KEY), fake.enis.get(i.enis[0] as string)?.tags.size]).toEqual([false, 0]);
    expect(iso).toBeDefined();
    expect(fake.groups.has(iso as string)).toBe(true);
  });

  it("rechecks one stale metadata read before leaving Standby under the same undo intent", async () => {
    const { fake, i, g, L, isolate, undo } = await isolation({ min: 0, max: 3 });
    await isolate();
    L.clock.set(EXPIRY);
    let disabled: HttpResponse | undefined;
    const checks: number[] = [];
    fake.intercept = ({ operation }, run) => {
      const response = run();
      if (operation !== "DescribeInstances") return response;
      if (i.metadata.httpEndpoint === "disabled") disabled = response;
      // The host check reads metadata after checking the interfaces. Replay the old answer just once.
      if (
        fake.calls.at(-1)?.operation === "DescribeNetworkInterfaces" &&
        L.kinds().at(-1) === "revert_intent:exit_standby"
      ) {
        checks.push(L.clock.now() - EXPIRY);
        if (checks.length === 1 && disabled) return disabled;
      }
      return response;
    };
    expect(await undo()).toMatchObject({ reverted: 1, failed: 0, findings: [] });
    expect(checks).toEqual([0, 2_000]);
    expect(L.kinds().slice(-5)).toEqual([
      "revert_intent:exit_standby",
      "applied:exit_standby",
      "revert_intent:untag_instance",
      "applied:untag_instance",
      "reverted:untag_instance",
    ]);
    expect(fake.calls.filter((c) => c.operation === "ExitStandby")).toHaveLength(1);
    expect([i.metadata.httpEndpoint, g.instances.get(i.id), i.tags.has(ISOLATED_KEY)]).toEqual([
      "enabled",
      "InService",
      false,
    ]);
  });

  it("a group at its maximum still gets its network back, and its host once there is room", async () => {
    const { fake, web, i, g, L, isolate, undo } = await isolation({ min: 1, max: 1 });
    await isolate();
    expect(g.instances.get(i.id)).toBe("Standby");
    L.clock.set(EXPIRY);
    expect(await undo()).toMatchObject({ reverted: 0, waiting: 1 });
    expect(fake.enis.get(i.enis[0] as string)?.groups).toEqual([web.id]);
    expect([i.metadata.httpEndpoint, g.instances.get(i.id)]).toEqual(["enabled", "Standby"]);
    // The ledger names why the host is still out of service.
    expect(L.entries().at(-1)).toMatchObject({
      kind: "step_failed",
      call: { op: "exit_standby", outcome: "AsgAtMaxSize" },
    });
    g.max = 2;
    L.clock.advance(60_000);
    expect(await undo()).toMatchObject({ reverted: 1 });
    expect([g.instances.get(i.id), i.tags.has(ISOLATED_KEY)]).toEqual(["InService", false]);
  });

  it.each([
    ["its interface is isolated again", "RestoreUnverified"],
    ["its metadata endpoint is off again", "RestoreUnverified"],
    ["it is stopped", "HostNotRunning"],
    ["it is still starting", "HostNotRunning"],
  ])("does not put a waiting host back in service while %s", async (what, outcome) => {
    const { fake, web, i, g, L, isolate, undo, reconciled, ctx } = await isolation({ min: 1, max: 1 });
    await isolate();
    const isolated = [...(fake.enis.get(i.enis[0] as string)?.groups ?? [])];
    L.clock.set(EXPIRY);
    expect(await undo()).toMatchObject({ reverted: 0, waiting: 1 });
    g.max = 2;
    const eni = fake.enis.get(i.enis[0] as string) as { groups: string[] };
    if (outcome === "HostNotRunning") i.state = what === "it is stopped" ? "stopped" : "pending";
    else if (what.includes("interface")) eni.groups = isolated;
    else i.metadata.httpEndpoint = "disabled";
    L.clock.advance(60_000);
    const before = fake.calls.filter((c) => c.operation === "ExitStandby").length;
    const changed = outcome === "RestoreUnverified";
    const started = L.clock.now();
    const report = await undo();
    expect(L.clock.now() - started).toBe(changed ? READ_BACK_MS : 0);
    expect(report).toMatchObject({ reverted: 0, waiting: 1, failed: changed ? 1 : 0 });
    expect(L.entries().at(-1)).toMatchObject({
      kind: changed ? "revert_failed" : "step_failed",
      call: { op: "exit_standby", outcome },
    });
    if (changed) {
      expect(report.findings).toMatchObject([{ code: "DEFEND_REVERT_STUCK" }]);
      expect(L.kinds().at(-2)).toBe("revert_intent:exit_standby");
      expect(L.kinds()).toContain("applied:restore_metadata");
      expect(L.kinds()).toContain("applied:restore_eni_groups");
      L.clock.advance(60_000);
      await reconciled();
      expect(await undo()).toMatchObject({ due: 0, reverted: 0 });
      expect((await L.open()).state.active.size).toBe(1);
      if (what.includes("metadata")) expect(i.metadata.httpEndpoint).toBe("disabled");
    }
    expect(fake.calls.filter((c) => c.operation === "ExitStandby")).toHaveLength(before);
    expect([g.instances.get(i.id), i.tags.has(ISOLATED_KEY)]).toEqual(["Standby", true]);
    // A changed restore needs a person's retry even after the host is ready.
    i.state = "running";
    eni.groups = [web.id];
    i.metadata.httpEndpoint = "enabled";
    L.clock.advance(60_000);
    if (changed) {
      expect(await undo()).toMatchObject({ due: 0 });
      expect(
        await ctx.ledger.append({
          kind: "revert_accepted",
          act_hash: L.act_hash,
          request_hash: "a".repeat(64),
        }),
      ).toMatchObject({ ok: true });
    }
    expect(await undo()).toMatchObject({ reverted: 1 });
    expect(i.tags.has(ISOLATED_KEY)).toBe(false);
    expect(g.instances.get(i.id)).toBe("InService");
  });

  it("a compensated isolation restores the network before it leaves standby", async () => {
    const { fake, web, i, g, L, isolate, reconciled, undone } = await isolation({ min: 0, max: 3, lost: true });
    await isolate();
    expect([L.kinds().at(-1), g.instances.get(i.id)]).toEqual(["intent:enter_standby", "Standby"]);
    // Too old to go forward, and the trail does not show the call: the whole item goes back.
    L.clock.advance(11 * 60_000);
    await reconciled();
    expect(undone()).toEqual(SERVICE_LAST);
    expect(L.kinds().at(-1)).toBe("compensated:enter_standby");
    expect(fake.enis.get(i.enis[0] as string)?.groups).toEqual([web.id]);
    expect(g.instances.get(i.id)).toBe("InService");
  });

  it("a host still draining reads as isolated, and an early undo waits for it instead of stranding it", async () => {
    const { i, g, L, isolate, undo } = await isolation({ min: 0, max: 3 });
    g.draining = true;
    await isolate();
    expect(g.instances.get(i.id)).toBe("EnteringStandby");
    expect(L.kinds().at(-1)).toBe("read_back_ok:enter_standby");
    L.clock.set(EXPIRY);
    expect(await undo()).toMatchObject({ reverted: 0, waiting: 1 });
    expect(L.entries().at(-1)).toMatchObject({ kind: "step_failed", call: { outcome: "StandbyPending" } });
    g.instances.set(i.id, "Standby");
    L.clock.advance(60_000);
    expect(await undo()).toMatchObject({ reverted: 1 });
    expect(g.instances.get(i.id)).toBe("InService");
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
      host: async () => "ready",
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
