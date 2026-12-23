import { describe, expect, it } from "vitest";
import { arenaTemplate } from "../../arena.js";
import { PACK } from "../../cluster/__fixtures__/pack.js";
import { OPERATOR_GROUP } from "../../cluster/names.js";
import { arenaStackName } from "../../run-plan.js";
import { runSessionRoleArn } from "../session.js";
import { type Effect, memoryStore, newRun, type Observed, type RunState, runTick } from "../tick.js";
import { clusterDeploy, HUB, launchOf, policyFor, RUN, signedDeploy, WINDOW } from "./__fixtures__/deploy-order.js";
import { FakeAws, sha } from "./__fixtures__/fake-aws.js";
import { armWindow, openRunSession, windowArmed } from "./arm.js";
import {
  type DeployOrder,
  deploy,
  deployPlan,
  MODULE_REACH,
  observeDeploy,
  ProofDeployError,
  stopRoleArn,
} from "./deploy.js";

const MEMBERS = ["000000000001", "000000000002"];
const SCOPE = [HUB, ...MEMBERS];

const world = (d: DeployOrder) => new FakeAws({ hub: HUB, run: RUN, policy: policyFor(d) });
/** These orders plant in member accounts: the tests assert a module whose Proof-Stop reaches them (R6-member). */
const REACH = { memberStop: true } as const;

/** The runner's observe and act over these actuators: a fresh run session for each, as the runner does per tick. */
function io(aws: FakeAws, d: DeployOrder, others: Effect[] = []) {
  return {
    observe: async (s: RunState): Promise<Omit<Observed, "now">> => {
      const { io: p } = await openRunSession(aws, d.arena);
      if (s.phase === "ordered") return { window_armed: await windowArmed(p, d) };
      if (s.phase === "deploying") return { stack: (await observeDeploy(p, d, REACH)).stack };
      return {};
    },
    act: async (e: Effect): Promise<void> => {
      const { io: p } = await openRunSession(aws, d.arena);
      if (e.kind === "arm_window") await armWindow(p, d);
      else if (e.kind === "deploy") await deploy(p, d, REACH);
      else others.push(e);
    },
  };
}

async function runner(aws: FakeAws, d: DeployOrder, anchor: "lake" | "trail") {
  const store = memoryStore();
  await store.put(newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor }), null);
  const others: Effect[] = [];
  const t = io(aws, d, others);
  const tick = async (now: string) =>
    (await runTick({ store, run: RUN, now: () => new Date(now), observe: t.observe, act: t.act })).effects;
  const state = async () => (await store.get(RUN))?.state as RunState;
  return { tick, state, others };
}

/** Drives a run to `deploying` with its stop armed and the deploy sent once. */
async function deployed(aws: FakeAws, d: DeployOrder, anchor: "lake" | "trail" = "lake") {
  const r = await runner(aws, d, anchor);
  await r.tick("2026-11-02T09:00:00Z");
  await r.tick("2026-11-02T09:01:00Z");
  return r;
}

describe("the runner's arm and deploy actuators", () => {
  it("arms the window's stop before anything is made, re-arms until it reads armed, then deploys", async () => {
    const d = signedDeploy();
    const aws = world(d);
    aws.scheduleLag = 1;
    const r = await runner(aws, d, "lake");
    expect(await r.tick("2026-11-02T08:00:00Z")).toEqual([]);
    expect(await r.tick("2026-11-02T09:00:00Z")).toEqual([{ kind: "arm_window", at: WINDOW.end }]);
    // Scheduler has not shown the schedule yet: the tick sends arm_window again, which makes nothing new.
    expect(await r.tick("2026-11-02T09:01:00Z")).toEqual([{ kind: "arm_window", at: WINDOW.end }]);
    expect(await r.tick("2026-11-02T09:02:00Z")).toEqual([{ kind: "deploy" }]);
    // The window's one-shot and the dead man's schedule, each made once, before anything else.
    expect(aws.calls.filter((c) => c === "scheduler.create")).toHaveLength(2);
    const writes = aws.writes();
    expect(writes.slice(0, 2)).toEqual(["scheduler.create", "scheduler.create"]);
    expect(writes.slice(2)).not.toContain("scheduler.create");
    expect(writes).toContain("cfn.createStack");

    expect(await r.tick("2026-11-02T09:03:00Z")).toEqual([]);
    expect((await r.state()).phase).toBe("deploying");
    aws.settle();
    expect(await r.tick("2026-11-02T09:10:00Z")).toEqual([{ kind: "start_swarm" }]);
    expect((await r.state()).phase).toBe("running");
  });

  it("does everything as R1b alone: each session carries wdr-<run> and the order's session policy, exactly", async () => {
    const d = signedDeploy();
    const aws = world(d);
    await deployed(aws, d);
    expect(aws.assumes.length).toBeGreaterThanOrEqual(4);
    for (const a of aws.assumes) {
      expect(a.roleArn).toBe(runSessionRoleArn(HUB));
      expect(a.sourceIdentity).toBe(`wdr-${RUN}`);
      expect(a.roleSessionName).toBe(`wdr-${RUN}`);
      expect(a.policy).toBe(policyFor(d));
    }
    // The fake refuses any port not made from a session its STS issued, so every call above went through R1b.
    const notR1b = new FakeAws({ hub: HUB, run: RUN, policy: policyFor(d) });
    expect(() =>
      notR1b.as({
        credentials: { accessKeyId: "AKIA", secretAccessKey: "x" },
        arn: `arn:aws:sts::${HUB}:assumed-role/Proof-RunSession/wdr-${RUN}`,
        account: HUB,
      }),
    ).toThrow(/never issued/);
  });

  it("launches the hub stack by TemplateURL, whose key carries the uploaded template's sha256", async () => {
    const d = signedDeploy();
    const aws = world(d);
    await deployed(aws, d);
    const t = arenaTemplate(d.arena);
    const body = aws.objects.get(`${d.arena.bucket}/${t.key}`) as Uint8Array;
    expect(sha(body)).toBe(t.sha256);
    expect(t.key).toBe(`proof/${RUN}/arena-${t.sha256}.json`);
    const hub = aws.stacks.get(arenaStackName(RUN))?.input;
    expect(hub).toEqual({
      StackName: arenaStackName(RUN),
      TemplateURL: `https://${d.arena.bucket}.s3.${d.arena.bucketRegion}.amazonaws.com/${t.key}`,
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      Tags: [{ Key: "wardensec-proof", Value: RUN }],
      ClientRequestToken: `${RUN}-${HUB}`,
      OnFailure: "DO_NOTHING",
    });
    expect(Object.keys(hub ?? {})).not.toContain("TemplateBody");
    expect(aws.stacks.size).toBe(1);
  });

  it("refuses a template whose read-back is not the order's sha256: nothing is launched and the run stops", async () => {
    const d = signedDeploy();
    const aws = world(d);
    aws.tamper = new TextEncoder().encode("{}\n");
    const r = await runner(aws, d, "lake");
    await r.tick("2026-11-02T09:00:00Z");
    await expect(r.tick("2026-11-02T09:01:00Z")).rejects.toThrow(/sha256/);
    expect(aws.calls).not.toContain("cfn.createStack");
    expect(aws.calls).not.toContain("cfn.createStackSet");
    const { io: p } = await openRunSession(aws, d.arena);
    expect((await observeDeploy(p, d, REACH)).stack).toBe("failed");
    expect(await r.tick("2026-11-02T09:02:00Z")).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
    expect((await r.state()).stop?.by).toBe("deploy");
    expect(aws.calls).not.toContain("cfn.createStack");
  });

  it("refuses bytes already under the template's key that are not its sha256", async () => {
    const d = signedDeploy();
    const aws = world(d);
    const { io: p } = await openRunSession(aws, d.arena);
    await armWindow(p, d);
    aws.objects.set(`${d.arena.bucket}/${arenaTemplate(d.arena).key}`, new TextEncoder().encode("tampered"));
    await expect(deploy(p, d, REACH)).rejects.toThrow(ProofDeployError);
    expect(aws.writes()).toEqual(["scheduler.create", "scheduler.create"]);
  });

  it("makes nothing while the window's stop is not armed", async () => {
    const d = signedDeploy();
    const aws = world(d);
    const { io: p } = await openRunSession(aws, d.arena);
    await expect(deploy(p, d, REACH)).rejects.toThrow(/not armed/);
    expect(aws.writes()).toEqual([]);
  });

  it("makes one Lake store per scope account, unprotected, only when the anchor is the Lake", async () => {
    const d = signedDeploy();
    expect(d.launch.order.anchor).toBe("lake");
    const aws = world(d);
    await deployed(aws, d);
    expect([...aws.stores.keys()].sort()).toEqual([...SCOPE].sort());
    for (const [account, s] of aws.stores) {
      expect(s.input.Name).toBe(`wardensec-proof-${RUN}`);
      expect(s.input.TerminationProtectionEnabled).toBe(false);
      expect(s.input.TagsList).toEqual([{ Key: "wardensec-proof", Value: RUN }]);
      expect(JSON.stringify(s.input.AdvancedEventSelectors)).toContain(`:${account}:`);
    }
    expect(aws.calls.filter((c) => c === "lake.create")).toHaveLength(3);

    const trail: DeployOrder = { ...d, launch: { ...d.launch, order: { ...d.launch.order, anchor: "trail" } } };
    const t = world(trail);
    await deployed(t, trail, "trail");
    expect(t.calls).toContain("cfn.createStack");
    expect(t.calls.filter((c) => c.startsWith("lake."))).toEqual([]);
  });

  it("launches the member StackSet from the same template, never auto-deployed, only to the planted members", async () => {
    const d = signedDeploy();
    const aws = world(d);
    await deployed(aws, d);
    const [set] = [...aws.stackSets.values()];
    expect(set?.input).toMatchObject({
      StackSetName: `wdp-${RUN}-arena`,
      TemplateURL: arenaTemplate(d.arena).templateUrl,
      PermissionModel: "SERVICE_MANAGED",
      AutoDeployment: { Enabled: false },
    });
    expect(aws.instanceCalls).toHaveLength(1);
    expect(aws.instanceCalls[0]).toMatchObject({
      DeploymentTargets: { Accounts: MEMBERS, AccountFilterType: "INTERSECTION" },
      Regions: [d.arena.bucketRegion],
      OperationPreferences: { FailureToleranceCount: 0 },
    });
    // A StackSet found deploying itself to new accounts reads failed.
    if (set !== undefined) set.auto = true;
    const { io: p } = await openRunSession(aws, d.arena);
    expect((await observeDeploy(p, d, REACH)).stack).toBe("failed");
  });

  it("reads a failed StackSet instance as a failed stack, which the tick turns into the deploy stop", async () => {
    const d = signedDeploy();
    const aws = world(d);
    const r = await deployed(aws, d);
    aws.settle();
    const name = `wdp-${RUN}-arena`;
    aws.instances.set(
      name,
      (aws.instances.get(name) ?? []).map((i, n) => (n === 0 ? { ...i, status: "OUTDATED", detailed: "FAILED" } : i)),
    );
    expect(await r.tick("2026-11-02T09:05:00Z")).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
    const s = await r.state();
    expect(s).toMatchObject({ phase: "stopping", stop: { by: "deploy" }, safety_breach: false });
    expect(r.others).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
  });

  it("reads a failed hub stack as failed, and is re-sent only while a part can be made", async () => {
    const d = signedDeploy();
    const aws = world(d);
    const r = await deployed(aws, d);
    expect(await r.tick("2026-11-02T09:02:00Z")).toEqual([]);
    const hub = aws.stacks.get(arenaStackName(RUN));
    if (hub !== undefined) hub.status = "ROLLBACK_COMPLETE";
    expect(await r.tick("2026-11-02T09:03:00Z")).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
  });

  it("applies a cluster's run objects as the proof operator once the stacks are up, and reads a refusal as failed", async () => {
    const d = clusterDeploy();
    const aws = world(d);
    const r = await deployed(aws, d, "trail");
    expect(aws.calls).not.toContain("eks.createAccessEntry");
    expect(await r.tick("2026-11-02T09:02:00Z")).toEqual([]);
    const sg = "sg-0123456789abcdef0";
    aws.settle({ sg: { account: HUB, stack: arenaStackName(RUN), logical: "PodSecurityGroup1", id: sg } });
    // The stacks are up and the cluster's objects can be made now: the tick sends deploy again.
    expect(await r.tick("2026-11-02T09:03:00Z")).toEqual([{ kind: "deploy" }]);
    // Proof-Stop's entry first, so a stop can always reach what the run puts in the cluster; then the run session's.
    expect([...aws.entries]).toEqual([
      [`${HUB}/${PACK.region}/${PACK.cluster} ${stopRoleArn(HUB)}`, [OPERATOR_GROUP]],
      [`${HUB}/${PACK.region}/${PACK.cluster} ${runSessionRoleArn(HUB)}`, [OPERATOR_GROUP]],
    ]);
    expect(stopRoleArn(HUB)).toBe(`arn:aws:iam::${HUB}:role/wardensec-proof/Proof-Stop`);
    const kinds = [...aws.kube.values()].map((o) => o.kind);
    expect(kinds).toEqual(["ServiceAccount", "NetworkPolicy", "SecurityGroupPolicy"]);
    const sgp = [...aws.kube.values()].find((o) => o.kind === "SecurityGroupPolicy");
    expect(sgp?.spec).toMatchObject({ securityGroups: { groupIds: [sg] } });
    expect(await r.tick("2026-11-02T09:04:00Z")).toEqual([{ kind: "start_swarm" }]);

    const refused = clusterDeploy();
    const a2 = world(refused);
    const r2 = await deployed(a2, refused, "trail");
    a2.settle({ sg: { account: HUB, stack: arenaStackName(RUN), logical: "PodSecurityGroup1", id: sg } });
    a2.refuse = `wdp-${RUN}-fence`;
    // The proof operator's apply is refused by the cluster's admission: nothing more is applied.
    await expect(r2.tick("2026-11-02T09:03:00Z")).rejects.toThrow(/refused NetworkPolicy/);
    expect([...a2.kube.values()].map((o) => o.kind)).toEqual(["ServiceAccount"]);
    const { io: p } = await openRunSession(a2, refused.arena);
    const seen = await observeDeploy(p, refused, REACH);
    expect(seen.stack).toBe("failed");
    expect(seen.why).toMatch(/NetworkPolicy wdp-.*-fence/);
    expect(await r2.tick("2026-11-02T09:04:00Z")).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
  });

  it("refuses a launch that is not the arena's: another template, another window, a cluster or RBAC outside the run", () => {
    const d = signedDeploy();
    expect(() => deployPlan(d, REACH)).not.toThrow();
    const otherUrl = d.launch.stacks.map((s, i) => (i === 0 ? { ...s, TemplateURL: `${s.TemplateURL}x` } : s));
    expect(() => deployPlan({ ...d, launch: { ...d.launch, stacks: otherUrl } }, REACH)).toThrow(/order's template/);
    const late = { ...d.arena, window: { ...d.arena.window, end: "2026-11-02T16:00:00Z" } };
    expect(() => deployPlan({ ...d, arena: late }, REACH)).toThrow(ProofDeployError);
    const c = clusterDeploy();
    expect(() => deployPlan({ ...c, launch: launchOf(c.arena, "trail", []) }, REACH)).toThrow(
      /outside the signed order/,
    );
    const unlabelled = {
      apiVersion: "rbac.authorization.k8s.io/v1",
      kind: "Role",
      metadata: { name: `wdp-${RUN}-copy-1`, namespace: "shop", labels: {} },
    };
    expect(() => deployPlan({ ...c, rbac: { [PACK.cluster]: [unlabelled] } }, REACH)).toThrow(/run's label/);
    expect(() => deployPlan({ ...c, rbac: { other: [] } }, REACH)).toThrow(/not a run cluster/);
  });
});

describe("deploy: never beyond the kill switch's reach", () => {
  it("refuses, before any call, an order whose scope names an account beside the hub while R6-member is owed", async () => {
    expect(MODULE_REACH.memberStop).toBe(false);
    const d = signedDeploy();
    expect(d.launch.order.scope.accounts.length).toBeGreaterThan(1);
    expect(() => deployPlan(d)).toThrow(/Proof-Stop has no role there .*R6-member/);
    const aws = world(d);
    const { io: p } = await openRunSession(aws, d.arena);
    await armWindow(p, d);
    const before = aws.writes().length;
    await expect(deploy(p, d)).rejects.toThrow(/R6-member/);
    await expect(observeDeploy(p, d)).rejects.toThrow(/R6-member/);
    expect(aws.writes()).toHaveLength(before);
  });

  it("deploys an order whose whole scope is the hub", () => {
    const d = signedDeploy();
    const arena = {
      ...d.arena,
      footholds: d.arena.footholds.filter((f) => f.account === HUB),
      flags: d.arena.flags.filter((g) => g.account === HUB),
    };
    expect(arena.footholds.length).toBeGreaterThan(0);
    const l = launchOf(arena, "trail");
    const launch = {
      ...l,
      order: { ...l.order, scope: { ...l.order.scope, accounts: [HUB] } },
      stacks: l.stacks.filter((x) => x.account === HUB),
    };
    expect(deployPlan({ ...d, arena, launch }).member.members).toEqual([]);
  });
});
