import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { authenticEvent } from "../intake/authentic.js";
import { envelope } from "../intake/testing.js";
import type { ProtectedSources } from "../judge/protect.js";
import type { PlanClassRoseWhy } from "../parse.js";
import { readEntry } from "../parse.js";
import { actor, caseOf, instanceTarget, inventory, keyTarget, roleTarget, userTarget } from "../testing/case-input.js";
import { ACCOUNT, hashOf, makePlan, PlanWorld, T0 } from "../testing/plan-world.js";
import {
  type CaseLineage,
  type ChangeActor,
  type ChurnChange,
  type ChurnEventRef,
  type ChurnSources,
  causeOf,
  changeBy,
  churnCodes,
  churnPage,
  churnPorts,
  classAtApply,
  inLineage,
  lineageOf,
  type ObservedChange,
} from "./churn.js";
import { executeTranche, type TrancheReport } from "./execute.js";
import type { ResponsePlan, Step } from "./records.js";
import { terminalNotice } from "./terminal.js";

// At apply, class is decided from facts as of the case's T0. A later change raises it only when a
// principal outside the case made it; a case actor's change, or one nobody can attribute yet, is attacker churn: the
// step runs, its outcome and the keeper's page say so, and PLAN_ATTACKER_CHURN records what changed.

const MALLORY = "AIDAMALLORY000000001";
const OPS = "AROAOPS0000000000001";
const L: CaseLineage = { t0_ms: T0, principals: new Set([MALLORY, OPS, "AKIAMALLORYKEY000001"]) };
const ev = (n: number): ChurnEventRef => ({
  account: ACCOUNT,
  region: "us-east-1",
  event_id: `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`,
});
const OUTSIDER: ChangeActor = {
  principal_id: "AROAPLATFORMTEAM0001:alice",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/platform/alice`,
};

describe("who made a change", () => {
  it("a case actor, by its unique id (session suffix ignored), its access key or its ARN", () => {
    expect(inLineage({ principal_id: `${OPS}:wd-stolen` }, L)).toBe(true);
    expect(inLineage({ principal_id: "AIDAOTHER00000000001", access_key_id: "AKIAMALLORYKEY000001" }, L)).toBe(true);
    expect(inLineage(OUTSIDER, L)).toBe(false);
  });

  it("stands as case_actor, before_t0, unattributed or outside", () => {
    expect(changeBy(T0 + 60_000, { principal_id: MALLORY }, L)).toBe("case_actor");
    expect(changeBy(T0 - 60_000, OUTSIDER, L)).toBe("before_t0");
    expect(changeBy(T0 + 60_000, null, L)).toBe("unattributed");
    expect(changeBy(T0 + 60_000, OUTSIDER, L)).toBe("outside");
  });

  it("the case's T0 is its first actor's first event, and its lineage every id its actors carry", () => {
    const c = caseOf([
      actor(
        "k0",
        "access_key",
        { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
        { first_seen: "2026-10-20T09:58:00Z" },
      ),
      actor("ops", "principal", { kind: "iam.role", target: roleTarget("ops") }),
    ]);
    const l = lineageOf(c);
    expect(l.t0_ms).toBe(Date.parse("2026-10-20T09:58:00Z"));
    expect(l.principals.has(String(keyTarget("mallory", "k0").key_id))).toBe(true);
    expect(l.principals.has(String(roleTarget("ops").unique_id))).toBe(true);
    expect(l.principals.has(String(userTarget("someone").unique_id))).toBe(false);
  });
});

describe("class as of T0", () => {
  const change = (what: PlanClassRoseWhy, by: ReturnType<typeof changeBy>) => ({
    what,
    at_ms: T0 + 1,
    event: ev(1),
    by,
  });

  it("a case actor's change, or an unattributed one, is churn and raises nothing", () => {
    const r = classAtApply([change("node_may_be_reclaimed", "case_actor"), change("cluster_node", "unattributed")]);
    expect(r.rose).toBeNull();
    expect(r.churn.map((c) => [c.what, c.by])).toEqual([
      ["node_may_be_reclaimed", "case_actor"],
      ["cluster_node", "unattributed"],
    ]);
  });

  it("a change by an outside principal still raises the class, and so does a fact that held at T0", () => {
    expect(
      classAtApply([change("node_may_be_reclaimed", "case_actor"), change("crown_jewel_account", "outside")]).rose,
    ).toBe("crown_jewel_account");
    expect(classAtApply([change("console_signin", "before_t0")]).rose).toBe("console_signin");
  });
});

// ---- The production ports over fake sources, through precheck and execution. ---------------------------------------

interface Fake {
  classChanges?: readonly ObservedChange<PlanClassRoseWhy>[];
  unsigned?: readonly ObservedChange<"deploy_assumer_unsigned">[];
  recreation?: { at_ms: number; event: ChurnEventRef | null };
  who?: ReadonlyMap<string, ChangeActor>;
}
const NO_SETS: ProtectedSources = {
  wardensec: [],
  deploy: [],
  installer: [],
  customer: [],
  breakglass: [],
  deploy_assumers: [],
  instances: [],
  buckets: [],
  k8s_uids: [],
};
function sources(f: Fake): ChurnSources {
  return {
    lineage: () => Promise.resolve(L),
    signedAtSigning: () => Promise.resolve(NO_SETS),
    signedNow: () => Promise.resolve(NO_SETS),
    classChanges: () => Promise.resolve(f.classChanges ?? []),
    unsignedProtection: () => Promise.resolve(f.unsigned ?? []),
    recreation: () => Promise.resolve(f.recreation ?? { at_ms: T0 + 1, event: null }),
    markerKeys: () => Promise.resolve([]),
    attribute: (e) => Promise.resolve(f.who?.get(e.event_id) ?? null),
  };
}

async function runWith(plan: ResponsePlan, w: PlanWorld, f: Fake) {
  const plan_hash = hashOf(plan);
  const ledger = await w.ledger();
  const ctx = w.context(ledger);
  const raised: { n: number; changes: readonly ChurnChange[] }[] = [];
  const ports = {
    ...ctx.ports,
    ...churnPorts(sources(f)),
    attackerChurn: (_h: string, step: Step, changes: readonly ChurnChange[]) => {
      raised.push({ n: step.n, changes });
      return Promise.resolve();
    },
  };
  const r = (await executeTranche(
    { ...ctx, ports },
    { plan, plan_hash, tranche: "now", steps: plan.steps.map((s) => s.n), apply_ms: w.t },
    w.entries(),
  )) as TrancheReport;
  const outcomes = w
    .entries()
    .filter((e) => e.kind === "plan_step_outcome")
    .map((e) => e.step as Record<string, unknown>);
  return { r, raised, outcomes, plan_hash };
}

describe("attacker churn at apply", () => {
  it("a case actor attached the instance to an Auto Scaling group: the step runs and the finding says so", async () => {
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    const f: Fake = {
      classChanges: [{ what: "node_may_be_reclaimed", at_ms: T0 + 30_000, event: ev(7) }],
      who: new Map([[ev(7).event_id, { principal_id: `${OPS}:x` }]]),
    };
    const { r, raised, outcomes, plan_hash } = await runWith(plan, w, f);
    expect(r.outcomes).toEqual({ 1: "applied" });
    expect(w.stepEffect(1, 2)).toBe("on");
    expect(outcomes).toEqual([{ n: 1, outcome: "applied", churn: ["node_may_be_reclaimed"] }]);
    expect(raised).toEqual([
      { n: 1, changes: [{ what: "node_may_be_reclaimed", by: "case_actor", at_ms: T0 + 30_000, event: ev(7) }] },
    ]);
    const page = churnPage(plan_hash, { n: 1 }, raised[0]?.changes ?? []);
    expect(page).toContain("PLAN_ATTACKER_CHURN (high)");
    expect(page).toContain("attached to an Auto Scaling group, by an actor in the case");
    expect(page).toContain(ev(7).event_id);
    // The keeper's page says it was done as signed.
    const notice = terminalNotice({ plan, plan_hash, entries: w.entries(), signed: true, now: w.t });
    expect(notice?.lines.join("\n")).toContain("This changed after the attack began; it was done as you signed");
  });

  it("an unattributed change is churn too; the same change by an outside principal is class_rose", async () => {
    const unattributed = await runWith(makePlan([{}]), new PlanWorld(makePlan([{}])), {
      classChanges: [{ what: "cluster_node", at_ms: T0 + 1_000, event: ev(8) }],
    });
    expect(unattributed.r.outcomes).toEqual({ 1: "applied" });
    expect(unattributed.raised[0]?.changes[0]?.by).toBe("unattributed");

    const plan = makePlan([{}]);
    const outside = await runWith(plan, new PlanWorld(plan), {
      classChanges: [{ what: "cluster_node", at_ms: T0 + 1_000, event: ev(9) }],
      who: new Map([[ev(9).event_id, OUTSIDER]]),
    });
    expect(outside.r.outcomes).toEqual({ 1: "class_rose" });
    expect(outside.outcomes).toEqual([{ n: 1, outcome: "class_rose", why: "cluster_node" }]);
    expect(outside.raised).toEqual([]);
  });

  it("a live reading that would protect never does: the step runs, the finding records the planted grant", async () => {
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    const { r, raised, outcomes } = await runWith(plan, w, {
      unsigned: [{ what: "deploy_assumer_unsigned", at_ms: T0 + 5_000, event: ev(3) }],
      who: new Map([[ev(3).event_id, OUTSIDER]]),
    });
    expect(r.outcomes).toEqual({ 1: "applied" });
    expect(outcomes[0]?.churn).toEqual(["deploy_assumer_unsigned"]);
    expect(raised[0]?.changes[0]?.by).toBe("outside");
  });

  it("a case actor that recreated its own identity under the name is followed, not target_changed", async () => {
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    w.identities.set(1, "id-recreated");
    const own = await runWith(plan, w, {
      recreation: { at_ms: T0 + 9_000, event: ev(4) },
      who: new Map([[ev(4).event_id, { principal_id: MALLORY }]]),
    });
    expect(own.r.outcomes).toEqual({ 1: "applied" });
    expect(own.outcomes[0]?.churn).toEqual(["identity_recreated"]);

    const plan2 = makePlan([{}]);
    const w2 = new PlanWorld(plan2);
    w2.identities.set(1, "id-recreated");
    const other = await runWith(plan2, w2, {
      recreation: { at_ms: T0 + 9_000, event: ev(5) },
      who: new Map([[ev(5).event_id, OUTSIDER]]),
    });
    expect(other.r.outcomes).toEqual({ 1: "target_changed" });
    expect(w2.stepEffect(1, 2)).toBe("off");
  });

  it("a churn source that fails decides nothing: the step waits for a later sweep", async () => {
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    const src = { ...sources({}), unsignedProtection: () => Promise.reject(new Error("read")) };
    const r = (await executeTranche(
      { ...ctx, ports: { ...ctx.ports, ...churnPorts(src) } },
      { plan, plan_hash: hashOf(plan), tranche: "now", steps: [1], apply_ms: w.t },
      w.entries(),
    )) as TrancheReport;
    expect(r.started).toBe(0);
    expect(r.outcomes).toEqual({});
  });

  it("a finding that cannot be raised never stops the step", async () => {
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    const ledger = await w.ledger();
    const ctx = w.context(ledger);
    const ports = {
      ...ctx.ports,
      ...churnPorts(sources({ classChanges: [{ what: "cluster_node", at_ms: T0 + 1, event: null }] })),
      attackerChurn: () => {
        throw new Error("pager down");
      },
    };
    const r = (await executeTranche(
      { ...ctx, ports },
      { plan, plan_hash: hashOf(plan), tranche: "now", steps: [1], apply_ms: w.t },
      w.entries(),
    )) as TrancheReport;
    expect(r.outcomes).toEqual({ 1: "applied" });
  });
});

describe("the outcome record", () => {
  it("carries churn codes sorted, once, from the closed list, and only on a step that ran", async () => {
    const changes: ChurnChange[] = [
      { what: "node_may_be_reclaimed", by: "case_actor", at_ms: 1, event: null },
      { what: "deploy_assumer_unsigned", by: "outside", at_ms: 1, event: null },
      { what: "node_may_be_reclaimed", by: "unattributed", at_ms: 2, event: null },
    ];
    expect(churnCodes(changes)).toEqual(["deploy_assumer_unsigned", "node_may_be_reclaimed"]);
    const plan = makePlan([{}]);
    const w = new PlanWorld(plan);
    await runWith(plan, w, { classChanges: [{ what: "cluster_node", at_ms: T0 + 1, event: null }] });
    const e = w.entries().find((x) => x.kind === "plan_step_outcome") as Record<string, Json>;
    const ok = (step: Record<string, Json>): boolean => {
      try {
        readEntry({ ...e, step } as Json);
        return true;
      } catch {
        return false;
      }
    };
    expect(ok(e.step as Record<string, Json>)).toBe(true);
    expect(ok({ n: 1, outcome: "applied", churn: ["deploy_assumer_unsigned", "node_may_be_reclaimed"] })).toBe(true);
    expect(ok({ n: 1, outcome: "applied", churn: ["node_may_be_reclaimed", "deploy_assumer_unsigned"] })).toBe(false);
    expect(ok({ n: 1, outcome: "applied", churn: ["made up"] })).toBe(false);
    expect(ok({ n: 1, outcome: "applied", churn: [] })).toBe(false);
    expect(ok({ n: 1, outcome: "target_changed", churn: ["identity_recreated"] })).toBe(false);
  });
});

describe("live mutation attribution", () => {
  const id = "i-0123abcd";
  const host = instanceTarget(id, ACCOUNT);
  const change = (eventName: string, requestParameters: Json) => {
    const eventSource =
      eventName === "CreateTags"
        ? "ec2.amazonaws.com"
        : eventName === "AttachInstances"
          ? "autoscaling.amazonaws.com"
          : "iam.amazonaws.com";
    const parsed = authenticEvent(
      JSON.stringify(
        envelope(
          { account: ACCOUNT, region: host.region },
          {
            eventName,
            eventSource,
            requestParameters,
            recipientAccountId: ACCOUNT,
            awsRegion: host.region,
          },
        ),
      ),
      { accounts: new Set([ACCOUNT]) },
    );
    if (!parsed.ok) throw Error(parsed.reason);
    return parsed.event;
  };
  it("does not attribute Auto Scaling membership to a tag or a different group", async () => {
    const inv = inventory({
      instances: { [id]: { cluster_node: false, node_may_be_reclaimed: true, asg: "pool", tags: [] } },
    });
    const tag = change("CreateTags", {
      resourcesSet: { items: [{ resourceId: id }] },
      tagSet: { items: [{ key: "Name", value: "worker" }] },
    });
    const attach = (group: string) => change("AttachInstances", { instanceIds: [id], autoScalingGroupName: group });
    const check = (events: (typeof tag)[]) => causeOf(host, "node_may_be_reclaimed", inv, async () => events);
    expect(await check([tag])).toBeNull();
    expect(await check([attach("other")])).toBeNull();
    expect(await check([tag, attach("pool")])).toEqual(attach("pool"));
  });
  it("requires the live cluster tag and the exact instance", async () => {
    const key = "eks:cluster-name";
    const inv = inventory({
      instances: { [id]: { cluster_node: true, node_may_be_reclaimed: false, tags: [{ key, value: "work" }] } },
    });
    const tag = (resourceId: string, value: string) =>
      change("CreateTags", { resourcesSet: { items: [{ resourceId }] }, tagSet: { items: [{ key, value }] } });
    const check = (events: ReturnType<typeof tag>[]) => causeOf(host, "cluster_node", inv, async () => events);
    expect(await check([tag(id, "other"), tag("i-abcdef01", "work")])).toBeNull();
    expect(await check([tag(id, "work")])).toEqual(tag(id, "work"));
  });
  it("requires the exact live trust policy and a single cause", async () => {
    const role = roleTarget("app", ACCOUNT);
    const trust = JSON.stringify({ Statement: [{ Principal: { Service: "lambda.amazonaws.com" } }] });
    const inv = inventory({ roles: { [String(role.unique_id)]: { consumers: ["lambda"], profiles: [], trust } } });
    const update = (policyDocument: string) => change("UpdateAssumeRolePolicy", { roleName: "app", policyDocument });
    const check = (events: ReturnType<typeof update>[]) => causeOf(role, "workload_consumer", inv, async () => events);
    expect(await check([update("{}")])).toBeNull();
    expect(await check([update(trust)])).toEqual(update(trust));
    expect(await check([update(trust), update(trust)])).toBeNull();
  });
});
