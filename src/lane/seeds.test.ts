import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type EventContext, installContextOf } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { roleKey } from "../normalise/lineage.js";
import { deployIdentityOf } from "../rules/shared/deployment.js";
import { keyedDeployRoles } from "../run/self.js";
import type { ScopedLaneHit } from "./drain.js";
import type { TrailEvent } from "./event.js";
import type { LaneProposalStore } from "./proposal-output.js";
import { ACCT, context, type Ev, event, OTHER, ROLE, T0, USER, uuid } from "./rules/__fixtures__/lane.js";
import { evaluate } from "./rules/index.js";
import {
  CycleEvents,
  handOffLaneHits,
  type LaneHandOffDeps,
  laneRunId,
  PLAN_REPEAT_FLOOR_MS,
  PlanRequestLedger,
} from "./seeds.js";
import { LaneWindow } from "./window.js";

// (step 4; 3; A1.7): a lane hit at high or above becomes a case seed of trigger `lane`, and A's code case step and
// CasePlanRequest builder run in process, so the plan request is under proposals/defend/ within the cycle, before any
// model. Exact targets come only from what AWS wrote into the hit's own records.

const CYCLE = "20261020T080000Z-0a1b2c3d";
const PREFIX = "wardensec/wardensec";
const keyed = keyedHasher();

function ectx(): EventContext {
  return {
    keyed,
    handles: new HandleTable({ rng: seededRng(3) }),
    ipClass: IpClassifier.from([], [], [], [], []),
    orgAccounts: new Set([ACCT]),
  };
}

function writer(): LaneProposalStore & { puts: { key: string; body: Record<string, unknown> }[] } {
  const puts: { key: string; body: Record<string, unknown> }[] = [];
  return {
    puts,
    getBytes: async () => null,
    putBytesOnce(key: string, bytes: Uint8Array) {
      puts.push({ key, body: JSON.parse(Buffer.from(bytes).toString("utf8")) as Record<string, unknown> });
      return Promise.resolve("written");
    },
  };
}

function deps(over: Partial<LaneHandOffDeps> = {}, w = writer()): LaneHandOffDeps {
  return {
    events: ectx,
    writer: w,
    prefix: PREFIX,
    instance_id: "wardensec",
    protectedArns: [`arn:aws:iam::${ACCT}:role/Wardensec-Scanner`],
    clock: () => T0 + 60_000,
    stopped: () => false,
    cycleId: CYCLE,
    requested: new PlanRequestLedger(),
    ...over,
  };
}

// The events of a cycle, through the real rules over one window, held as the drain admits them.
function cycle(evs: readonly Ev[]): { held: CycleEvents; hits: ScopedLaneHit[]; events: TrailEvent[] } {
  const w = new LaneWindow();
  const ctx = context();
  const held = new CycleEvents();
  const hits: ScopedLaneHit[] = [];
  const events: TrailEvent[] = [];
  for (const e of evs) {
    const t = event(e);
    events.push(t);
    held.add(t);
    hits.push(
      ...evaluate(t, w, ctx)
        .filter((h) => h.severity === "high" || h.severity === "critical")
        .map((h) => ({ ...h, account: t.account })),
    );
  }
  return { held, hits, events };
}

const ALICE = USER("alice", "AKIAALICE00000000001");
const MINT = (at: number, user = "victim"): Ev => ({
  name: "CreateAccessKey",
  who: ALICE,
  rp: { userName: user },
  re: { accessKey: { accessKeyId: `AKIA${user.toUpperCase().padEnd(16, "0")}`, userName: user, status: "Active" } },
  at,
});

describe("the lane's hand-off within the cycle", () => {
  it("keeps the two case targets separate when accounts reuse an event id", async () => {
    const id = uuid();
    const { held, hits } = cycle([
      { ...MINT(T0), id },
      { ...MINT(T0, "another"), id, account: OTHER, who: USER("bob", "AKIABOB0000000000001", OTHER) },
    ]);
    const out = await handOffLaneHits(hits, held, deps());
    expect(out.unreadable).toBe(0);
    expect(out.seeds).toHaveLength(2);
    expect(new Set(out.seeds.map((seed) => seed.case_id)).size).toBe(2);
    expect(out.counts.plansRequested).toBe(2);
  });

  it("seeds one case of trigger lane from a high hit and writes its plan request before the next batch", async () => {
    const { held, hits } = cycle([{ name: "ListUsers", who: ALICE, readOnly: true, at: T0 - 120_000 }, MINT(T0)]);
    expect(hits.map((h) => h.rule)).toEqual(["LR-03"]);
    const w = writer();
    const out = await handOffLaneHits(hits, held, deps({}, w));
    expect(out.seeds).toHaveLength(1);
    const seed = out.seeds[0];
    expect(seed?.trigger).toBe("lane");
    expect(seed?.seed_findings).toEqual([]);
    expect(seed?.planner_eligible).toBe(true);
    expect(out.cases).toHaveLength(1);
    const c = out.cases[0];
    // No finding yet (the tick's rules have not run): code calls it suspected, and still builds the request.
    expect(c?.case.status).toBe("suspected");
    expect(c?.plan_request).not.toBeNull();
    // The caller's user and its key are exact targets from what AWS wrote: the request asks for something.
    const actions = (c?.plan_request?.requests ?? []).map((r) => r.action).sort();
    expect(actions).toEqual(["aws.iam.access_key.deactivate", "aws.iam.user.quarantine"]);
    expect(out.counts).toEqual({ casesSeeded: 1, plansRequested: 1, plansSuppressed: 0, budgetStops: 0 });
    // The request, then its call-to-plan record beside it.
    expect(w.puts).toHaveLength(2);
    expect(w.puts[0]?.key).toMatch(/^wardensec\/wardensec\/proposals\/defend\/\d{10}\/[0-9A-HJKMNP-TV-Z]{26}\.json$/);
    expect(w.puts[0]?.body).toMatchObject({ kind: "case_plan", instance_id: "wardensec", run_id: laneRunId(CYCLE) });
    expect(w.puts[1]?.key).toBe(
      w.puts[0]?.key.replace("/proposals/defend/2026102008/", "/lane/latency/2026/10/20/08/"),
    );
    expect(w.puts[1]?.body).toEqual({
      v: 1,
      case_id: seed?.case_id,
      cycle_id: CYCLE,
      event: { account: ACCT, event_id: expect.stringMatching(/^[0-9a-f-]{36}$/), event_time: "2026-10-20T08:00:00Z" },
      sent_ms: null,
      events_key: null,
      request_key: w.puts[0]?.key,
    });
  });

  it("does not count the deploy role's own writes for CloudFormation as a cut after a hit on that session", async () => {
    const cfn = { ...ROLE("Wardensec-Deploy"), invokedBy: "cloudformation.amazonaws.com" };
    const evs: Ev[] = [
      {
        name: "AttachRolePolicy",
        who: cfn,
        rp: { roleName: "app", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
        at: T0,
      },
      // A config rule deleted: a cut whoever makes it, unless the call is proven the install's own deployment.
      {
        name: "DeleteConfigRule",
        source: "config.amazonaws.com",
        who: cfn,
        rp: { configRuleName: "logs" },
        at: T0 + 60_000,
      },
    ];
    const { held, hits } = cycle(evs);
    expect(hits.map((h) => [h.rule, h.reason])).toEqual([["LR-05", "admin_managed_attached"]]);
    const install = (): EventContext => ({ ...ectx(), ...installContextOf("aws", ACCT, [], "1") });
    const deploy = deployIdentityOf({
      hub_account: ACCT,
      self_deploy: keyedDeployRoles({ partition: "aws", hub_account: ACCT }, keyed, roleKey, "1"),
    });
    const statusOf = async (over: Partial<LaneHandOffDeps>) =>
      (await handOffLaneHits(hits, held, deps({ events: install, ...over }))).cases.map((c) => c.status.status);
    expect(await statusOf({ deploy })).not.toEqual(["active_attack"]);
    expect(await statusOf({})).toEqual(["active_attack"]);
  });

  it("writes one plan request for one case across two batches asking the same, until the floor passes", async () => {
    const requested = new PlanRequestLedger();
    const w = writer();
    // One credential looping the same high lane call: one case, the same steps, batch after batch.
    const a = cycle([MINT(T0)]);
    const b = cycle([MINT(T0 + 30_000)]);
    const one = await handOffLaneHits(a.hits, a.held, deps({ requested }, w));
    const two = await handOffLaneHits(b.hits, b.held, deps({ requested, clock: () => T0 + 90_000 }, w));
    expect(two.seeds[0]?.case_id).toBe(one.seeds[0]?.case_id);
    expect(one.counts).toMatchObject({ plansRequested: 1, plansSuppressed: 0 });
    expect(two.counts).toMatchObject({ plansRequested: 0, plansSuppressed: 1 });
    for (const hit of b.hits) expect(two.suppressed.get(`${ACCT}:${hit.eventId}`)).toContain(hit.rule);
    expect(w.puts.filter((p) => p.key.includes("/proposals/defend/"))).toHaveLength(1);
    // Past the floor the same request is written again, once.
    const later = () => T0 + 60_000 + PLAN_REPEAT_FLOOR_MS;
    const three = await handOffLaneHits(b.hits, b.held, deps({ requested, clock: later }, w));
    expect(three.counts).toMatchObject({ plansRequested: 1, plansSuppressed: 0 });
    // A case whose requested steps change is written at once, within the floor.
    const id = one.seeds[0]?.case_id as string;
    expect(requested.admits(id, "other steps", later() + 1_000)).toBe(true);
  });

  it("gives the same credential the same case id in every cycle", async () => {
    const a = cycle([MINT(T0)]);
    const b = cycle([MINT(T0 + 600_000, "other")]);
    const one = await handOffLaneHits(a.hits, a.held, deps());
    const two = await handOffLaneHits(b.hits, b.held, deps({ cycleId: "20261020T081000Z-00000001" }));
    expect(one.seeds[0]?.case_id).toMatch(/^[0-9a-f]{64}$/);
    expect(two.seeds[0]?.case_id).toBe(one.seeds[0]?.case_id);
  });

  it("joins hits on one lineage into one case, and keeps two callers apart", async () => {
    const bob = USER("bob", "AKIABOB0000000000001");
    const { held, hits } = cycle([MINT(T0), MINT(T0 + 1000, "carol"), { ...MINT(T0 + 2000, "dave"), who: bob }]);
    expect(hits).toHaveLength(3);
    const out = await handOffLaneHits(hits, held, deps());
    expect(out.seeds).toHaveLength(2);
    expect(out.seeds.map((s) => s.seed_refs.length).sort()).toEqual([1, 2]);
  });

  it("counts what is past the seed budget and leaves it for the tick", async () => {
    const bob = USER("bob", "AKIABOB0000000000001");
    const { held, hits } = cycle([MINT(T0), { ...MINT(T0 + 2000, "dave"), who: bob }]);
    const out = await handOffLaneHits(hits, held, deps({ seedsMax: 1 }));
    expect(out.counts.casesSeeded).toBe(1);
    expect(out.counts.budgetStops).toBe(1);
  });

  it("never targets Warden's own principal, and a session's target is its issuing role", async () => {
    const scanner = ROLE("Wardensec-Scanner");
    const { held, hits } = cycle([{ ...MINT(T0), who: scanner }]);
    const out = await handOffLaneHits(hits, held, deps());
    const r = out.cases[0]?.plan_request;
    for (const item of r?.requests ?? []) expect(JSON.stringify(item.target)).not.toContain("Wardensec-Scanner");
    expect(out.counts.plansRequested).toBe((r?.requests.length ?? 0) > 0 ? 1 : 0);
  });

  it("counts a hit whose event it does not hold, and a failed write, without throwing", async () => {
    const { held, hits } = cycle([MINT(T0)]);
    const ghost: ScopedLaneHit = {
      account: ACCT,
      rule: "LR-03",
      severity: "high",
      eventId: "00000000-0000-4000-8000-0000000fffff",
    };
    const failing: LaneProposalStore = {
      getBytes: async () => null,
      putBytesOnce: () => Promise.reject(new Error("denied")),
    };
    const out = await handOffLaneHits([...hits, ghost], held, deps({ writer: failing }));
    expect(out.unreadable).toBe(1);
    expect(out.counts.plansRequested).toBe(0);
    expect(out.writeFailed).toBe(out.cases.filter((c) => (c.plan_request?.requests.length ?? 0) > 0).length);
  });

  it("holds the cycle's events to a ceiling, oldest first", () => {
    const held = new CycleEvents(2);
    const evs = [MINT(T0), MINT(T0 + 1), MINT(T0 + 2)].map(event);
    for (const e of evs) held.add(e);
    expect(held.size).toBe(2);
    expect(held.event(ACCT, (evs[0] as TrailEvent).eventId)).toBeUndefined();
    expect(held.event(ACCT, (evs[2] as TrailEvent).eventId)).toBe(evs[2]);
  });

  it("is code only: no model, agent or network module is imported", () => {
    const src = readFileSync(new URL("./seeds.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1] as string);
    expect(imports.filter((i) => /\/(llm|agent|broker|awslite|net)\//.test(i) || i.startsWith("node:"))).toEqual([]);
  });
});

describe("the cycle's arrivals", () => {
  it("keeps the newest arrival of an event admitted again after a failed write", () => {
    const held = new CycleEvents();
    const e = event(MINT(T0));
    held.add(e, { sentMs: 1, objectKey: "events/2026/10/20/08/20261020T080000Z-0a1b2c3d-0001.ndjson.gz" });
    held.add(e, { sentMs: 1, objectKey: "events/2026/10/20/08/20261020T080000Z-0a1b2c3d-0002.ndjson.gz" });
    expect(held.size).toBe(1);
    expect(held.objectOf(e)).toBe("events/2026/10/20/08/20261020T080000Z-0a1b2c3d-0002.ndjson.gz");
    expect(held.sentOf(e)).toBe(1);
  });
});
