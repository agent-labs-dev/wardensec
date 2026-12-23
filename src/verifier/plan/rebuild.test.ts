import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { STEP_IDS } from "../sweep.js";
import { ACCOUNT, hashOf, makePlan, PlanWorld } from "../testing/plan-world.js";
import { executeTranche } from "./execute.js";
import { planDifferences, readCurrentPlan } from "./rebuild.js";
import {
  currentPlanBytes,
  currentPlanKey,
  grownActors,
  MAX_REBUILDS_PER_WAKE,
  type OpenCase,
  PLAN_WAKE_BUDGET_MS,
  type PlanWakePorts,
  planWake,
  REBUILD_TOP,
  rebuildQueue,
} from "./rebuild-wake.js";
import type { ResponsePlan, Step } from "./records.js";

// (items 1 and 3): verifier-plan rebuilds an open case's expired unsigned plan when a keeper opens the case, the plan
// or a notice, and in the background for the three highest-ranked open cases, never delaying the act function; notices
// name the current plan; the remainder is built when a signed plan is terminal and the case grew.

const NOW = Date.parse("2026-10-21T12:30:00Z");
const PLAN_ID = "01JABCDEFGHJKMNPQRSTVWXYZ0";
const hex = (c: string): string => c.repeat(64);
const open = (id: string, rank: number, o: Partial<OpenCase["current"] & object> | null = {}): OpenCase => ({
  case_id: hex(id),
  rank,
  current: o === null ? null : { changed: true, expires_at: "2026-10-21T12:13:00Z", signed: false, ...(o as object) },
});

describe("which cases are rebuilt", () => {
  const cases = [open("a", 4), open("b", 0), open("c", 1), open("d", 2), open("e", 3)];

  it("takes the cases approvers opened first, then the three highest-ranked, each once", () => {
    expect(REBUILD_TOP).toBe(3);
    expect(rebuildQueue(cases, [hex("a"), hex("c")], NOW)).toEqual([hex("a"), hex("c"), hex("b"), hex("d")]);
    expect(rebuildQueue(cases, [], NOW)).toEqual([hex("b"), hex("c"), hex("d")]);
  });

  it("rebuilds only an expired plan nobody signed", () => {
    const mixed = [
      open("b", 0, { signed: true }),
      open("c", 1, { expires_at: "2026-10-21T12:45:00Z" }),
      open("d", 2, null),
      open("e", 3),
    ];
    expect(rebuildQueue(mixed, [hex("b"), hex("c"), hex("d"), hex("e")], NOW)).toEqual([hex("e")]);
    expect(rebuildQueue(mixed, ["not-a-case"], NOW)).toEqual([]);
  });

  it("never churns an unchanged top case but accepts a new view after expiry", () => {
    const same = open("a", 0, { changed: false });
    expect(rebuildQueue([same], [], NOW)).toEqual([]);
    expect(rebuildQueue([same], [same.case_id], NOW)).toEqual([same.case_id]);
  });

  it("bounds one wake, however many cases approvers opened", () => {
    const many = Array.from({ length: 200 }, (_, i) => ({
      ...open("a", i),
      case_id: i.toString(16).padStart(64, "0"),
    }));
    expect(
      rebuildQueue(
        many,
        many.map((c) => c.case_id),
        NOW,
      ),
    ).toHaveLength(MAX_REBUILDS_PER_WAKE);
  });
});

describe("one wake of verifier-plan", () => {
  function ports(o: Partial<PlanWakePorts> = {}): PlanWakePorts & { built: [string, string | null][] } {
    const built: [string, string | null][] = [];
    return {
      built,
      openCases: () => Promise.resolve([open("b", 0), open("c", 1, { signed: true })]),
      viewed: () => Promise.resolve([]),
      build: (id, rem) => {
        built.push([id, rem]);
        return Promise.resolve(PLAN_ID);
      },
      terminalPlans: () => Promise.resolve([]),
      ...o,
    };
  }

  it("rebuilds the stale unsigned plans and builds the remainder of a terminal plan whose case grew", async () => {
    const plan = makePlan([{ actor: "a/x1" }, { actor: "a/x2" }]);
    const p = ports({
      terminalPlans: () =>
        Promise.resolve([
          { plan, plan_hash: hashOf(plan), case_actors: ["a/x1", "a/x2", "a/x9"], remainder_built: false },
          { plan, plan_hash: hashOf(plan), case_actors: ["a/x1"], remainder_built: false },
          { plan, plan_hash: hashOf(plan), case_actors: ["a/x7"], remainder_built: true },
        ]),
    });
    const r = await planWake(p, () => NOW);
    expect(r.rebuilt).toEqual([hex("b")]);
    expect(p.built).toEqual([
      [hex("b"), null],
      [plan.case_id, plan.plan_id],
    ]);
    expect(r.remainders).toEqual([PLAN_ID]);
    expect(grownActors(plan, ["a/x1", "a/x9", "a/x9", "a/x3"])).toEqual(["a/x3", "a/x9"]);
  });

  it("stops starting work at its budget and counts what is left", async () => {
    let t = NOW;
    const cases = Array.from({ length: 3 }, (_, i) => open(String(i + 1), i));
    const p = ports({
      openCases: () => Promise.resolve(cases),
      build: () => {
        t += PLAN_WAKE_BUDGET_MS;
        return Promise.resolve(PLAN_ID);
      },
    });
    const r = await planWake(p, () => t);
    expect(r.rebuilt).toHaveLength(1);
    expect(r.left).toBe(2);
  });

  it("a port that fails skips its piece, never the wake", async () => {
    const p = ports({ viewed: () => Promise.reject(new Error("unread")), build: () => Promise.reject(new Error("x")) });
    const r = await planWake(p, () => NOW);
    expect(r).toEqual({ rebuilt: [], remainders: [], left: 0 });
  });
});

describe("rebuilding never delays a signed plan's execution", () => {
  it("is no step of the action function's sweep, and the action path imports none of it", () => {
    expect(STEP_IDS.some((id) => /rebuild|plan_wake/.test(id))).toBe(false);
    const src = (f: string): string => readFileSync(join(import.meta.dirname, "..", f), "utf8");
    for (const f of ["sweep.ts", "tick.ts", "reconcile.ts", "plan/execute.ts", "plan/precheck.ts", "plan/retry.ts"]) {
      expect(src(f), f).not.toMatch(/from "\.{1,2}\/(plan\/)?rebuild(?:-wake)?\.js"/);
    }
    // The act entry calls the sweep; only the plan entry calls planWake.
    const main = src("main.ts");
    const handler = main.slice(
      main.indexOf("export async function handler"),
      main.indexOf("export async function intake"),
    );
    expect(handler).not.toContain("planWake");
    expect(main.slice(main.indexOf("export async function plan"))).toContain("planWake");
  });

  it("a signed waiting step runs to its end while a wake with many cases is still building", async () => {
    const many = Array.from({ length: 500 }, (_, i) => ({
      ...open("a", i),
      case_id: i.toString(16).padStart(64, "0"),
    }));
    let release: () => void = () => undefined;
    const held = new Promise<void>((r) => {
      release = r;
    });
    const wake = planWake(
      {
        openCases: () => Promise.resolve(many),
        viewed: () => Promise.resolve(many.map((c) => c.case_id)),
        build: () => held.then(() => PLAN_ID),
        terminalPlans: () => Promise.resolve([]),
      },
      () => NOW,
    );
    const plan = makePlan([{}, {}, {}]);
    const w = new PlanWorld(plan);
    const r = await executeTranche(
      w.context(await w.ledger()),
      { plan, plan_hash: hashOf(plan), tranche: "now", steps: [1, 2, 3], apply_ms: w.t },
      w.entries(),
    );
    expect(r?.state).toBe("complete");
    release();
    expect((await wake).rebuilt).toHaveLength(MAX_REBUILDS_PER_WAKE);
  });
});

describe("the current plan", () => {
  it("is one pointer per case that names the newest plan, read strictly", () => {
    const id = hex("a");
    expect(currentPlanKey(id)).toBe(`defend/plans/current/${id}.json`);
    expect(readCurrentPlan(id, currentPlanBytes(id, PLAN_ID))).toBe(PLAN_ID);
    expect(readCurrentPlan(hex("b"), currentPlanBytes(id, PLAN_ID))).toBe(null);
    expect(readCurrentPlan(id, Buffer.from(`{"case_id":"${id}","plan_id":"${PLAN_ID}","v":1,"x":1}`))).toBe(null);
    expect(readCurrentPlan(id, null)).toBe(null);
    expect(() => currentPlanKey("../x")).toThrow();
  });
});

describe("the differences an approver reads when a signature arrives seconds late", () => {
  const plan = makePlan([{}, {}]);
  const step = (s: Step, o: Partial<Step>): Step => ({ ...s, ...o }) as Step;

  it("says nothing differs, or names each added, dropped and re-held step", () => {
    expect(planDifferences(plan, plan)).toEqual(["No step differs."]);
    const [one, two] = plan.steps as [Step, Step];
    const other = makePlan([{ target: "r9" }]).steps[0] as Step;
    const rebuilt: ResponsePlan = { ...plan, steps: [step(one, { tranche: "held" }), step(other, { n: 2 })] };
    expect(planDifferences(plan, rebuilt)).toEqual([
      `Added: Contain role: role ‹r9› in ${ACCOUNT}.`,
      `No longer in the plan: Contain role: role ‹r2› in ${ACCOUNT}.`,
      `Now held for a second approver: Contain role: role ‹r1› in ${ACCOUNT}.`,
    ]);
    expect(two.n).toBe(2);
  });
});
