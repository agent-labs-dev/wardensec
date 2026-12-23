import { describe, expect, it } from "vitest";
import { terminalNoticeHtml } from "../../console/routes/defend.js";
import { planTerminalDraft } from "../../notify/case-notice.js";
import { escHtml } from "../../render/html-escape.js";
import { PLAN_STEP_OUTCOMES, PLAN_STOPS, type PlanStepOutcome, type PlanStop } from "../parse.js";
import { hashOf, makePlan, PlanWorld, type StepSpec } from "../testing/plan-world.js";
import { executeTranche } from "./execute.js";
import type { ResponsePlan } from "./records.js";
import {
  deliverTerminal,
  readTerminalNotice,
  type TerminalNotice,
  type TerminalPorts,
  terminalNotice,
  terminalNoticeKey,
} from "./terminal.js";

// ("Never silent"): every signed plan ends in exactly one terminal notice, sent at once, in the same words on the
// console's plan page. Enumerated over every step outcome and every stop reason.

const EXPIRES = "2026-10-21T12:13:00Z";
const AFTER = Date.parse(EXPIRES) + 1_000;

/** A store whose put is write-once, and a publish that counts. */
function ports(): TerminalPorts & { published: TerminalNotice[]; objects: Map<string, Buffer> } {
  const objects = new Map<string, Buffer>();
  const published: TerminalNotice[] = [];
  return {
    objects,
    published,
    putOnce: (rel, body) => {
      if (objects.has(rel)) return Promise.resolve(false);
      objects.set(rel, body);
      return Promise.resolve(true);
    },
    get: (rel) => Promise.resolve(objects.get(rel) ?? null),
    publish: (n) => {
      published.push(n);
      return Promise.resolve();
    },
  };
}

/** Runs a three-step plan whose second step ends as `outcome` (or is stopped by `stop`), to its end. */
async function world(outcome: PlanStepOutcome | null, stop: PlanStop | null) {
  const specs: StepSpec[] = [{ actor: "a/x1" }, { actor: "a/x2" }, { actor: "a/x3" }];
  const plan = makePlan(specs, { expires_at: EXPIRES });
  const plan_hash = hashOf(plan);
  const w = new PlanWorld(plan);
  if (outcome === "already") {
    w.effects.set("2/0", true);
    w.effects.set("2/1", true);
  } else if (outcome === "target_gone") w.identities.set(2, null);
  else if (outcome === "target_changed") w.identities.set(2, "id-recreated");
  else if (outcome === "class_rose") w.rises.set(2, "crown_jewel_account");
  else if (outcome === "protected_now") w.protections.set(2, "protected_customer");
  else if (outcome === "failed") w.errors.set(2, new Map([["attach_role_policy", "AccessDenied"]]));
  else if (outcome === "held_cap") w.limits = { ...w.limits, live_items: 1 };
  else if (outcome === "not_started") w.stopAfter = { started: 1, reason: "enclave_unhealthy" };
  else if (outcome === "expired") w.t = AFTER;
  const ledger = await w.ledger();
  if (stop === "paused") await ledger.append({ kind: "paused", pause: { by: "keeper" } });
  else if (stop !== null) w.stopAfter = { started: 1, reason: stop };
  const x = { plan, plan_hash, tranche: "now" as const, steps: [1, 2, 3], apply_ms: w.t };
  const ctx = w.context(ledger);
  if (outcome === "not_confirmed") {
    const readBack = ctx.hands.readBack;
    if (!readBack) throw new Error("plan fixture needs whole-item read-back");
    ctx.hands.readBack = (hash, calls) =>
      calls.some((call) => call.item === 2) ? Promise.resolve(false) : readBack(hash, calls);
  }
  await executeTranche(ctx, x, w.entries());
  // Later sweeps: a held step is tried again until the plan expires, then it is expired.
  w.t = AFTER;
  await executeTranche(w.context(await w.ledger()), x, w.entries());
  return { plan, plan_hash, w };
}

const notice = (plan: ResponsePlan, plan_hash: string, w: PlanWorld, now = AFTER) =>
  terminalNotice({ plan, plan_hash, entries: w.entries(), signed: true, now, heartbeat_age_s: 10 });

const cases: { outcome: PlanStepOutcome | null; stop: PlanStop | null }[] = [
  ...PLAN_STEP_OUTCOMES.map((outcome) => ({ outcome, stop: null })),
  ...PLAN_STOPS.map((stop) => ({ outcome: null, stop })),
];

describe("one terminal notice per signed plan", () => {
  it("covers every step outcome and every stop reason", () => {
    expect(cases).toHaveLength(PLAN_STEP_OUTCOMES.length + PLAN_STOPS.length);
  });

  for (const c of cases) {
    it(`${c.outcome ?? `stop ${c.stop}`}: exactly one notice, and the plan page agrees`, async () => {
      const { plan, plan_hash, w } = await world(c.outcome, c.stop);
      const n = notice(plan, plan_hash, w);
      expect(n, "at rest").not.toBeNull();
      const t = n as TerminalNotice;
      expect(["complete", "partial", "failed", "expired_unexecuted"]).toContain(t.state);
      // Every step not contained has its own line with its words; a contained plan says so.
      if (t.state === "complete") expect(t.contained).toBe(3);
      else expect(t.lines.filter((l) => /^\(\d\) /.test(l)).length).toBe(3 - t.contained);

      const p = ports();
      for (let k = 0; k < 3; k++) await deliverTerminal(p, notice(plan, plan_hash, w) as TerminalNotice);
      expect(p.published).toHaveLength(1);
      // The page reads the stored record: the same lines, in order, as text.
      const stored = readTerminalNotice(p.objects.get(terminalNoticeKey(plan_hash)) ?? null, plan_hash);
      expect(stored?.lines).toEqual(t.lines);
      const html = terminalNoticeHtml(stored as TerminalNotice);
      const text = [...html.matchAll(/<p>([^<]*)<\/p>/g)].map((m) => m[1]);
      expect(text).toEqual(t.lines.map((l) => escHtml(l)));
      if (c.outcome === "not_confirmed") {
        expect(t.contained).toBe(2);
        expect(text[0]).toContain("partly contained, 2 of 3 signed steps");
        expect(text[1]).toBe("Steps not confirmed: 1.");
      }
      // The mail is the same words, only wrapped.
      const mail = planTerminalDraft(t);
      expect(mail.lines.join(" ").replace(/\s+/g, " ")).toBe(t.lines.join(" ").replace(/\s+/g, " "));
      expect(mail.lines.join(" ")).not.toMatch(/https?:|arn:aws|444455556666/);
    });
  }

  it("is not sent while the plan is still running, nor for a plan nobody signed", async () => {
    const plan = makePlan([{}, {}], { expires_at: EXPIRES });
    const plan_hash = hashOf(plan);
    const w = new PlanWorld(plan);
    w.limits = { ...w.limits, live_items: 1 };
    await executeTranche(
      w.context(await w.ledger()),
      { plan, plan_hash, tranche: "now", steps: [1, 2], apply_ms: w.t },
      w.entries(),
    );
    expect(notice(plan, plan_hash, w, w.t)).toBeNull();
    expect(terminalNotice({ plan, plan_hash, entries: w.entries(), signed: false, now: AFTER })).toBeNull();
  });

  it("says expired_unexecuted, with why, for a signed plan the verifier never started", () => {
    const plan = makePlan([{}], { expires_at: EXPIRES });
    const plan_hash = hashOf(plan);
    const before = terminalNotice({ plan, plan_hash, entries: [], signed: true, now: AFTER - 5_000 });
    expect(before).toBeNull();
    const down = terminalNotice({ plan, plan_hash, entries: [], signed: true, now: AFTER, heartbeat_age_s: 900 });
    expect(down?.state).toBe("expired_unexecuted");
    expect(down?.lines[0]).toMatch(/Defend had not checked in/);
    const up = terminalNotice({ plan, plan_hash, entries: [], signed: true, now: AFTER, heartbeat_age_s: 20 });
    expect(up?.lines[0]).toMatch(/Defend did not start the plan before it expired/);
  });

  it("offers the remainder when the case grew after the signature", async () => {
    const { plan, plan_hash, w } = await world("applied", null);
    const n = terminalNotice({ plan, plan_hash, entries: w.entries(), signed: true, now: AFTER, grew_by: 2 });
    expect(n?.lines).toEqual([
      `Plan ${plan_hash.slice(0, 12)} for case k-cccccccc: contained 3 of 3 signed steps.`,
      "The case grew by 2 actors after you signed; one touch contains them. Open the case's current plan in the console.",
    ]);
  });

  it("publishes the stored record again only when a crash left it unmarked", async () => {
    const { plan, plan_hash, w } = await world("failed", null);
    const n = notice(plan, plan_hash, w) as TerminalNotice;
    const p = ports();
    const crashing: TerminalPorts = {
      ...p,
      putOnce: (rel, b) => (rel.endsWith(".sent") ? Promise.reject(new Error("crash")) : p.putOnce(rel, b)),
    };
    expect(await deliverTerminal(crashing, n)).toBe("failed");
    expect(await deliverTerminal(p, n)).toBe("sent");
    expect(await deliverTerminal(p, n)).toBe("already");
    expect(p.published).toHaveLength(2);
    expect(p.published[1]).toEqual(p.published[0]);
  });
});
