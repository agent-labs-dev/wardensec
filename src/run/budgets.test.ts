import { getEventListeners } from "node:events";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { limitsOf } from "../collectors/budget.js";
import { kernelDefaultPolicy } from "../config/ledger-policy.js";
import { NAMEFORM_OPS_PER_RUN } from "../normalise/nameform.js";
import { WEBHOOK_TIMEOUT_MS } from "../witness/courier/webhook.js";
import {
  Deadline,
  DeadlineExceeded,
  OP_BUDGETS,
  POST_ARTEFACTS_MS,
  POST_SENDS_MS,
  POST_WALL_MS,
  STEP_NAMES,
  stepBudgets,
  totalWallMs,
  underDeadline,
} from "./budgets.js";
import { corpusOf, nameFormFacts, nameFormPass, nameRef } from "./collect.js";
import type { Composition } from "./composition.js";
import { STEP_REGISTRY } from "./steps/registry.js";

// The scan's limits as the run reads them: from the policy, here the release's defaults.
const limits = limitsOf(kernelDefaultPolicy().policy);

describe("stepBudgets", () => {
  // a full scan of 11,025 evidence items breached the 2 s render wall; the render's breach never degrades the run.
  it("gives the render a wall sized for a full estate, and its breach continues the run", () => {
    const render = stepBudgets(limits).find((s) => s.name === "render");
    expect(render?.wall_ms).toBe(20_000);
    expect(render?.on_breach).toBe("continue");
  });
  // the run has no model step; nothing waits on a model call.
  it("has no model step", () => {
    expect(stepBudgets(limits).map((s) => s.name)).not.toContain("model");
    expect(STEP_NAMES as readonly string[]).not.toContain("model");
  });

  // The graph step comes before rules, the investigate step after rules (phase A, 180 s, continue: it never degrades the
  // run), the learn step after late meta, the cases step before render and the agents step after persist_post,
  // and the vulns step after collect_k8s: eighteen steps.
  it("lists the eighteen run steps in order with their wall budgets and breach effects", () => {
    const b = stepBudgets(limits);
    expect(b.map((s) => s.name)).toEqual([...STEP_NAMES]);
    expect(b.map((s) => s.step)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);
    expect(b.map((s) => s.wall_ms)).toEqual([
      2_000,
      20_000,
      // scope: a breach fails the run, so its sequential state reads get two minutes.
      120_000,
      // the model step's wall is gone, so collect has back the five seconds it lent late meta.
      600_000,
      45_000,
      // Change checks skip the full scan's vulnerability matching; scope, learn and cases hold the rest of its wall.
      10_000,
      15_000,
      5_000,
      // the graph step.
      30_000,
      // the rules step: a measure, noted when passed; the run stops waiting for it at this wall and its grace.
      20_000,
      180_000,
      5_000,
      30_000,
      // the cases step.
      30_000,
      20_000,
      POST_WALL_MS,
      // the agents inherit the retired model step's 405 s.
      405_000,
      null,
    ]);
    // The subject changed: the step holds no sink call open. It writes the artefacts and then sends, so
    // its budget covers both phases in sequence, with room for more than one webhook at its own timeout, and stays
    // where it stood.
    expect(POST_WALL_MS).toBe(POST_ARTEFACTS_MS + POST_SENDS_MS);
    expect(POST_SENDS_MS).toBeGreaterThan(2 * WEBHOOK_TIMEOUT_MS);
    expect(POST_WALL_MS).toBe(68_000);
    expect(b.map((s) => s.on_breach)).toEqual([
      "exit",
      "continue",
      "fail",
      "partial",
      "partial",
      // a vulns breach never degrades the run.
      "continue",
      "degraded",
      "degraded",
      "continue",
      // the rules step: a late return is a note on a run that keeps its state.
      "note",
      "continue",
      "continue",
      "degraded",
      "continue",
      "continue",
      "failed_post",
      "continue",
      "none",
    ]);
    // The published run, through its record and post, stays inside 20 minutes. agents step runs after the post,
    // so the whole pod, agents included, stays inside the Job's one-hour deadline
    // (charts/wardensec/templates/cronjobs.yaml activeDeadlineSeconds).
    const published = b.slice(0, b.findIndex((s) => s.name === "persist_post") + 1);
    expect(totalWallMs(published)).toBeLessThanOrEqual(20 * 60 * 1000);
    expect(totalWallMs(b)).toBeLessThanOrEqual(60 * 60 * 1000);
    const full = stepBudgets(limits, "full");
    expect(full.find((s) => s.name === "cases")?.wall_ms).toBe(30_000);
    expect(full.find((s) => s.name === "vulns")?.wall_ms).toBe(150_000);
  });

  it("carries the configured count and byte limits into steps 3 and 14 (render)", () => {
    const b = stepBudgets(limits);
    expect(b[3]?.limits).toEqual({
      api_calls_per_account: 25000,
      region_concurrency: 4,
      bytes_per_collector: 209715200,
    });
    expect(b[8]?.limits).toEqual({});
    expect(b[9]?.limits).toEqual({});
    expect(b[10]?.limits).toEqual({});
    expect(b[11]?.limits).toEqual({});
    expect(b[12]?.limits).toEqual({});
    expect(b[13]?.limits).toEqual({});
    expect(b[14]?.limits).toEqual({ payload_bytes: 32768, payloads: 2 });
    // the limits are the signed budget.* rows (the release's defaults here), never config.yaml's.
    const t = stepBudgets({ ...limits, api_calls_per_account: 100, region_concurrency: 2 });
    expect(t[3]?.limits.api_calls_per_account).toBe(100);
  });
});

describe("Deadline and underDeadline", () => {
  beforeEach(() => vi.useFakeTimers({ now: Date.UTC(2026, 8, 8, 6, 0, 0) }));
  afterEach(() => vi.useRealTimers());

  it("fires its signal at the wall budget and reports remaining time", async () => {
    const d = new Deadline("scope", 1000);
    expect(d.signal.aborted).toBe(false);
    expect(d.remaining()).toBe(1000);
    await vi.advanceTimersByTimeAsync(600);
    expect(d.remaining()).toBe(400);
    expect(d.breached).toBe(false);
    await vi.advanceTimersByTimeAsync(400);
    expect(d.signal.aborted).toBe(true);
    expect(d.signal.reason).toBeInstanceOf(DeadlineExceeded);
    expect(d.breached).toBe(true);
    expect(d.remaining()).toBe(0);
    d.dispose();
    const open = new Deadline("exit", null);
    expect(open.remaining()).toBe(Number.POSITIVE_INFINITY);
    await vi.advanceTimersByTimeAsync(10_000_000);
    expect(open.signal.aborted).toBe(false);
    expect(open.breached).toBe(false);
  });

  it("keeps the process alive while a deadline or its grace period is armed (referenced timers)", async () => {
    vi.useRealTimers();
    const spy = vi.spyOn(globalThis, "setTimeout");
    const d = new Deadline("scope", 60_000);
    const armed = spy.mock.results[spy.mock.results.length - 1];
    if (armed === undefined) throw new Error("no timer armed");
    expect((armed.value as NodeJS.Timeout).hasRef()).toBe(true);
    d.dispose();
    await expect(
      underDeadline(new Deadline("scope", 10), () => new Promise<never>(() => undefined), 20),
    ).rejects.toBeInstanceOf(DeadlineExceeded);
    for (const r of spy.mock.results) expect((r.value as NodeJS.Timeout).hasRef()).toBe(true);
    spy.mockRestore();
  });

  it("propagates a parent abort (Job termination) into the step signal", () => {
    const parent = new AbortController();
    const d = new Deadline("collect_aws", 1000, undefined, parent.signal);
    parent.abort(new Error("SIGTERM"));
    expect(d.signal.aborted).toBe(true);
    const already = new Deadline("collect_aws", 1000, undefined, parent.signal);
    expect(already.signal.aborted).toBe(true);
    d.dispose();
    already.dispose();
  });

  it("returns the stage value in time, breached when late, and gives up after the grace period", async () => {
    const fast = await underDeadline(new Deadline("diff", 1000), () => Promise.resolve("ok"));
    expect(fast).toEqual({ value: "ok", breached: false });

    // Honours the signal: hands back a partial result inside the grace window.
    const polite = underDeadline(
      new Deadline("collect_aws", 1000),
      (signal) =>
        new Promise<string>((resolve) => {
          signal.addEventListener("abort", () => setTimeout(() => resolve("partial"), 100), { once: true });
        }),
      500,
    );
    await vi.advanceTimersByTimeAsync(1100);
    expect(await polite).toEqual({ value: "partial", breached: true });

    // Ignores the signal: the runner stops waiting after wall + grace.
    const stuck = underDeadline(new Deadline("rules", 1000), () => new Promise<never>(() => undefined), 500);
    const settled = stuck.then(
      () => "resolved",
      (e: unknown) => e,
    );
    await vi.advanceTimersByTimeAsync(1499);
    let done = false;
    void settled.then(() => {
      done = true;
    });
    await Promise.resolve();
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const e = await settled;
    expect(e).toBeInstanceOf(DeadlineExceeded);
    expect((e as DeadlineExceeded).step).toBe("rules");
    expect((e as DeadlineExceeded).wall_ms).toBe(1000);
  });

  it("passes through stage failures and a null wall budget", async () => {
    await expect(underDeadline(new Deadline("rules", 1000), () => Promise.reject(new Error("boom")))).rejects.toThrow(
      "boom",
    );
    expect(await underDeadline(new Deadline("exit", null), () => Promise.resolve(1))).toEqual({
      value: 1,
      breached: false,
    });
  });

  it("disposes parent abort listeners on synchronous stage throws and untimed budgets", async () => {
    const parent = new AbortController();
    await expect(
      underDeadline(new Deadline("scope", 1000, undefined, parent.signal), () => {
        throw new Error("sync boom");
      }),
    ).rejects.toThrow("sync boom");
    expect(getEventListeners(parent.signal, "abort")).toHaveLength(0);

    expect(
      await underDeadline(new Deadline("exit", null, undefined, parent.signal), () => Promise.resolve("ok")),
    ).toEqual({ value: "ok", breached: false });
    expect(getEventListeners(parent.signal, "abort")).toHaveLength(0);
  });

  it("bounds settleBeforeCutoff with hardSignal and disposes stage timers immediately on hard stop", async () => {
    vi.useFakeTimers();
    const parent = new AbortController();
    const hardStop = new AbortController();
    const neverSettlingCommit = new Promise<void>(() => undefined);
    const deadline = new Deadline("persist_post", 68_000, undefined, parent.signal);
    const pending = underDeadline(
      deadline,
      () => new Promise<never>(() => undefined),
      5_000,
      () => neverSettlingCommit,
      hardStop.signal,
    ).catch((e) => e);

    parent.abort(new Error("SIGTERM"));
    await vi.advanceTimersByTimeAsync(5_000);
    // Still waiting inside settleBeforeCutoff, so the 68 s stage timer is still armed.
    expect(vi.getTimerCount()).toBeGreaterThan(0);

    hardStop.abort(new Error("ShutdownTimeout"));
    // Synchronous disposal on hardStop clears the stage timer immediately.
    expect(vi.getTimerCount()).toBe(0);
    const err = await pending;
    expect(err).toBeInstanceOf(DeadlineExceeded);
    expect(vi.getTimerCount()).toBe(0);
    expect(getEventListeners(parent.signal, "abort")).toHaveLength(0);
    expect(getEventListeners(hardStop.signal, "abort")).toHaveLength(0);
  });
});

// (W20): nameform.ops_per_run is the normalise step's budget row, and the corpus pass stops a flood at it.
describe("the name-form budget row", () => {
  it("is the detector's constant, and the normalise step's registry line names it", () => {
    expect(OP_BUDGETS.nameform_ops).toBe(NAMEFORM_OPS_PER_RUN);
    expect(STEP_REGISTRY.find((s) => s.name === "normalise")?.budgets).toEqual(["nameform_ops"]);
  });

  it("stops a flood of new names at the budget, reports what it spent, and names the creators for NAMEFORM_BOUNDED", () => {
    const c = {} as Composition;
    const corpus = corpusOf(c);
    for (let i = 0; i < 1_000; i++) corpus.addExisting(`team-role-${String(i).padStart(5, "0")}`);
    const events = Array.from({ length: 300 }, (_, i) => {
      const tid = `t${String(i).padStart(5, "0")}`;
      corpus.addNew(nameRef(tid, "roleName"), `team-rale-${String(i).padStart(5, "0")}`, i < 200 ? "mallory" : "bob");
      return { tid, event_name: "CreateRole", request: {} } as never;
    });
    const { pass, events: out } = nameFormPass(c, events, 2_500);
    expect(pass.partial).toBe(true);
    expect(pass.ops).toEqual({ budget: "nameform_ops", used: pass.ops.used, limit: 2_500 });
    expect(pass.ops.used).toBeLessThanOrEqual(2_500);
    expect(pass.marked).toBe(
      out.filter((e) => (e as { request: Record<string, unknown> }).request["roleName.form"] === "mimics_existing")
        .length,
    );
    expect(pass.marked).toBeLessThan(300);
    expect(nameFormFacts(pass)).toEqual({
      nameform_ops_used: pass.ops.used,
      nameform_ops_limit: 2_500,
      top_1: "mallory",
      top_2: "bob",
    });
    // The corpus is dropped with the pass: nothing of the names outlives the step.
    expect(nameFormPass(c, events).pass.ops.used).toBe(0);
  });
});
