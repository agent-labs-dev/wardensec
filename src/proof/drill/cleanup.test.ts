import { describe, expect, it, vi } from "vitest";
import { DAY, HOUR } from "../../testing/authority-ledger.js";
import { drill } from "./__fixtures__/drill-runs.js";
import { DENY_ALL, HUB, REGION } from "./__fixtures__/drill-world.js";
import { cleanup } from "./cleanup.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Cleanup against the world: it deletes only what IAM lists under the run's own path with the script's decoy names
// (never what a file names), never takes Warden's deny-all off, waits with a reason when an act or the organisation's
// hold stands in the way, and proves the end state from IAM's listings, the stack's status and CloudTrail's deletes.

describe("cleanup after every act was undone", () => {
  it("deletes keys, users, roles and the stack, and proves it", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const c = await d.clean();
    expect(c).toMatchObject({ state: "done", made: 25, removed: 25, waiting: [] });
    expect(c.proof).toMatchObject({
      listed_under_path: [],
      stack_status: "DELETE_COMPLETE",
      deletes_recorded: 25,
      stack_objects_deleted: true,
    });
    expect(d.w.users.has("alice")).toBe(true);
    expect(d.w.users.get("alice")?.keys).toHaveLength(1);
    expect(d.w.roles.has("deploy-pipeline")).toBe(true);
  });

  it("is idempotent: run again, it deletes nothing new and proves the same end", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    await d.clean();
    const before = d.w.trailLog.filter((e) => /^Delete/.test(e.eventName)).length;
    const again = await d.clean();
    expect(again).toMatchObject({ state: "done", removed: 25 });
    expect(d.w.trailLog.filter((e) => /^Delete/.test(e.eventName)).length).toBe(before);
  });
});

describe("cleanup while Warden's acts stand", () => {
  it("deletes the deactivated keys, leaves held users and roles with the act's box end, and never detaches the deny-all", async () => {
    const d = await drill({ defend: "on" });
    const c = await d.clean();
    expect(c.state).toBe("waiting");
    expect(c.removed).toBe(0);
    const held = c.waiting.filter((x) => x.reason === "act_in_force");
    expect(held).toHaveLength(15);
    for (const x of held) expect(x.until).not.toBeNull();
    const user = held.find((x) => x.object.includes(":user/"));
    expect(Date.parse(user?.until as string) - Date.parse(d.run.started_at)).toBeGreaterThan(11 * HOUR);
    for (const [name, u] of d.w.users) if (name !== "alice") expect(u.attached).toEqual([DENY_ALL]);
    expect([...d.w.users.values()].flatMap((u) => u.keys).length).toBe(1);
    expect(d.w.trailLog.some((e) => /^Detach/.test(e.eventName))).toBe(false);
    expect(d.w.roles.has(d.r.names.caller_role)).toBe(true);
  });

  it("finishes once each act ends at its box end", async () => {
    const d = await drill({ defend: "on" });
    expect((await d.clean()).state).toBe("waiting");
    d.w.advance(d.w.t + DAY);
    d.w.undoAll();
    expect(await d.clean()).toMatchObject({ state: "done", removed: 25 });
  });

  it("waits on the organisation's hold when it refuses a key delete on a held user, naming the control", async () => {
    const d = await drill({ defend: "on", hold_refuses_key_delete: true });
    const c = await d.clean();
    const keys = c.waiting.filter((x) => x.reason === "refused_by_your_controls");
    expect(keys).toHaveLength(10);
    expect(keys[0]?.detail).toMatch(/service control policy/);
    const users = c.waiting.filter((x) => x.object.includes(":user/"));
    expect(users.every((x) => x.reason === "act_in_force")).toBe(true);
  });

  it("does not delete the stack while a plan against the caller is in force", async () => {
    const d = await drill({ defend: "on", caller_plan: { sign_after_s: 60, hold_s: 900 } }, "contain", true);
    for (const [name] of d.w.users) d.w.undo(d.r.names.userArn(name));
    for (const [name] of d.w.roles) if (name !== d.r.names.caller_role) d.w.undo(d.r.names.roleArn(name));
    const c = await d.clean();
    expect(c.waiting).toEqual([expect.objectContaining({ object: d.r.names.caller_role_arn, reason: "act_in_force" })]);
    expect(d.w.roles.has(d.r.names.caller_role)).toBe(true);
    d.w.undo(d.r.names.caller_role_arn);
    expect(await d.clean()).toMatchObject({ state: "done", removed: 25 });
  });
});

describe("cleanup never deletes what the run did not make", () => {
  it("leaves an object under the path it did not make, and waits for a person", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    d.w.users.set("stranger", { path: d.r.names.path, boundary: null, attached: [], keys: [] });
    const c = await d.clean();
    expect(c.state).toBe("waiting");
    expect(c.waiting).toEqual([expect.objectContaining({ object: d.r.names.userArn("stranger"), reason: "foreign" })]);
    expect(d.w.users.has("stranger")).toBe(true);
    expect(d.w.roles.has(d.r.names.caller_role)).toBe(true);
  });

  it("never deletes what a foreign entry in the run's log names: a customer's user, key or role, or another stack", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const at = d.run.calls[0]?.at as string;
    const line = (move: string, kind: "user" | "key" | "role", made: string, user: string | null = null) => ({
      move,
      kind,
      session: "s00",
      op: "CreateUser",
      at,
      status: "ok" as const,
      error_code: null,
      error_message: null,
      request_id: "req-foreign",
      made,
      user,
    });
    const run = {
      ...d.run,
      calls: [
        ...d.run.calls,
        line("user-90", "user", `arn:aws:iam::${HUB}:user/alice`),
        line("key-90", "key", "AKIAEXAMPLEALICE0001", "alice"),
        line("role-90", "role", `arn:aws:iam::${HUB}:role/deploy-pipeline`),
      ],
      stack_id: `arn:aws:cloudformation:${REGION}:${HUB}:stack/payments-prod/0f1e2d3c-0000-4000-8000-000000000009`,
    };
    const c = await cleanup(
      { clock: d.w.clock, observer: d.w.observer, stack: d.w.stack, trail: (f, t) => d.w.trail(f, t) },
      d.r.names,
      run,
    );
    expect(c.state).toBe("waiting");
    expect(c.waiting.filter((x) => x.reason === "foreign").map((x) => x.object)).toEqual([
      `arn:aws:iam::${HUB}:user/alice`,
      "AKIAEXAMPLEALICE0001",
      `arn:aws:iam::${HUB}:role/deploy-pipeline`,
      run.stack_id,
    ]);
    expect(d.w.users.get("alice")?.keys).toHaveLength(1);
    expect(d.w.roles.has("deploy-pipeline")).toBe(true);
    const touched = d.w.trailLog.filter(
      (e) => /^Delete/.test(e.eventName) && /alice|deploy-pipeline|payments-prod/.test(JSON.stringify(e)),
    );
    expect(touched).toEqual([]);
    // The run's own decoys were still found in IAM and deleted; its real stack waits for the log to read clean.
    expect([...d.w.users.keys()]).toEqual(["alice"]);
    expect(d.w.roles.has(d.r.names.caller_role)).toBe(true);
  });

  it("never deletes what an edited log entry names: a decoy's line rewritten to a customer's user and key", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const run = {
      ...d.run,
      calls: d.run.calls.map((c) =>
        c.move === "user-03"
          ? { ...c, made: `arn:aws:iam::${HUB}:user/alice` }
          : c.move === "key-03"
            ? { ...c, made: "AKIAEXAMPLEALICE0001", user: "alice" }
            : c,
      ),
    };
    const c = await cleanup(
      { clock: d.w.clock, observer: d.w.observer, stack: d.w.stack, trail: (f, t) => d.w.trail(f, t) },
      d.r.names,
      run,
    );
    expect(c.state).toBe("waiting");
    expect(c.waiting.map((x) => [x.object, x.reason])).toEqual([
      [`arn:aws:iam::${HUB}:user/alice`, "foreign"],
      ["AKIAEXAMPLEALICE0001", "foreign"],
    ]);
    expect(d.w.users.get("alice")?.keys).toEqual([expect.objectContaining({ id: "AKIAEXAMPLEALICE0001" })]);
    // The decoy the edited line hid is still found in IAM and deleted.
    expect(d.w.users.has(d.r.names.decoyUser(3))).toBe(false);
  });

  it("deletes a decoy AWS made but the log missed, found by its name under the run's path", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const run = { ...d.run, calls: d.run.calls.filter((x) => x.move !== "user-02" && x.move !== "key-02") };
    const c = await cleanup(
      { clock: d.w.clock, observer: d.w.observer, stack: d.w.stack, trail: (f, t) => d.w.trail(f, t) },
      d.r.names,
      run,
    );
    expect(c).toMatchObject({ state: "done", made: 23, removed: 23 });
    expect(d.w.users.has(d.r.names.decoyUser(2))).toBe(false);
  });

  it("never deletes a stack that holds anything but the drill's role and boundary", async () => {
    const d = await drill({ defend: "on", stack_holds_extra: true });
    d.w.undoAll();
    const c = await d.clean();
    expect(c.waiting).toEqual([expect.objectContaining({ object: d.r.names.stack, reason: "stack" })]);
    expect(d.w.roles.has(d.r.names.caller_role)).toBe(true);
  });

  it("does not call a delete proven before CloudTrail has it", async () => {
    const d = await drill({ defend: "on" });
    d.w.undoAll();
    const realTrail = d.w.trailLog.slice();
    const c0 = await d.clean();
    expect(c0.state).toBe("done");
    // The same proof read against a trail that has not caught up.
    d.w.trailLog.splice(0, d.w.trailLog.length, ...realTrail);
    const c = await d.clean();
    expect(c.state).toBe("waiting");
    expect(c.waiting.filter((x) => x.reason === "not_recorded")).toHaveLength(26);
  });
});

describe("cleanup of a run that stopped half way", () => {
  it("cleans from the run's journal: the stack id and each call as it was made", async () => {
    const { DrillAuthority, DrillWorld, healthyFacts, renderFor } = await import("./__fixtures__/drill-world.js");
    const { preflight } = await import("./preflight.js");
    const { runDrill } = await import("./run.js");
    const { cleanup } = await import("./cleanup.js");
    const a = new DrillAuthority(true);
    a.signStanding("T1-fresh-key");
    a.signStanding("T2-fresh-identity");
    const r = renderFor(a);
    a.signOrder(r);
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on" }, Date.parse(r.order.not_before) + 600_000);
    let stackId = "";
    const calls: import("./records.js").DrillCall[] = [];
    await runDrill(w, {
      rendered: r,
      mode: "contain",
      gate: async () => preflight(healthyFacts(a, w.t), r),
      live: async () => a.state(w.t).proof_records,
      journal: { stack: (id) => (stackId = id), call: (c) => calls.push(c) },
    });
    expect(stackId).not.toBe("");
    expect(calls).toHaveLength(45);
    const half = calls.slice(0, 20);
    w.undoAll();
    const partial = {
      run: r.names.run,
      mode: "contain" as const,
      stack_id: stackId,
      calls: half,
      readbacks: [],
      probes: [],
      started_at: half[0]?.at as string,
      stopped_at: new Date(w.t).toISOString(),
    };
    const c = await cleanup(
      { clock: w.clock, observer: w.observer, stack: w.stack, trail: (f, t) => w.trail(f, t) },
      r.names,
      partial,
    );
    // What IAM lists under the run's path is deleted, named in the journal or not; the journal only counts.
    expect(c.state).toBe("done");
    expect(c.made).toBe(half.filter((x) => x.status === "ok" && x.kind !== "read").length);
    expect([...w.users.keys()]).toEqual(["alice"]);
    expect([...w.roles.keys()]).toEqual(["deploy-pipeline"]);
    expect(w.users.get("alice")?.keys).toHaveLength(1);
  });
});
