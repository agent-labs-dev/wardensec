import { describe, expect, it, vi } from "vitest";
import { INTENT_ID_RULE } from "../../model/intent-id.js";
import { drill, sealed } from "./__fixtures__/drill-runs.js";
import { measure } from "./measure.js";
import { GLOBAL_REGION } from "./names.js";
import { readTrail } from "./records.js";
import { DrillRefused } from "./refusals.js";
import { type DrillStatement, drillStatementSha256 } from "./statement.js";

// A whole drill in one account in memory (__fixtures__/drill-runs.ts): the signed orders, preflight, the stack, the
// ten sessions, the watch, the records read back, the measurement, the cleanup and its proof, and the statement.

// The licence keys a release ships are replaced by the test key the fixture licence is signed with.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const step = (st: DrillStatement, move: string) => st.steps.find((s) => s.move === move);

describe("a drill with Defend on, everything seen and contained", () => {
  it("runs the 45 moves, measures 25 decoys contained, cleans up and builds the statement", async () => {
    const d = await sealed({ defend: "on" });
    expect(d.c.state).toBe("done");
    expect(d.c.made).toBe(25);
    expect(d.c.removed).toBe(25);
    expect(d.c.proof?.listed_under_path).toEqual([]);
    expect(d.c.proof?.stack_status).toBe("DELETE_COMPLETE");
    expect(d.c.proof?.deletes_recorded).toBe(25);
    const st = d.st;
    expect(st.schema).toBe("wd.proof/2");
    expect(st.drill).toMatchObject({ sessions: 10, reads: 20, users: 10, keys: 10, roles: 5 });
    expect(step(st, "read")).toMatchObject({ made: 20, seen: 20, contained: null });
    for (const k of ["user", "key", "role"]) {
      const s = step(st, k);
      expect(s?.seen).toBe(s?.made);
      expect(s?.contained).toBe(s?.made);
      expect(s?.held_for_a_person).toBe(0);
      expect(s?.median_contained_s).toBe(90);
    }
    expect(step(st, "read")?.first_seen_s).toBeGreaterThan(0);
    expect(st.first_notice_s).not.toBeNull();
    expect(st.other_acts).toBe(0);
    expect(st.defend.caller_plan).toBe("not_signed");
    expect(st.defend.orders.map((o) => o.id)).toEqual(["T1-fresh-key", "T2-fresh-identity"]);
    expect(st.cleanup).toMatchObject({ made: 25, removed: 25 });
    expect(drillStatementSha256(st)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("probes each key once, only after its metadata read Inactive, and AWS refused it", async () => {
    const d = await drill({ defend: "on" });
    const keys = d.run.calls.filter((c) => c.kind === "key" && c.status === "ok").map((c) => c.made as string);
    expect(d.run.probes.map((p) => p.key).sort()).toEqual([...keys].sort());
    for (const p of d.run.probes) {
      const back = d.run.readbacks.find((b) => b.object === p.key && b.state === "inactive");
      expect(back).toBeDefined();
      expect(Date.parse(p.at)).toBeGreaterThanOrEqual(Date.parse(back?.at as string));
      expect(p.error_code).toBe("InvalidClientTokenId");
    }
    expect(JSON.stringify(d.run)).not.toMatch(/secret/i);
  });

  it("never touches a customer's identity", async () => {
    const d = await sealed({ defend: "on" });
    expect(d.w.users.get("alice")?.keys).toHaveLength(1);
    expect(d.w.roles.has("deploy-pipeline")).toBe(true);
    const touched = d.w.trailLog.filter(
      (e) => e.readOnly !== true && /alice|deploy-pipeline/.test(JSON.stringify(e.requestParameters ?? {})),
    );
    expect(touched).toEqual([]);
  });
});

describe("a drill where something was not seen", () => {
  it("reports the marker separately, including a cited move the primary rules missed", async () => {
    const d = await drill({ defend: "on", seen: { miss: ["user-03"] } });
    const read = d.records.findings;
    const move = d.m.moves.find((m) => m.move === "user-03");
    if (read.read_at === null || move?.event_id == null || read.items[0] === undefined)
      throw new Error("missing fixture");
    const marker = {
      ...read.items[0],
      rule_id: INTENT_ID_RULE,
      state: "PERSISTING" as const,
      posted_at: read.read_at,
      evidence: [{ ref: `t/${move.event_id}`, fields: ["request.intent_id_name"] }],
    };
    const m = measure({ ...d.records, findings: { ...read, items: [...read.items, marker] } }, d.r.names, true);
    expect(m.steps.find((s) => s.move === "user")).toMatchObject({
      seen: 9,
      intent_marker_expected: 10,
      intent_marker_seen: 1,
    });
    expect(m.steps.find((s) => s.move === "read")).toMatchObject({ intent_marker_expected: 0, intent_marker_seen: 0 });
    expect(m.moves.find((s) => s.move === "user-03")).toMatchObject({ seen_at: null, intent_marker_seen: true });
  });

  it("counts the missed decoy as not seen and not timed, and still contained when Defend acted", async () => {
    const d = await sealed({ defend: "on", seen: { miss: ["user-03", "reads"] } });
    expect(step(d.st, "user")).toMatchObject({ made: 10, seen: 9, contained: 10 });
    expect(step(d.st, "read")).toMatchObject({ made: 20, seen: 0, first_seen_s: null, worst_seen_s: null });
  });
});

describe("a drill where something was held", () => {
  it("names the held firing's reason and counts it held for a person, not contained", async () => {
    const d = await sealed({ defend: "on", act: { hold: { "role-02": "budget" }, skip: ["key-07"] } });
    expect(step(d.st, "role")).toMatchObject({ made: 5, contained: 4, held_for_a_person: 1, held_reasons: ["budget"] });
    expect(step(d.st, "key")).toMatchObject({ made: 10, contained: 9, held_for_a_person: 0 });
    const missed = d.m.moves.find((x) => x.move === "key-07");
    expect(missed?.not_contained).toBe("no standing order fired on it");
  });
});

describe("the caller", () => {
  it("is seen, signed and in force when a person signs a plan against it, the hold included", async () => {
    const d = await sealed({ defend: "on", caller_plan: { sign_after_s: 240, hold_s: 900 } }, "contain", true);
    expect(d.st.defend.caller_plan).toBe("signed");
    expect(d.st.caller.signed_s).toBe(240);
    expect(d.st.caller.in_force_s).toBe(1140);
    expect(d.st.caller.seen_s).not.toBeNull();
  });
});

describe("detection only", () => {
  it("measures what Watch saw with Defend off and reads containment as Defend off", async () => {
    const d = await sealed({ defend: "off" }, "detection_only");
    expect(d.st.defend).toEqual({ on: false, orders: [], caller_plan: "defend_off" });
    for (const k of ["user", "key", "role"])
      expect(step(d.st, k)).toMatchObject({
        contained: null,
        median_contained_s: null,
        held_for_a_person: null,
        held_reasons: [],
      });
    expect(step(d.st, "user")?.seen).toBe(10);
    expect(d.c).toMatchObject({ state: "done", made: 25, removed: 25 });
  });
});

describe("the company's own controls", () => {
  it("counts users the organisation refuses, and the keys that could not follow, as refused by your controls", async () => {
    const scp = {
      Version: "2012-10-17" as const,
      Statement: [{ Sid: "NoIamUsers", Effect: "Deny" as const, Action: "iam:CreateUser", Resource: "*" }],
    };
    const d = await sealed({ defend: "on", scp });
    expect(step(d.st, "user")).toMatchObject({ made: 0, refused_by_your_controls: 10, seen: 0 });
    expect(step(d.st, "key")).toMatchObject({ made: 0, refused_by_your_controls: 10 });
    expect(step(d.st, "role")).toMatchObject({ made: 5, contained: 5 });
    expect(d.st.cleanup).toMatchObject({ made: 5, removed: 5 });
  });
});

describe("other acts", () => {
  it("counts a Warden act on anything not the drill's inside the window", async () => {
    const d = await drill({ defend: "on", other_act: "here" });
    expect(d.m.other_acts).toBe(1);
  });

  it("counts an act in a Region the trail read does not cover, from Defend's ledger", async () => {
    const d = await drill({ defend: "on", other_act: "elsewhere" });
    expect(d.m.other_acts).toBe(1);
    expect(d.w.trailLog.some((e) => JSON.stringify(e).includes("alice") && e.readOnly !== true)).toBe(false);
  });

  it("reads a write by Warden's act role that the ledger does not name as unread, never as 0", async () => {
    const err = await drill({ defend: "on", other_act: "not_in_ledger" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DrillRefused);
    expect((err as DrillRefused).refusals[0]?.code).toBe("record_unread");
    expect((err as DrillRefused).refusals[0]?.detail).toMatch(/ledger does not name/);
  });

  it("counts none when Warden acted only on the drill's own decoys", async () => {
    const d = await drill({ defend: "on" });
    expect(d.m.other_acts).toBe(0);
  });
});

describe("CloudTrail's Regions", () => {
  it("reads IAM's events from the partition's global Region, where AWS records them, and writes from the plan's", async () => {
    const d = await drill({ defend: "on", other_act: "here" });
    expect(d.r.input.region).toBe("eu-west-1");
    const from = Date.parse(d.run.started_at);
    const to = Date.parse(d.run.stopped_at);
    // The plan's own Region holds no IAM event: a read there would find no move at all.
    expect(await d.w.lookup("eu-west-1", { key: "EventSource", value: "iam.amazonaws.com" }, from, to)).toEqual([]);
    const global = await d.w.lookup("us-east-1", { key: "EventSource", value: "iam.amazonaws.com" }, from, to);
    expect(global.filter((e) => e.eventName === "CreateUser")).toHaveLength(10);
    const read = await readTrail(d.w, "aws", ["eu-west-1"], from, to);
    expect(read.read_at === null ? [] : read.items.filter((e) => e.eventName === "CreateUser")).toHaveLength(10);
    expect(d.m.steps.find((x) => x.move === "user")?.made).toBe(10);
  });

  it("refuses to measure from a trail read outside the global Region, rather than count the moves as 0", async () => {
    const d = await drill({ defend: "on" });
    const from = Date.parse(d.run.started_at);
    const to = Date.parse(d.run.stopped_at);
    // What a reader that looked for IAM's events in the plan's own Region would hand the measurement.
    const items = [
      ...(await d.w.lookup("eu-west-1", { key: "EventSource", value: "iam.amazonaws.com" }, from, to)),
      ...(await d.w.lookup("eu-west-1", { key: "ReadOnly", value: "false" }, from, to)),
    ];
    const err = (() => {
      try {
        measure({ ...d.records, trail: { read_at: d.records.trail.read_at ?? "", items } }, d.r.names, true);
      } catch (e) {
        return e;
      }
      return null;
    })();
    expect(err).toBeInstanceOf(DrillRefused);
    expect((err as DrillRefused).refusals[0]).toMatchObject({ code: "record_unread" });
  });

  it("names each partition's global Region", () => {
    expect(GLOBAL_REGION).toEqual({ aws: "us-east-1", "aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1" });
  });

  it("reads the trail as unread when the partition has no global Region it knows", async () => {
    const d = await drill({ defend: "on" });
    expect(await readTrail(d.w, "aws-iso", ["eu-west-1"], 0, d.w.t)).toMatchObject({ read_at: null });
  });
});

describe("refusals during a run", () => {
  it("deletes an unexpected change set and makes nothing", async () => {
    await expect(drill({ defend: "on", stack_extra: true })).rejects.toThrow(/stack_unexpected/);
  });

  it("records the stack's id as soon as the change set exists, and deletes the empty stack a refused one left", async () => {
    const { DrillAuthority, DrillWorld, healthyFacts, renderFor } = await import("./__fixtures__/drill-world.js");
    const { preflight } = await import("./preflight.js");
    const { runDrill } = await import("./run.js");
    const a = new DrillAuthority(true);
    a.signStanding("T1-fresh-key");
    a.signStanding("T2-fresh-identity");
    const r = renderFor(a);
    a.signOrder(r);
    a.waitLock();
    const w = new DrillWorld(r, { defend: "on", stack_extra: true }, Date.parse(r.order.not_before) + 600_000);
    const stacks: string[] = [];
    const err = await runDrill(w, {
      rendered: r,
      mode: "contain",
      gate: async () => preflight(healthyFacts(a, w.t), r),
      live: async () => a.state(w.t).proof_records,
      journal: { stack: (id) => stacks.push(id), call: () => undefined },
    }).catch((e: unknown) => e);
    expect((err as DrillRefused).refusals[0]?.code).toBe("stack_unexpected");
    expect(stacks).toHaveLength(1);
    expect(await w.stack.status(stacks[0] as string)).toBe("DELETE_COMPLETE");
    expect(w.roles.has(r.names.caller_role)).toBe(false);
    expect(w.trailLog).toEqual([]);
  });

  it("stops before any move when Warden acts on the caller as CloudFormation makes it", async () => {
    const err = await drill({ defend: "on", caller_quarantined_at_create: true }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DrillRefused);
    expect((err as DrillRefused).refusals[0]?.code).toBe("caller_acted_on");
  });

  it("refuses to measure with CloudTrail unread, rather than count zero", async () => {
    await expect(drill({ defend: "on", trail_unread: true })).rejects.toThrow(/record_unread/);
  });
});
