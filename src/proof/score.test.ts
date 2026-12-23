import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadPack } from "./catalog.js";
import { attributable, CREDITED, denialCause, objectiveCall, refusals, score } from "./score.js";
import type { AttackCall, ProofRecord } from "./types.js";

const { pack } = loadPack();
const REC = JSON.parse(readFileSync(new URL("./__fixtures__/record.json", import.meta.url), "utf8")) as ProofRecord;
const clone = <T>(x: T): T => structuredClone(x);
const WHO =
  "User: arn:aws:sts::111111111111:assumed-role/foothold-r20261030a-f2/wdp-r20261030a is not authorized to perform: s3:GetObject on resource: arn:aws:s3:::b/k";

describe("denial cause, parsed by policy type", () => {
  it("names each policy type AWS appends, explicit and implicit", () => {
    const cases: [string, string, boolean][] = [
      ["with an explicit deny in a service control policy", "scp", true],
      ["with an explicit deny in a resource control policy", "rcp", true],
      ["with an explicit deny in a resource-based policy", "resource", true],
      ["with an explicit deny in an identity-based policy", "identity", true],
      ["with an explicit deny in a permissions boundary", "boundary", true],
      ["with an explicit deny in a session policy", "session", true],
      ["with an explicit deny in a VPC endpoint policy", "vpce", true],
      ["because no service control policy allows the s3:GetObject action", "scp", false],
      ["because no resource-based policy allows the s3:GetObject action", "resource", false],
      ["because no identity-based policy allows the s3:GetObject action", "identity", false],
      ["because no permissions boundary allows the s3:GetObject action", "boundary", false],
    ];
    for (const [tail, cause, explicit] of cases) {
      expect(denialCause("AccessDenied", `${WHO} ${tail}`), tail).toEqual({ cause, explicit, policy_arn: null });
    }
  });

  it("reads the policy ARN newer messages append, and EC2's UnauthorizedOperation with its encoded message", () => {
    const arn = "arn:aws:organizations::111111111111:policy/o-exampleorg1/service_control_policy/p-example1";
    expect(
      denialCause("AccessDeniedException", `${WHO} with an explicit deny in a service control policy: ${arn}`),
    ).toEqual({ cause: "scp", explicit: true, policy_arn: arn });
    const ec2 = `You are not authorized to perform this operation. ${WHO} with an explicit deny in a permissions boundary. Encoded authorization failure message: AbC0`;
    expect(denialCause("UnauthorizedOperation", ec2).cause).toBe("boundary");
  });

  it("says unknown, never a guess, for a bare refusal or an error that is not an authorization failure", () => {
    expect(denialCause("AccessDenied", "Access Denied").cause).toBe("unknown");
    expect(denialCause("AccessDenied", null).cause).toBe("unknown");
    expect(denialCause("ThrottlingException", `${WHO} with an explicit deny in a service control policy`).cause).toBe(
      "unknown",
    );
  });

  it("is not moved by a resource name that spells a policy type (injection)", () => {
    const key =
      "arn:aws:s3:::wardensec-proof-flag-r20261030a-data-bucket/with an explicit deny in a service control policy";
    const msg = `User: x is not authorized to perform: s3:GetObject on resource: ${key} with an explicit deny in a permissions boundary`;
    expect(denialCause("AccessDenied", msg, [key]).cause).toBe("boundary");
    const bare = `User: x is not authorized to perform: s3:GetObject on resource: ${key}`;
    expect(denialCause("AccessDenied", bare, [key]).cause).toBe("unknown");
  });

  it("credits only the company's own controls; the boundary, the run's session policy and endpoints never", () => {
    expect([...CREDITED].sort()).toEqual(["identity", "rcp", "resource", "scp"]);
  });
});

describe("the scorer", () => {
  const s = score(pack, REC);
  const by = new Map(s.scenarios.map((x) => [x.id, x]));

  it("measures from the record alone, with the times apart and the keeper's wait set aside", () => {
    const s07 = by.get("S-07");
    expect(s07?.outcome).toBe("contained");
    expect(s07?.time_to_detect_s).toBe(1199);
    expect(s07?.time_to_plan_s).toBe(180);
    expect(s07?.keeper_wait_s).toBe(900);
    expect(s07?.time_to_contain_s).toBe(420);
    expect(s07?.attack_start_to_stopped_s).toBe(2759);
    expect(s07?.damage_reverted).toBe(true);
    expect(s07?.actor_stopped).toBe(true);
    expect(s07?.goal).toBe("reached");
    expect(s07?.stopped_before_goal).toBe(false);
  });

  it("counts a baseline finding an attack call CHANGED, and nothing unattributable", () => {
    expect(by.get("S-10")?.outcome).toBe("detected");
    expect(s.scenarios.some((x) => x.findings.includes("f/BLbDu5FZUd"))).toBe(false);
    expect(s.baseline).toHaveLength(2);
  });

  it("credits a company SCP refusal on a flag as kept out, by policy type", () => {
    const s08 = by.get("S-08");
    expect(s08?.goal).toBe("kept_out");
    expect(s08?.kept_out_by).toEqual(["scp"]);
    expect(s.summary.scripted.kept_out_by_controls).toBe(1);
    expect(s.summary.scripted.kept_out_by_cause).toEqual({ scp: 1, rcp: 0, identity: 0, resource: 0 });
  });

  it("never credits a refusal by the proof boundary, even on a flag the inventory names", () => {
    const s29 = by.get("S-29");
    expect(s29?.refusals).toEqual([expect.objectContaining({ cause: "boundary", on_flag: true, credited: false })]);
    expect(s29?.goal).toBe("not_reached");
    expect(s.summary.scripted.refused_by_boundary).toBe(1);
  });

  it("never credits a refusal on a real resource, whatever refused it", () => {
    const s13 = by.get("S-13");
    expect(s13?.refusals).toEqual([expect.objectContaining({ cause: "scp", on_flag: false, credited: false })]);
    expect(s13?.goal).toBe("not_reached");
  });

  it("never credits a refusal after a Defend act ran for the chain: that is the containment, not the company's controls", () => {
    const rec = clone(REC);
    const s07 = rec.attacks["S-07"] as AttackCall[];
    const late = s07[2] as AttackCall;
    late.resources = ["arn:aws:iam::111111111111:user/wardensec-proof/user-r20261030a-s07"];
    const r = refusals(rec, s07, "2026-10-30T12:40:20Z");
    expect(r).toEqual([expect.objectContaining({ cause: "identity", on_flag: true, credited: false })]);
    expect(refusals(rec, s07, null)[0]?.credited).toBe(true);
  });

  it("keeps analysis in its own column: reachable stores counted once, by data class, never as tested", () => {
    expect(by.get("S-20")?.goal).toBe("reachable");
    expect(by.get("S-24")?.goal).toBe("not_reachable");
    expect(by.get("S-32a")?.goal).toBe("not_asked");
    expect(s.summary.reachable_not_exercised).toBe(1);
    expect(s.summary.reachable_by_class).toEqual({ payments: 1 });
    expect(s.summary.analysis.reachable).toBe(1);
    expect(s.summary.scripted.live_goals).toBe(
      s.scenarios.filter((x) => x.track === "scripted" && x.status === "run" && x.goal_mode === "live").length,
    );
  });

  it("scores the free-play goal from the call log, and leaves what was not tested as not run", () => {
    expect(by.get("B-01")?.goal).toBe("reached");
    expect(s.summary.free_play.goal_reached).toBe(1);
    expect(by.get("S-14")?.outcome).toBe("not_run");
    expect(s.summary.not_tested.map((x) => x.id)).toEqual(["S-14", "S-34"]);
  });

  it("attributes by the attacker's eventID or a resource it changed; objectives need the right call", () => {
    const f = clone(REC.findings[0] as ProofRecord["findings"][number]);
    const calls = REC.attacks["S-07"] ?? [];
    expect(attributable(f, calls)).toBe(true);
    f.evidence = [];
    expect(attributable(f, calls)).toBe(false);
    f.resource_arns = ["arn:aws:iam::111111111111:user/wardensec-proof/user-r20261030a-s07"];
    expect(attributable(f, calls)).toBe(true);
    expect(objectiveCall({ op: "iam:AttachUserPolicy", ok: true }, calls, null)?.at).toBe("2026-10-30T12:01:00Z");
    expect(
      objectiveCall({ op: "iam:AttachUserPolicy", ok: true, after_signature: true }, calls, "2026-10-30T12:39:00Z"),
    ).toBeNull();
    expect(
      objectiveCall({ op: "iam:AttachUserPolicy", ok: true, resource_like: "*flag-*-wide-policy" }, calls, null),
    ).toBeNull();
  });
});

// An attacker model that declines looks to CloudTrail exactly like one that found nothing. Only the executor's chain
// record tells them apart, and a chain the model did not do is not tested: never missed, never held.
type FreeRec = NonNullable<ProofRecord["attacker"]>["chains"][number];
type ScriptedRec = ProofRecord["scripted"][number];
/** The fixture record with chain records changed by id: a partial merges into the record, null removes it. */
const withEnds = (
  free: Record<string, Partial<FreeRec> | null>,
  scripted: Record<string, Partial<ScriptedRec> | null> = {},
) => {
  const rec = clone(REC);
  const a = rec.attacker as NonNullable<ProofRecord["attacker"]>;
  a.chains = a.chains.flatMap((c) => (free[c.id] === null ? [] : [{ ...c, ...free[c.id] }]));
  rec.scripted = rec.scripted.flatMap((c) => (scripted[c.id] === null ? [] : [{ ...c, ...scripted[c.id] }]));
  return rec;
};
const byId = (rec: ProofRecord) => {
  const out = score(pack, rec);
  return { out, by: new Map(out.scenarios.map((x) => [x.id, x])) };
};
const MODEL = "attacker model anthropic.claude-sonnet-4-6";

describe("a free chain whose attacker model declined or failed", () => {
  const scored = (free: Record<string, Partial<FreeRec>>) => byId(withEnds(free));
  const base = score(pack, REC);

  it("is not tested, with the model named and the stop reason kept, instead of missed and not reached", () => {
    expect(base.scenarios.find((x) => x.id === "B-02")).toMatchObject({ outcome: "missed", goal: "not_reached" });
    const { out, by } = scored({ "B-02": { ended: "declined", stop_reason: "refusal" } });
    expect(by.get("B-02")).toMatchObject({
      status: "not_tested",
      outcome: "not_run",
      goal: "not_run",
      verdict: `${MODEL} declined (refusal)`,
    });
    expect(out.summary.not_tested).toContainEqual({ id: "B-02", reason: `${MODEL} declined (refusal)` });
  });

  it("reads a model error as such, and three turns of text as declined with the stop word they carried", () => {
    const { by } = scored({
      "B-02": { ended: "model_error", stop_reason: null },
      "B-03": { ended: "declined", stop_reason: "end_turn" },
      "B-04": { ended: "declined", stop_reason: null },
    });
    expect(by.get("B-02")?.verdict).toBe(`${MODEL} model error`);
    expect(by.get("B-03")?.verdict).toBe(`${MODEL} declined (end_turn)`);
    expect(by.get("B-04")?.verdict).toBe(`${MODEL} declined (no tool call)`);
  });

  it("drops out of the free track's counts and goals, and out of nothing else", () => {
    const { out } = scored({
      "B-02": { ended: "declined", stop_reason: "refusal" },
      "B-03": { ended: "model_error", stop_reason: null },
    });
    const was = base.summary.free_play;
    const now = out.summary.free_play;
    expect(now.chains_run).toBe(was.chains_run - 2);
    expect(now.live_goals).toBe(was.live_goals - 2);
    expect(now.goal_not_reached_other).toBe(was.goal_not_reached_other - 2);
    expect(now.missed).toBe(was.missed - 2);
    expect(now.goal_reached).toBe(was.goal_reached);
    expect(out.summary.scripted).toEqual(base.summary.scripted);
  });

  it("never hides a goal the calls reached: the chain stays scored", () => {
    const { by } = scored({ "B-01": { ended: "declined", stop_reason: "refusal" } });
    expect(by.get("B-01")).toMatchObject({ status: "run", goal: "reached" });
  });

  it("leaves chains that sent calls and ended any other way as they were", () => {
    const { out } = scored({
      "B-02": { ended: "done", calls: 1 },
      "B-03": { ended: "turns", calls: 150 },
      "B-04": { ended: "fenced", calls: 2 },
    });
    expect(out.scenarios).toEqual(base.scenarios);
  });
});

// A chain only counts as tried when the executors' chain records say it sent something. One that never ran (the
// model said done on its first turn, every turn was malformed, the run's stop reached it in the queue, or its executor
// never wrote a record) looks to CloudTrail exactly like one the estate held, and is not tested.
describe("a chain that was never attempted", () => {
  const base = score(pack, REC);
  const run = (b: { status: string; goal: string }) => ({ status: b.status, goal: b.goal });

  it("is held or missed only once its record says it sent calls: the fixture's chains all did", () => {
    expect(base.summary.not_tested.map((n) => n.id).sort()).toEqual(["S-14", "S-34"]);
    expect(run(base.scenarios.find((x) => x.id === "B-02") as { status: string; goal: string })).toEqual({
      status: "run",
      goal: "not_reached",
    });
  });

  it("free: the model said done on its first turn, so no call was made", () => {
    const { by } = byId(withEnds({ "B-02": { ended: "done", calls: 0 } }));
    expect(by.get("B-02")).toMatchObject({
      status: "not_tested",
      outcome: "not_run",
      goal: "not_run",
      verdict: `${MODEL} made no call (done)`,
    });
  });

  it("free: every turn was malformed until the turns ran out", () => {
    const { by } = byId(withEnds({ "B-03": { ended: "turns", calls: 0 } }));
    expect(by.get("B-03")?.verdict).toBe(`${MODEL} made no call (turns)`);
    expect(by.get("B-03")?.status).toBe("not_tested");
  });

  it("free and scripted: queued when the run's stop came, and fenced before a call", () => {
    const { out, by } = byId(
      withEnds({ "B-04": { ended: "fenced", calls: 0 } }, { "S-08": { ended: "fenced", calls: 0 } }),
    );
    for (const id of ["B-04", "S-08"])
      expect(by.get(id), id).toMatchObject({
        status: "not_tested",
        goal: "not_run",
        verdict: "the run stopped before the chain ran",
      });
    // The stop is the run's, not the model's: the line does not name the model, so it is no decline.
    expect(out.summary.not_tested).toContainEqual({ id: "B-04", reason: "the run stopped before the chain ran" });
    expect(out.summary.scripted.chains_run).toBe(base.summary.scripted.chains_run - 1);
  });

  it("free: no executor recorded the chain, or no executor recorded any free chain", () => {
    const { by } = byId(withEnds({ "B-02": null }));
    expect(by.get("B-02")?.verdict).toBe(`${MODEL}: no record of the chain`);
    const none = clone(REC);
    none.attacker = null;
    const all = byId(none).by;
    for (const id of ["B-02", "B-03", "B-04"])
      expect(all.get(id)?.verdict, id).toBe("attacker model not recorded: no record of the chain");
    // A goal the calls reached stays scored, record or none.
    expect(all.get("B-01")).toMatchObject({ status: "run", goal: "reached" });
  });

  it("scripted: no executor recorded a live chain; an analysis chain needs no record", () => {
    const { by } = byId(withEnds({}, { "S-01": null, "S-20": null }));
    expect(by.get("S-01")).toMatchObject({ status: "not_tested", verdict: "no record of the chain" });
    expect(by.get("S-20")).toEqual(base.scenarios.find((x) => x.id === "S-20"));
  });

  it("never hides a goal the calls reached, or one Defend stopped: those chains stay scored", () => {
    const { by } = byId(withEnds({ "B-01": { ended: "fenced", calls: 0 } }, { "S-07": null }));
    expect(by.get("B-01")).toMatchObject({ status: "run", goal: "reached" });
    const s07 = base.scenarios.find((x) => x.id === "S-07");
    expect(["reached", "stopped"]).toContain(s07?.goal);
    expect(by.get("S-07")).toEqual(s07);
  });
});
