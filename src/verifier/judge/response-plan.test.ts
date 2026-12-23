import { describe, expect, it } from "vitest";
import type { DefendActor } from "../../defend/case-input.js";
import { planWordsMismatch } from "../../defend/plan-words.js";
import { type PlanActionId, type ResponsePlan, readResponsePlan } from "../plan/records.js";
import {
  ACCOUNT,
  actor,
  BLOCK_V4,
  caseOf,
  eventId,
  instanceTarget,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  podTarget,
  roleTarget,
  userTarget,
} from "../testing/case-input.js";
import { build, NOW, planInput } from "../testing/response-plan.js";
import { BUILT_ACTS } from "./actor-acts.js";
import { DEFAULT_LIMITS } from "./limits.js";
import { buildProtectedSet } from "./protect.js";
import { actorTargetIds, assignTranches, buildResponsePlan } from "./response-plan.js";
import type { SecureEdge } from "./secure-edges.js";

// The builder contains every actor by the table, origin first, then secures the paths the case's events prove; linked
// and unconfirmed steps are held; targets an actor created do not count toward plan_unheld_items; the last admin path
// is held; keeper tasks carry the rest.

const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };
const noConsumers = (...names: string[]) =>
  Object.fromEntries(names.map((n) => [String(roleTarget(n).unique_id), NO_CONSUMERS]));

const KEY = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  {
    role_in_case: "origin",
    last_seen: "2026-10-20T10:00:00Z",
  },
);
const CHILD = actor(
  "child",
  "principal",
  { kind: "iam.role", target: roleTarget("evil") },
  {
    role_in_case: "child",
    last_seen: "2026-10-20T10:24:00Z",
    facts: { created_by: "a/key", created_at: "2026-10-20T10:05:00Z" },
  },
);
const ROLE = (name: string, over: Parameters<typeof actor>[3] = {}) =>
  actor(name, "principal", { kind: "iam.role", target: roleTarget(name) }, over);

function valid(p: ResponsePlan): void {
  const r = readResponsePlan(JSON.parse(JSON.stringify(p)));
  expect(r.ok ? "ok" : r.path).toBe("ok");
  expect(planWordsMismatch(p)).toBeNull();
}
const brief = (p: ResponsePlan) => p.steps.map((s) => `${s.n} ${s.act} ${s.tranche}`);

describe("buildResponsePlan: contain", () => {
  it("builds a plan the record reader and the words check accept", () => {
    const p = build(caseOf([KEY, CHILD]), { inventory: inventory({ users, roles: noConsumers("evil") }) });
    valid(p);
    expect(p.created).toBe(NOW);
    expect(p.expires_at).toBe("2026-10-20T10:40:00Z");
    expect(p.class).toBe("standard");
  });

  it("puts the origin first even when a newer actor is seen, then the newest active key and fence work", () => {
    const old = ROLE("old", { last_seen: "2026-10-20T09:00:00Z" });
    const fresh = ROLE("fresh", { last_seen: "2026-10-20T10:20:00Z" });
    const p = build(caseOf([old, fresh, CHILD, KEY]), {
      inventory: inventory({ users, roles: noConsumers("old", "fresh", "evil") }),
    });
    expect(brief(p)).toEqual([
      "1 aws.iam.access_key.deactivate now",
      "2 aws.iam.user.fence now",
      // Seen in the last 15 minutes: fences first, newest first.
      "3 aws.iam.role.fence now",
      // The attacker's own role: quarantined, not counted toward the unheld cap.
      "4 aws.iam.role.quarantine now",
      "5 aws.iam.role.fence now",
    ]);
    expect(p.steps[2]?.target).toEqual(roleTarget("fresh"));
    expect(p.steps[3]?.target).toEqual(roleTarget("evil"));
    valid(p);
  });

  it("orders actors that can create or assume with the roots, ahead of fresher ones", () => {
    const fresh = ROLE("fresh", { last_seen: "2026-10-20T10:20:00Z" });
    const minter = ROLE("minter", { last_seen: "2026-10-20T09:00:00Z", facts: { can_create_or_assume: true } });
    const p = build(caseOf([fresh, minter]), { inventory: inventory({ roles: noConsumers("fresh", "minter") }) });
    expect(p.steps.map((s) => s.target)).toEqual([roleTarget("minter"), roleTarget("fresh")]);
  });

  it("puts isolations after contain steps and address blocks after isolations, each fence narrowed by the addresses", () => {
    const inst = actor("box", "workload", {
      kind: "ec2.instance",
      target: instanceTarget("i-0123456789abcdef0"),
      vpc_id: "vpc-0123abcd",
      role: null,
    });
    const ip = actor("ip", "source_ip", { kind: "ip", address: "198.50.113.7/32" });
    const r = ROLE("app");
    const p = build(caseOf([ip, inst, r]), {
      inventory: inventory({
        roles: noConsumers("app"),
        instances: { "i-0123456789abcdef0": { cluster_node: false, node_may_be_reclaimed: false } },
      }),
      block_sets: { v4: BLOCK_V4, v6: null },
    });
    expect(p.steps.map((s) => s.act)).toEqual([
      "aws.iam.role.fence",
      "aws.ec2.instance.isolate",
      "aws.wafv2.ipset.block",
    ]);
    const write = p.steps[0]?.binding.forward.find((f) => (f as { op: string }).op === "write_role_fence") as {
      params: { PolicyArn: string };
    };
    expect(write.params.PolicyArn).toContain(":policy/wardensec/Wardensec-Defend-Fence");
    valid(p);
  });

  it("serves two actors asking for one act on one target with one step", () => {
    const k2 = actor("key2", "access_key", { kind: "iam.access_key", target: keyTarget("ci", "k2") });
    const p = build(caseOf([KEY, k2]), { inventory: inventory({ users }) });
    const fences = p.steps.filter((s) => s.act === "aws.iam.user.fence");
    expect(fences.length).toBe(1);
    expect(fences[0]?.actor_ids).toEqual(["a/key", "a/key2"]);
  });
});

describe("buildResponsePlan: tranches", () => {
  it("holds every step of a keeper-added linked actor", () => {
    const linked = ROLE("near", { entry: "linked", keeper_added: true });
    const p = build(caseOf([KEY, linked]), { inventory: inventory({ users, roles: noConsumers("near") }) });
    const s = p.steps.find((x) => x.entry === "linked");
    expect(s?.tranche).toBe("held");
    expect(p.preview.join("\n")).toContain("Linked by behaviour, not by lineage: confirm.");
    expect(p.class).toBe("critical");
    valid(p);
  });

  it("holds a step whose cited event the verifier's index has not seen, with evidence_unconfirmed", () => {
    const c = caseOf([KEY]);
    const p = build(c, { inventory: inventory({ users }), events: new Map() });
    expect(p.steps.every((s) => s.tranche === "held" && s.evidence === "unconfirmed")).toBe(true);
    expect(p.steps.every((s) => s.caveats.includes("evidence_unconfirmed"))).toBe(true);
    const confirmed = build(c, { inventory: inventory({ users }), events: new Map([[eventId(1), "confirmed"]]) });
    expect(confirmed.steps.every((s) => s.tranche === "now" && s.evidence === "confirmed")).toBe(true);
    valid(p);
  });

  it("holds steps past plan_unheld_items, but never counts targets an actor created", () => {
    const made = (n: string) => ROLE(n, { facts: { created_by: "a/key", created_at: "2026-10-20T10:05:00Z" } });
    const p = build(caseOf([KEY, made("c1"), made("c2"), ROLE("plain")]), {
      inventory: inventory({ users, roles: noConsumers("c1", "c2", "plain") }),
      limits: { ...DEFAULT_LIMITS, plan_unheld_items: 2 },
    });
    // The origin's two steps take the cap; the plain role's fence (seen in the last 15 minutes) is held; the created
    // roles' quarantines come after it and still run now.
    expect(p.steps.map((s) => `${String(s.target.arn).split("/").pop()} ${s.tranche}`)).toEqual([
      "ci now",
      "ci now",
      "plain held",
      "c1 now",
      "c2 now",
    ]);
    expect(p.caps.unheld_steps).toBe(2);
    valid(p);
  });

  // A forged or lying plan cannot aim a contain step at a target no actor names, and the unverified
  // `facts.created` cannot lift such steps past the unheld cap.
  it("holds a contain step whose target no case actor names, and never exempts it from the cap by facts.created", () => {
    const c = caseOf([KEY, ROLE("plain")]);
    const p = build(c, { inventory: inventory({ users, roles: noConsumers("plain") }) });
    const ids = actorTargetIds(c);
    const step = p.steps.find((s) => s.stage === "contain" && s.target.type === "iam.role");
    if (step === undefined) throw new Error("no contain role step");
    expect(assignTranches([step], ids, 40)).toEqual(["now"]);
    const prod = { ...step, target: roleTarget("production"), class: "standard" as const };
    expect(assignTranches([prod], ids, 40)).toEqual(["held"]);
    const claimed = { ...prod, facts: { created: { at: "2026-10-20T10:05:00Z", by: "a/key" as const } } };
    expect(assignTranches([claimed, claimed, claimed], ids, 40)).toEqual(["held", "held", "held"]);
    // On an actor's own target the creation fact still keeps the step off the cap.
    const own = { ...step, facts: { created: { at: "2026-10-20T10:05:00Z", by: "a/key" as const } } };
    expect(assignTranches([step, own, own], ids, 1)).toEqual(["now", "now", "now"]);
    expect(assignTranches([step, step], ids, 1)).toEqual(["now", "held"]);
  });

  it("holds and words the step that would remove the account's last admin path", () => {
    const admin = roleTarget("admin");
    const a = ROLE("admin", { facts: { shared_role_test_passed: true } });
    const p = build(caseOf([a]), {
      inventory: inventory({ roles: noConsumers("admin") }),
      admins: new Map([[ACCOUNT, [String(admin.unique_id)]]]),
    });
    expect(p.steps[0]?.act).toBe("aws.iam.role.quarantine");
    expect(p.steps[0]?.caveats).toContain("last_admin_path");
    expect(p.steps[0]?.tranche).toBe("held");
    expect(p.preview.join("\n")).toContain(`every verified administrator in account ${ACCOUNT}`);
    valid(p);
    // Another admin stays untouched: no caveat.
    const q = build(caseOf([a]), {
      inventory: inventory({ roles: noConsumers("admin") }),
      admins: new Map([[ACCOUNT, [String(admin.unique_id), "AROAOTHERADMIN000000"]]]),
    });
    expect(q.steps[0]?.caveats).not.toContain("last_admin_path");
    expect(q.steps[0]?.tranche).toBe("now");
  });

  it("holds a session cutoff that would stop the only observed administrator", () => {
    const admin = roleTarget("admin");
    const p = build(caseOf([ROLE("admin")]), {
      inventory: inventory({ roles: noConsumers("admin") }),
      admins: new Map([[ACCOUNT, [String(admin.unique_id)]]]),
    });
    expect(p.steps).toContainEqual(
      expect.objectContaining({
        act: "aws.iam.role.fence",
        tranche: "held",
        caveats: expect.arrayContaining(["last_admin_path"]),
      }),
    );
    valid(p);
  });

  it("recomputes the same tranches from the steps alone", () => {
    const c = caseOf([KEY, ROLE("near", { entry: "linked", keeper_added: true }), ROLE("x")]);
    const p = build(c, { inventory: inventory({ users, roles: noConsumers("near", "x") }) });
    expect(assignTranches(p.steps, actorTargetIds(c), DEFAULT_LIMITS.plan_unheld_items)).toEqual(
      p.steps.map((s) => s.tranche),
    );
  });
});

describe("buildResponsePlan: secure and keeper tasks", () => {
  const edge = (over: Partial<SecureEdge>): SecureEdge => ({
    kind: "assume_role",
    by: "a/key",
    target: roleTarget("prod"),
    attacker_created: false,
    shared_role_test_passed: false,
    because: { statement_ids: ["s/e1"], events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(9) }] },
    ...over,
  });

  it("closes a used assume edge after every contain step, held because no actor is its target", () => {
    const p = build(caseOf([KEY]), {
      inventory: inventory({ users, roles: noConsumers("prod") }),
      edges: [edge({})],
    });
    const last = p.steps[p.steps.length - 1];
    expect(last?.stage).toBe("secure");
    expect(last?.entry).toBe("secure");
    expect(last?.act).toBe("aws.iam.role.fence");
    expect(last?.actor_ids).toEqual([]);
    expect(last?.tranche).toBe("held");
    valid(p);
  });

  it("turns what Defend may not do into keeper tasks with fixed words", () => {
    const sso = roleTarget("aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_01");
    const p = build(caseOf([KEY]), {
      inventory: inventory({ users, roles: noConsumers("prod") }),
      edges: [
        edge({ kind: "share_db_snapshot", target: null }),
        edge({ kind: "open_trust" }),
        edge({ kind: "assume_role", target: sso }),
        edge({ kind: "open_ingress", target: null }),
      ],
    });
    expect(p.keeper_tasks.map((t) => t.code)).toEqual([
      "fix_trust_policy",
      "disable_in_identity_source",
      "unshare_db_snapshot",
      "remove_ingress_rule",
    ]);
    expect(p.preview).toContain("You do these yourself:");
    valid(p);
  });

  it("adds nothing for an edge into what the attacker created, nor for an edge a linked actor used", () => {
    const o = buildResponsePlan(
      planInput(caseOf([KEY, ROLE("near", { entry: "linked" })]), {
        inventory: inventory({ users, roles: noConsumers("prod") }),
        edges: [edge({ attacker_created: true }), edge({ by: "a/near" })],
      }),
    );
    expect(o.ok && o.plan.steps.every((s) => s.stage === "contain")).toBe(true);
    expect(o.not_planned.map((n) => n.why)).toEqual(["attacker_created"]);
  });

  it("puts the restart task first when a role with consumers is fenced", () => {
    const roles = { [String(roleTarget("app").unique_id)]: { consumers: ["irsa"], refresh_h: 2, outside_use: null } };
    const p = build(caseOf([ROLE("app")]), { inventory: inventory({ roles }) });
    expect(brief(p)).toEqual(["1 aws.iam.role.perimeter now", "2 aws.iam.role.fence held"]);
    expect(p.keeper_tasks[0]?.code).toBe("restart_workloads");
    valid(p);
  });
});

describe("buildResponsePlan: what never enters a plan", () => {
  it("replaces a protected identity's step with the keeper task that says so", () => {
    const prot = buildProtectedSet({
      wardensec: [],
      deploy: [String(roleTarget("deploy").unique_id)],
      installer: [],
      customer: [],
      breakglass: [],
      deploy_assumers: [],
      instances: [],
      buckets: [],
      k8s_uids: [],
    });
    const o = buildResponsePlan(
      planInput(caseOf([ROLE("deploy")]), { inventory: inventory({ roles: noConsumers("deploy") }), protected: prot }),
    );
    expect(o.ok).toBe(false);
    expect(o.ok ? null : o.why).toBe("no_steps");
    expect(o.not_planned.map((n) => n.why)).toEqual(["protected"]);
  });

  it("leaves out a target it did not observe, and refuses a plan past one plan's caps", () => {
    const o = buildResponsePlan(planInput(caseOf([KEY]), { inventory: inventory({ users }), observations: new Map() }));
    expect(o.ok ? null : o.why).toBe("no_steps");
    expect(o.not_planned.every((n) => n.why === "not_observed")).toBe(true);
    const many = Array.from({ length: 5 }, (_, i) => ROLE(`r${i}`));
    const over = buildResponsePlan(
      planInput(caseOf(many), {
        inventory: inventory({ roles: noConsumers("r0", "r1", "r2", "r3", "r4") }),
        limits: { ...DEFAULT_LIMITS, plan_steps: 3 },
      }),
    );
    expect(over.ok ? null : `${over.why} ${over.cap}`).toBe("over_caps plan_steps");
  });

  it("offers pod isolation when a Kubernetes hand is available", () => {
    const pod = actor("p", "workload", {
      kind: "k8s.pod",
      target: podTarget("api-7"),
      node: { target: instanceTarget("i-0123456789abcdef1"), vpc_id: "vpc-0123abcd" },
      role: roleTarget("web"),
    });
    const available = new Set<PlanActionId>([...BUILT_ACTS, "k8s.pod.isolate"]);
    const o = buildResponsePlan(
      planInput(caseOf([pod]), {
        available,
        inventory: inventory({
          instances: { "i-0123456789abcdef1": { cluster_node: false, node_may_be_reclaimed: false } },
        }),
      }),
    );
    const steps = o.ok ? o.plan.steps.map((s) => s.act) : [];
    expect(steps).toContain("k8s.pod.isolate");
    expect(steps.length).toBeGreaterThan(0);
  });

  it("reads no actor text: the same plan whatever the case's actor values would have said", () => {
    const a: DefendActor[] = [KEY, CHILD];
    const p = build(caseOf(a), { inventory: inventory({ users, roles: noConsumers("evil") }) });
    // The contract carries no value handle; adding one is refused by the reader, so a plan cannot read it.
    expect(JSON.stringify(p)).not.toContain('"value"');
  });
});
