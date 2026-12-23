import { describe, expect, it } from "vitest";
import type { DefendActor, ExactTarget } from "../../defend/case-input.js";
import { planWordsMismatch } from "../../defend/plan-words.js";
import { readResponsePlan } from "../plan/records.js";
import {
  actor,
  BLOCK_V4,
  caseOf,
  eventId,
  instanceTarget,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  roleTarget,
  userTarget,
} from "../testing/case-input.js";
import { planInput } from "../testing/response-plan.js";
import { DEFAULT_LIMITS } from "./limits.js";
import { actorTargetIds, assignTranches, buildResponsePlan } from "./response-plan.js";

// Properties over seeded random cases: the builder is deterministic and independent of the order the case lists its
// actors; every plan it returns passes the record reader and the words check; no step for an actor without a lineage
// statement and no unconfirmed step is ever now; every critical step is held; the tranches recompute from the steps;
// and the origin of a case whose step nothing holds by rule is in the now tranche.

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomCase(r: () => number) {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;
  const n = 1 + Math.floor(r() * 8);
  const actors: DefendActor[] = [];
  const roles: Record<string, unknown> = {};
  const users: Record<string, unknown> = {};
  const instances: Record<string, unknown> = {};
  const indexed = new Map<string, "indexed" | "confirmed">();
  for (let i = 0; i < n; i++) {
    const name = `x${i}`;
    const kind = pick(["role", "user", "key", "session", "instance", "ip"] as const);
    const role = roleTarget(name);
    const consumers = pick([[], ["irsa"], ["node_role"], ["instance_profile"]] as const);
    if (r() < 0.8)
      roles[String(role.unique_id)] =
        consumers.length === 0 ? NO_CONSUMERS : { consumers, refresh_h: 2, outside_use: null };
    if (r() < 0.8)
      users[String(userTarget(name).unique_id)] = {
        console_signin: r() < 0.3,
        keys_used_24h: 1,
        workload_consumer: r() < 0.3,
      };
    const inst = instanceTarget(`i-0000000000000000${i}`);
    instances[String(inst.instance_id)] = { cluster_node: r() < 0.2, node_may_be_reclaimed: false };
    const exact: ExactTarget =
      kind === "role"
        ? { kind: "iam.role", target: role }
        : kind === "user"
          ? { kind: "iam.user", target: userTarget(name) }
          : kind === "key"
            ? { kind: "iam.access_key", target: keyTarget(name, name) }
            : kind === "session"
              ? { kind: "sts.session", issuer: role }
              : kind === "instance"
                ? { kind: "ec2.instance", target: inst, vpc_id: "vpc-0123abcd", role }
                : { kind: "ip", address: `198.50.113.${i + 1}/32` };
    const actorKind = {
      role: "principal",
      user: "principal",
      key: "access_key",
      session: "session",
      instance: "workload",
      ip: "source_ip",
    }[kind] as DefendActor["kind"];
    const entry = i > 0 && r() < 0.25 ? "linked" : "lineage";
    const ev = eventId(100 + i);
    const st = r();
    if (st < 0.7) indexed.set(ev, "indexed");
    else if (st < 0.85) indexed.set(ev, "confirmed");
    const minute = Math.floor(r() * 25);
    actors.push(
      actor(name, actorKind, exact, {
        entry,
        keeper_added: entry === "linked" && r() < 0.7,
        role_in_case: i === 0 ? "origin" : pick(["child", "member"] as const),
        last_seen: `2026-10-20T10:${String(minute).padStart(2, "0")}:00Z`,
        first_seen: "2026-10-20T10:00:00Z",
        because: {
          statement_ids: [`s/${name}`],
          events: [{ account: "111122223333", region: "us-east-1", event_id: ev }],
        },
        facts: {
          shared_role_test_passed: actorKind === "principal" && r() < 0.3,
          acting_itself: actorKind === "workload" && r() < 0.5,
          can_create_or_assume: entry === "lineage" && r() < 0.2,
          ...(i > 0 && entry === "lineage" && actorKind === "principal" && r() < 0.3
            ? { created_by: "a/x0" as const, created_at: "2026-10-20T10:01:00Z" }
            : {}),
        },
      }),
    );
  }
  return {
    c: caseOf(actors),
    inv: inventory({ roles, users, instances }),
    indexed,
    limits: {
      ...DEFAULT_LIMITS,
      plan_unheld_items: 1 + Math.floor(r() * 4),
      plan_steps: 60,
      plan_critical_steps: 10,
      plan_principals_contained: 40,
    },
  };
}

describe("buildResponsePlan properties", () => {
  it("holds over 300 seeded cases", () => {
    for (let seed = 1; seed <= 300; seed++) {
      const r = rng(seed);
      const { c, inv, indexed, limits } = randomCase(r);
      const opts = { inventory: inv, events: indexed, limits, block_sets: { v4: BLOCK_V4, v6: null } };
      const a = buildResponsePlan(planInput(c, opts));
      const b = buildResponsePlan(planInput(c, opts));
      expect(JSON.stringify(a), `seed ${seed}`).toBe(JSON.stringify(b));
      const shuffled = caseOf([...c.actors].reverse());
      const s = buildResponsePlan(planInput(shuffled, { ...opts, observations: planInput(c, opts).observations }));
      expect(JSON.stringify(s.ok ? s.plan.steps : s.why), `seed ${seed} order`).toBe(
        JSON.stringify(a.ok ? a.plan.steps : a.why),
      );
      if (!a.ok) continue;
      const p = a.plan;
      const read = readResponsePlan(JSON.parse(JSON.stringify(p)));
      expect(read.ok ? "ok" : read.path, `seed ${seed}`).toBe("ok");
      expect(planWordsMismatch(p), `seed ${seed}`).toBeNull();
      const linked = new Set(c.actors.filter((x) => x.entry === "linked").map((x) => x.actor_id));
      for (const st of p.steps) {
        // 5: a step serving no lineage actor is never now.
        if (st.stage === "contain" && st.actor_ids.every((id) => linked.has(id))) expect(st.tranche).toBe("held");
        if (st.evidence === "unconfirmed") expect(st.tranche).toBe("held");
        if (st.class === "critical") expect(st.tranche).toBe("held");
      }
      expect(assignTranches(p.steps, actorTargetIds(c), limits.plan_unheld_items)).toEqual(
        p.steps.map((x) => x.tranche),
      );
      // 5: the origin's first step is now unless a rule holds it.
      const origin = c.actors.find((x) => x.role_in_case === "origin" && x.entry === "lineage");
      const first = p.steps.find((x) => origin !== undefined && x.actor_ids.includes(origin.actor_id));
      if (
        first !== undefined &&
        first.class === "standard" &&
        first.evidence !== "unconfirmed" &&
        !first.caveats.includes("last_admin_path")
      ) {
        expect(first.tranche, `seed ${seed} origin`).toBe("now");
      }
    }
  });
});
