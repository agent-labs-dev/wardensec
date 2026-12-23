import { describe, expect, it } from "vitest";
import type { SlotStore } from "../../authority/kernel/caps.js";
import type { AwsInstant } from "../../authority/kernel/clock.js";
import type { DefendActor } from "../../defend/case-input.js";
import { planWordsMismatch } from "../../defend/plan-words.js";
import { matchFollow } from "../follow/match.js";
import { followState } from "../follow/step.js";
import { authenticEvent } from "../intake/authentic.js";
import { envelope as intakeEnvelope } from "../intake/testing.js";
import { FOLLOW_ACTS, readResponsePlan } from "../plan/records.js";
import {
  ACCOUNT,
  actor,
  caseOf,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../testing/case-input.js";
import { NOW, planInput } from "../testing/response-plan.js";
import { DEFAULT_LIMITS, type Limits } from "./limits.js";
import { claimKeeperPlan, planCapHit } from "./plan-caps.js";
import { originLineageFollow, type PartsInput, partOrder, partWords, planParts } from "./plan-parts.js";
import { observationKey } from "./response-plan.js";

// A case past one plan's caps becomes parts: part 1 holds the origin and the most recently active actors and its follow
// clause covers the origin lineage; no step is in two parts; every part is a plan the reader and the judge's caps
// accept; parts of one case count once toward the keeper's day.

const ULIDS = "0123456789ABCDEFGHJKMNPQRS";
const ids = (k: number) => ({
  plan_id: `01J0000000000000000000000${ULIDS[k] ?? "Z"}`,
  nonce: `nonce${k}AAAAAAAAAAAAAAAAAA`,
});
const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };

const KEY = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  {
    role_in_case: "origin",
    last_seen: "2026-10-20T10:00:00Z",
  },
);
const role = (n: string, minute: number): DefendActor =>
  actor(
    n,
    "principal",
    { kind: "iam.role", target: roleTarget(n) },
    {
      last_seen: `2026-10-20T10:${String(minute).padStart(2, "0")}:00Z`,
    },
  );
const ROLES = Array.from({ length: 7 }, (_, i) => role(`r${i}`, 10 + i));
const roles = Object.fromEntries(ROLES.map((r) => [String(roleTarget(r.actor_id.slice(2)).unique_id), NO_CONSUMERS]));

function partsOf(actors: readonly DefendActor[], limits: Limits) {
  const c = caseOf(actors);
  const { plan_id: _p, nonce: _n, ...rest } = planInput(c, { inventory: inventory({ users, roles }), limits });
  const input: PartsInput = { ...rest, ids };
  return { c, input, out: planParts(input) };
}

describe("planParts", () => {
  it("returns one plan, with the follow clause over the origin lineage, when the case fits", () => {
    const { input, out } = partsOf([KEY, ...ROLES.slice(0, 2)], DEFAULT_LIMITS);
    if (!out.ok) throw new Error("no plan");
    expect(out.parts.map((p) => [p.part, p.parts])).toEqual([[1, 1]]);
    const plan = out.parts[0]?.plan;
    if (plan === undefined) throw new Error("no plan");
    expect(plan.follow).toEqual(originLineageFollow(input.case, NOW, DEFAULT_LIMITS, input.available));
    expect(plan.follow?.sources.access_key_ids).toEqual([String(keyTarget("ci", "k1").key_id)]);
    expect(plan.follow?.max_targets).toBe(DEFAULT_LIMITS.plan_follow_targets);
    expect(plan.caps.follow_targets).toBe(DEFAULT_LIMITS.plan_follow_targets);
    expect(planCapHit(plan, DEFAULT_LIMITS)).toBeNull();
    const r = readResponsePlan(JSON.parse(JSON.stringify(plan)));
    expect(r.ok ? "ok" : r.path).toBe("ok");
    expect(planWordsMismatch(plan)).toBeNull();
    expect(plan.preview.some((l) => l.startsWith("Follow until"))).toBe(true);
  });

  it("gives a single plan no follow clause when its lineage names no source or the release has no follow act", () => {
    const outside: DefendActor = { ...KEY, entry: "linked", keeper_added: true };
    const none = partsOf([outside], DEFAULT_LIMITS).out;
    expect(none.ok && none.parts.map((p) => p.plan.follow)).toEqual([null]);
    const { input } = partsOf([KEY], DEFAULT_LIMITS);
    const follows = new Set<string>(FOLLOW_ACTS);
    const noActs = planParts({ ...input, available: new Set([...input.available].filter((a) => !follows.has(a))) });
    expect(noActs.ok && noActs.parts.map((p) => p.plan.follow)).toEqual([null]);
  });

  it("contains what the same attacker makes after one signed plan, within the clause's window and sources", () => {
    const { input, out } = partsOf([KEY, ...ROLES.slice(0, 2)], DEFAULT_LIMITS);
    const plan = out.ok ? out.parts[0]?.plan : undefined;
    if (plan === undefined) throw new Error("no plan");
    const state = followState(plan, "e".repeat(64), [], {
      from_ms: Date.parse(input.case.actors[0]?.first_seen ?? ""),
      estate_accounts: new Set([ACCOUNT]),
    });
    if (state === null) throw new Error("the single plan carries no follow clause");
    const mint = (keyId: string, at: string) => {
      const detail = {
        eventTime: at,
        eventName: "CreateAccessKey",
        userIdentity: {
          type: "IAMUser",
          arn: `arn:aws:iam::${ACCOUNT}:user/ci`,
          accountId: ACCOUNT,
          accessKeyId: keyId,
        },
        requestParameters: { userName: "svc" },
        responseElements: { accessKey: { accessKeyId: "AKIAEXAMPLENEW000001", userName: "svc", status: "Active" } },
      };
      const a = authenticEvent(JSON.stringify(intakeEnvelope({ time: at }, detail)), {
        accounts: new Set([ACCOUNT]),
      });
      if (!a.ok) throw new Error(a.reason);
      return matchFollow(a.event, state.scope);
    };
    const origin = String(keyTarget("ci", "k1").key_id);
    // The origin's key mints a new key after the keeper signed: the follow clause fires, no new signature.
    expect(mint(origin, "2026-10-20T10:40:00Z")).toMatchObject({ fires: true, kind: "creation" });
    // Another caller's key, and the same key past the clause's window, are not followed.
    expect(mint("AKIAEXAMPLEOTHER0001", "2026-10-20T10:40:00Z")).toMatchObject({ fires: false, why: "no_source" });
    expect(mint(origin, "2026-10-20T12:26:00Z")).toMatchObject({ fires: false, why: "outside_window" });
    expect(state.max_targets).toBe(DEFAULT_LIMITS.plan_follow_targets);
  });

  it("splits a case past the step cap: origin and the newest actors first, each part a valid plan, no step twice", () => {
    const limits = { ...DEFAULT_LIMITS, plan_steps: 4 };
    const { c, out } = partsOf([...ROLES, KEY], limits);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.parts.map((p) => p.actor_ids)).toEqual([
      ["a/key", "a/r6", "a/r5"],
      ["a/r4", "a/r3", "a/r2", "a/r1"],
      ["a/r0"],
    ]);
    expect(out.parts.map((p) => partWords(p.part, p.parts))).toEqual(["Part 1 of 3", "Part 2 of 3", "Part 3 of 3"]);
    const seen = new Set<string>();
    for (const p of out.parts) {
      const r = readResponsePlan(JSON.parse(JSON.stringify(p.plan)));
      expect(r.ok ? "ok" : r.path).toBe("ok");
      expect(planWordsMismatch(p.plan)).toBeNull();
      expect(planCapHit(p.plan, limits)).toBeNull();
      expect(p.plan.case_id).toBe(c.case_id);
      for (const s of p.plan.steps) {
        const k = observationKey(s.act, s.target);
        expect(seen.has(k), k).toBe(false);
        seen.add(k);
      }
    }
    // Every actor's steps are planned somewhere: the origin's two and each role's fence.
    expect(seen.size).toBe(2 + ROLES.length);
    expect(new Set(out.parts.map((p) => p.plan.plan_id)).size).toBe(3);
  });

  it("gives part 1 a follow clause over the origin lineage, and no other part one", () => {
    const limits = { ...DEFAULT_LIMITS, plan_steps: 4 };
    const { out } = partsOf([...ROLES, KEY], limits);
    if (!out.ok) throw new Error("no parts");
    const f = out.parts[0]?.plan.follow;
    expect(f?.sources.access_key_ids[0]).toBe(String(keyTarget("ci", "k1").key_id));
    expect(f?.sources.principal_arns).toEqual(ROLES.map((r) => String(roleTarget(r.actor_id.slice(2)).arn)).reverse());
    expect(f?.until).toBe("2026-10-20T12:25:00Z");
    expect(f?.max_targets).toBe(DEFAULT_LIMITS.plan_follow_targets);
    expect(out.parts.slice(1).every((p) => p.plan.follow === null)).toBe(true);
    expect(out.parts[0]?.plan.preview.some((l) => l.startsWith("Follow until"))).toBe(true);
  });

  it("plans a step shared by actors of two parts once, in the earlier part", () => {
    const k2 = actor(
      "key2",
      "access_key",
      { kind: "iam.access_key", target: keyTarget("ci", "k2") },
      {
        last_seen: "2026-10-20T09:00:00Z",
      },
    );
    const { out } = partsOf([KEY, ...ROLES.slice(0, 2), k2], { ...DEFAULT_LIMITS, plan_steps: 3 });
    if (!out.ok) throw new Error("no parts");
    const fences = out.parts.flatMap((p) => p.plan.steps.filter((s) => s.act === "aws.iam.user.fence"));
    expect(fences.length).toBe(1);
    // Part 2 holds the second key's deactivation; its user's fence is part 1's.
    expect(out.parts.map((p) => p.plan.steps.map((s) => s.act))).toEqual([
      ["aws.iam.access_key.deactivate", "aws.iam.user.fence", "aws.iam.role.fence"],
      ["aws.iam.role.fence", "aws.iam.access_key.deactivate"],
    ]);
  });

  it("lists an actor whose own steps alone pass a cap, and plans the rest", () => {
    const { out } = partsOf([KEY, ROLES[0] as DefendActor], { ...DEFAULT_LIMITS, plan_steps: 1 });
    expect(out.too_large).toEqual(["a/key"]);
    expect(out.ok && out.parts.map((p) => p.actor_ids)).toEqual([["a/r0"]]);
  });

  it("counts the parts of one case once toward the keeper's day", async () => {
    const { out } = partsOf([...ROLES, KEY], { ...DEFAULT_LIMITS, plan_steps: 4 });
    if (!out.ok) throw new Error("no parts");
    const keys = new Set<string>();
    const store: SlotStore = {
      putIfAbsent: (k) => {
        const fresh = !keys.has(k);
        keys.add(k);
        return Promise.resolve(fresh);
      },
    };
    const keeper = "k_01J00000000000000000000000";
    const at = Date.parse(NOW) as AwsInstant;
    const limits = { ...DEFAULT_LIMITS, plans_per_keeper_per_day: 1 };
    const counted: string[] = [];
    for (const p of out.parts) {
      const r = await claimKeeperPlan(store, { keeper, at, plan: p.plan, confirmed: false }, limits, new Set(keys));
      counted.push(r.ok ? r.counted : r.reason);
    }
    expect(counted).toEqual(["slot", "case_counted", "case_counted"]);
  });

  it("takes actors origin first, then newest first", () => {
    expect(partOrder(caseOf([ROLES[0] as DefendActor, KEY, ROLES[3] as DefendActor])).map((a) => a.actor_id)).toEqual([
      "a/key",
      "a/r3",
      "a/r0",
    ]);
    expect(
      originLineageFollow(
        caseOf([actor("ip", "source_ip", { kind: "ip", address: "198.50.113.7/32" })]),
        NOW,
        DEFAULT_LIMITS,
        new Set(["aws.iam.role.quarantine"]),
      ),
    ).toBeNull();
  });

  it("over seeded cases: parts within caps, disjoint, deterministic, and together the whole single plan", () => {
    const big = { ...DEFAULT_LIMITS, plan_steps: 60, plan_principals_contained: 40, plan_critical_steps: 10 };
    for (let seed = 1; seed <= 60; seed++) {
      let x = seed * 7919;
      const r = (): number => {
        x = (x * 1103515245 + 12345) % 2147483648;
        return x / 2147483648;
      };
      const n = 2 + Math.floor(r() * 7);
      const actors: DefendActor[] = [KEY];
      for (let i = 0; i < n; i++) {
        actors.push(
          r() < 0.5
            ? role(`r${i}`, Math.floor(r() * 50))
            : actor(
                `k${i}`,
                "access_key",
                { kind: "iam.access_key", target: keyTarget(`u${i}`, `k${i}`) },
                {
                  last_seen: `2026-10-20T10:${String(Math.floor(r() * 50)).padStart(2, "0")}:00Z`,
                },
              ),
        );
      }
      const limits = { ...big, plan_steps: 2 + Math.floor(r() * 4) };
      const whole = partsOf(actors, big).out;
      const a = partsOf(actors, limits).out;
      const b = partsOf([...actors].reverse(), limits).out;
      expect(JSON.stringify(a), `seed ${seed}`).toBe(JSON.stringify(b));
      if (!a.ok || !whole.ok) throw new Error(`seed ${seed}: no plan`);
      const keys = (ps: typeof a.parts) => ps.flatMap((p) => p.plan.steps.map((s) => observationKey(s.act, s.target)));
      const got = keys(a.parts);
      expect(new Set(got).size, `seed ${seed} disjoint`).toBe(got.length);
      expect([...got].sort(), `seed ${seed} whole`).toEqual([...keys(whole.parts)].sort());
      for (const p of a.parts) expect(planCapHit(p.plan, limits), `seed ${seed}`).toBeNull();
      expect(a.parts[0]?.actor_ids[0]).toBe("a/key");
    }
  });
});
