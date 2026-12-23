import { describe, expect, it } from "vitest";
import { type AuthenticEvent, authenticEvent } from "../intake/authentic.js";
import { envelope } from "../intake/testing.js";
import {
  closeSources,
  FOLLOW_TRIGGER_NAMES,
  type FollowScope,
  matchFollow,
  type SourceAdditions,
  triggerName,
} from "./match.js";

// acceptance: the follow clause's trigger test, as properties over seeded random events. It fires only for a closed
// name, a successful call, inside the window, and an identity AWS wrote that is a source (or a session into a fenced
// principal); nothing an actor chose moves it.

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const R = rng(0xd14);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(R() * xs.length)] as T;
const chance = (p: number): boolean => R() < p;

const A = "111122223333";
const B = "444455556666";
const OUT = "999988887777";
const ESTATE = new Set([A, B]);
const FROM = Date.parse("2026-10-22T10:00:00Z");
const UNTIL = Date.parse("2026-10-22T16:00:00Z");

const KEYS = ["AKIAAAAAAAAAAAAAAAA1", "AKIAAAAAAAAAAAAAAAA2", "ASIAAAAAAAAAAAAAAAA3", "ASIAAAAAAAAAAAAAAAA4"];
const USERS = [`arn:aws:iam::${A}:user/mallory`, `arn:aws:iam::${A}:user/alice`, `arn:aws:iam::${B}:user/m2`];
const ROLES = [`arn:aws:iam::${A}:role/ci`, `arn:aws:iam::${A}:role/path/x/ops`, `arn:aws:iam::${B}:role/app`];
const NOISE = ["DescribeInstances", "ListUsers", "GetObject", "PutObject", "DeleteUser", "CreateBucket", "TagRole"];
const NAMES = [...FOLLOW_TRIGGER_NAMES, "CreateFunction20150331", "UpdateFunctionConfiguration20150331v2", ...NOISE];

const SCOPE = { accounts: ESTATE };

interface Shape {
  name: string;
  error: boolean;
  at: number;
  who: { kind: "user"; arn: string; key: string } | { kind: "role"; role: string; key: string } | { kind: "web" };
  roleName: string;
  userName: string;
  assumed: string;
  noise: string;
}

function shape(): Shape {
  const k = R();
  const who: Shape["who"] =
    k < 0.45
      ? { kind: "user", arn: pick(USERS), key: pick(KEYS) }
      : k < 0.9
        ? { kind: "role", role: pick(ROLES), key: pick(KEYS) }
        : { kind: "web" };
  const assumedRole = pick([...ROLES, `arn:aws:iam::${OUT}:role/exfil`]);
  return {
    name: pick(NAMES),
    error: chance(0.15),
    at: FROM - 3_600_000 + Math.floor(R() * (UNTIL - FROM + 7_200_000)),
    who,
    roleName: pick(["ci", "ops", "app", "other"]),
    userName: pick(["mallory", "alice", "m2", "new1"]),
    assumed: assumedRole,
    noise: pick(["curl/8", "aws-cli/2 <script>", "Boto3"]),
  };
}

function roleName(arn: string): string {
  return arn.slice(arn.lastIndexOf("/") + 1);
}
function accountOf(arn: string): string {
  return arn.split(":")[4] as string;
}

function eventOf(s: Shape): AuthenticEvent {
  const identity =
    s.who.kind === "user"
      ? { type: "IAMUser", arn: s.who.arn, accountId: accountOf(s.who.arn), accessKeyId: s.who.key }
      : s.who.kind === "role"
        ? {
            type: "AssumedRole",
            arn: `arn:aws:sts::${accountOf(s.who.role)}:assumed-role/${roleName(s.who.role)}/sess`,
            accountId: accountOf(s.who.role),
            accessKeyId: s.who.key,
            sessionContext: { sessionIssuer: { type: "Role", arn: s.who.role, accountId: accountOf(s.who.role) } },
          }
        : { type: "WebIdentityUser", principalId: "accounts.example.com:app:sub", userName: "sub" };
  const assume = /^AssumeRole/.test(s.name);
  const detail: Record<string, unknown> = {
    eventName: s.name,
    eventTime: new Date(s.at).toISOString().replace(/\.\d{3}Z$/, "Z"),
    userIdentity: identity,
    userAgent: s.noise,
    sourceIPAddress: "198.51.100.7",
    requestParameters: {
      roleName: s.roleName,
      userName: s.userName,
      roleArn: s.assumed,
      policyDocument: s.noise,
      description: `${s.noise} source arn:aws:iam::${A}:user/mallory`,
    },
    responseElements: assume
      ? {
          assumedRoleUser: {
            arn: `arn:aws:sts::${accountOf(s.assumed)}:assumed-role/${roleName(s.assumed)}/sess`,
            assumedRoleId: "AROAAAAAAAAAAAAAAAAAA:s",
          },
        }
      : null,
  };
  if (s.error) detail.errorCode = "AccessDenied";
  const r = authenticEvent(JSON.stringify(envelope({}, detail)), SCOPE);
  if (!r.ok) throw new Error(r.reason);
  return r.event;
}

function scopeOf(sources: SourceAdditions, fenced: readonly string[] = [], created: readonly string[] = []) {
  return {
    sources: {
      access_key_ids: new Set(sources.access_key_ids ?? []),
      principal_arns: new Set(sources.principal_arns ?? []),
      issuer_role_arns: new Set(sources.issuer_role_arns ?? []),
    },
    fenced: new Set(fenced),
    created_users: new Set(created),
    estate_accounts: ESTATE,
    from_ms: FROM,
    until_ms: UNTIL,
  } satisfies FollowScope;
}

function randomScope(): FollowScope {
  const some = <T>(xs: readonly T[]): T[] => xs.filter(() => chance(0.4));
  return scopeOf(
    { access_key_ids: some(KEYS), principal_arns: some(USERS), issuer_role_arns: some(ROLES) },
    some([...ROLES, ...USERS]),
    some(USERS),
  );
}

const RUNS = 4000;

describe("the follow clause's trigger (B1.9)", () => {
  it("fires only on a closed name, a successful call, inside the window", () => {
    let fired = 0;
    for (let i = 0; i < RUNS; i++) {
      const s = shape();
      const m = matchFollow(eventOf(s), randomScope());
      if (!m.fires) continue;
      fired++;
      expect(FOLLOW_TRIGGER_NAMES).toContain(triggerName(s.name));
      expect(s.error).toBe(false);
      expect(s.at >= FROM && s.at <= UNTIL).toBe(true);
    }
    expect(fired).toBeGreaterThan(RUNS / 20);
  });

  it("needs a source among the identity fields AWS wrote, except for a session into a fenced principal", () => {
    for (let i = 0; i < RUNS; i++) {
      const s = shape();
      const scope = randomScope();
      const m = matchFollow(eventOf(s), scope);
      if (!m.fires) continue;
      if (m.kind === "session_into_fenced") {
        expect([...scope.fenced].map(roleName)).toContain(roleName(s.assumed));
        continue;
      }
      const src = scope.sources;
      const by =
        s.who.kind === "user"
          ? src.access_key_ids.has(s.who.key) || src.principal_arns.has(s.who.arn)
          : s.who.kind === "role"
            ? src.access_key_ids.has(s.who.key) ||
              src.issuer_role_arns.has(s.who.role) ||
              src.principal_arns.has(s.who.role) ||
              (m.kind === "session_by_fenced" && scope.fenced.has(s.who.role))
            : false;
      expect(by || (m.kind === "session_by_fenced" && s.who.kind === "user" && scope.fenced.has(s.who.arn))).toBe(true);
    }
  });

  it("is monotone in its sources: closing them over more targets never stops a firing", () => {
    for (let i = 0; i < RUNS; i++) {
      const e = eventOf(shape());
      const scope = randomScope();
      const before = matchFollow(e, scope);
      const wider = {
        ...scope,
        sources: closeSources(scope.sources, {
          access_key_ids: [pick(KEYS)],
          principal_arns: [pick(USERS)],
          issuer_role_arns: [pick(ROLES)],
        }),
      };
      if (before.fires) expect(matchFollow(e, wider).fires).toBe(true);
    }
  });

  it("ignores every field an actor chose: user agent, address, and request text it does not need", () => {
    for (let i = 0; i < RUNS / 4; i++) {
      const s = shape();
      const scope = randomScope();
      const a = matchFollow(eventOf(s), scope);
      const b = matchFollow(
        eventOf({ ...s, noise: pick(["x", "arn:aws:iam::111122223333:role/ci", "AKIAAAAAAAAAAAAAAAA1"]) }),
        scope,
      );
      expect(b).toEqual(a);
    }
  });

  it("reads Lambda's dated names as their base names", () => {
    expect(triggerName("CreateFunction20150331")).toBe("CreateFunction");
    expect(triggerName("UpdateFunctionConfiguration20150331v2")).toBe("UpdateFunctionConfiguration");
    expect(triggerName("CreateEventSourceMapping20150331")).toBe("CreateEventSourceMapping");
    expect(triggerName("CreateFunctionX")).toBeNull();
    expect(triggerName("DescribeInstances")).toBeNull();
  });
});

describe("the wider triggers, case by case", () => {
  const user = USERS[0] as string;
  const key = KEYS[0] as string;
  const base: Shape = {
    name: "CreateUser",
    error: false,
    at: FROM + 60_000,
    who: { kind: "user", arn: user, key },
    roleName: "other",
    userName: "new1",
    assumed: ROLES[0] as string,
    noise: "x",
  };
  const src = scopeOf({ principal_arns: [user] });

  it("fires on a creation by a source, by its key, its ARN or its session's issuer", () => {
    expect(matchFollow(eventOf(base), src)).toMatchObject({ fires: true, kind: "creation", trigger: "CreateUser" });
    expect(matchFollow(eventOf(base), scopeOf({ access_key_ids: [key] }))).toMatchObject({ fires: true });
    const role = { ...base, who: { kind: "role" as const, role: ROLES[1] as string, key: KEYS[3] as string } };
    expect(matchFollow(eventOf(role), scopeOf({ issuer_role_arns: [ROLES[1] as string] }))).toMatchObject({
      fires: true,
      source: "issuer",
    });
    expect(matchFollow(eventOf(base), scopeOf({ principal_arns: [USERS[1] as string] }))).toEqual({
      fires: false,
      why: "no_source",
    });
  });

  it("refuses a failed call and a call outside the window", () => {
    expect(matchFollow(eventOf({ ...base, error: true }), src)).toEqual({ fires: false, why: "error" });
    expect(matchFollow(eventOf({ ...base, at: FROM - 1000 }), src)).toEqual({ fires: false, why: "outside_window" });
    expect(matchFollow(eventOf({ ...base, at: UNTIL + 1000 }), src)).toEqual({ fires: false, why: "outside_window" });
  });

  it("fires on a policy put on another role, never on the caller's own role", () => {
    const role = { ...base, name: "PutRolePolicy", who: { kind: "role" as const, role: ROLES[0] as string, key } };
    const s = scopeOf({ issuer_role_arns: [ROLES[0] as string] });
    expect(matchFollow(eventOf({ ...role, roleName: "ci" }), s)).toEqual({ fires: false, why: "not_on_other" });
    expect(matchFollow(eventOf({ ...role, roleName: "ops" }), s)).toMatchObject({
      fires: true,
      kind: "grant_on_other",
    });
    expect(matchFollow(eventOf({ ...base, name: "AttachRolePolicy", roleName: "ci" }), src)).toMatchObject({
      fires: true,
      kind: "grant_on_other",
    });
  });

  it("fires on an MFA device enabled on a user the swarm created, not on anyone else", () => {
    const e = { ...base, name: "EnableMFADevice", userName: "new1" };
    expect(matchFollow(eventOf(e), src)).toEqual({ fires: false, why: "not_created_user" });
    const s = scopeOf({ principal_arns: [user] }, [], [`arn:aws:iam::${A}:user/new1`]);
    expect(matchFollow(eventOf(e), s)).toMatchObject({ fires: true, kind: "mfa_on_created" });
    expect(matchFollow(eventOf({ ...base, name: "CreateVirtualMFADevice" }), src)).toMatchObject({ kind: "creation" });
  });

  it("fires on an AssumeRole out of the estate, but not on one inside it", () => {
    const e = { ...base, name: "AssumeRole", assumed: `arn:aws:iam::${OUT}:role/exfil` };
    expect(matchFollow(eventOf(e), src)).toMatchObject({ fires: true, kind: "assume_out_of_estate" });
    expect(matchFollow(eventOf({ ...e, assumed: ROLES[2] as string }), src)).toEqual({
      fires: false,
      why: "not_qualifying",
    });
  });

  it("fires on a session minted by or into a fenced principal, whoever asked for it", () => {
    const into = {
      ...base,
      name: "AssumeRoleWithWebIdentity",
      who: { kind: "web" as const },
      assumed: ROLES[1] as string,
    };
    expect(matchFollow(eventOf(into), scopeOf({}, [ROLES[1] as string]))).toMatchObject({
      fires: true,
      kind: "session_into_fenced",
      source: "fenced",
    });
    expect(matchFollow(eventOf(into), scopeOf({}, [ROLES[0] as string]))).toEqual({ fires: false, why: "no_source" });
    const by = { ...base, name: "GetSessionToken" };
    expect(matchFollow(eventOf(by), scopeOf({}, [user]))).toMatchObject({ fires: true, kind: "session_by_fenced" });
    const byRole = { ...base, name: "AssumeRole", who: { kind: "role" as const, role: ROLES[0] as string, key } };
    expect(
      matchFollow(eventOf({ ...byRole, assumed: ROLES[2] as string }), scopeOf({}, [ROLES[0] as string])),
    ).toMatchObject({
      fires: true,
      kind: "session_by_fenced",
    });
  });

  it("closes sources as a union: monotone, idempotent, order-free", () => {
    const a = scopeOf({ access_key_ids: [KEYS[0] as string] }).sources;
    const t1 = { access_key_ids: [KEYS[1] as string], principal_arns: [USERS[0] as string] };
    const t2 = { issuer_role_arns: [ROLES[0] as string] };
    const x = closeSources(closeSources(a, t1), t2);
    const y = closeSources(closeSources(a, t2), t1);
    expect([...x.access_key_ids].sort()).toEqual([...y.access_key_ids].sort());
    expect([...closeSources(x, t1).principal_arns]).toEqual([...x.principal_arns]);
    expect(x.access_key_ids.has(KEYS[0] as string)).toBe(true);
    // Malformed identifiers never join.
    expect(closeSources(a, { access_key_ids: ["nope"], principal_arns: ["*"] }).principal_arns.size).toBe(0);
  });
});
