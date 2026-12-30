import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { type CaseForDefend, type ExactTarget, scanTarget } from "../defend/case-input.js";
import { planWordsMismatch } from "../defend/plan-words.js";
import { ACCOUNT as HUB_ACCOUNT } from "../testing/authority-ledger.js";
import { INSTALL_ID, TARGET_ACCOUNT, uniqueIdOf, VerifierWorld } from "../testing/verifier-world.js";
import { BLOCK_SET_V4, BLOCK_SET_V6 } from "./actions/ipset.js";
import { verifierWake } from "./main.js";
import type { DefendTarget } from "./parse.js";
import { currentPlanBytes, currentPlanKey } from "./plan/rebuild-wake.js";
import { parsePlan } from "./plan/records.js";
import {
  CASE_PLANS_PREFIX,
  CASES_PREFIX,
  MAX_PLAN_TRIES,
  PLAN_REQUESTS_PREFIX,
  PLAN_TRIES_PREFIX,
  PLANS_PER_SWEEP,
  PROPOSALS_PREFIX,
  partId,
  readAsk,
} from "./steps-plans.js";
import { STEP_RESERVE_MS, SWEEP_TIMEOUT_MS } from "./sweep.js";
import { net as network, fixture as taskFixture, target as taskTarget } from "./testing/__fixtures__/ecs-network.js";
import { actor, caseOf, instanceTarget, podTarget } from "./testing/case-input.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// (WIRING-AUDIT-2): sweep step 11 through the verifier's own entry and ports. The case page's ask and the scanner's
// proposal are answered with a response plan built from the case object the scanner handed Defend, every target pinned
// by the verifier's own observe-mode reads; at most five a sweep.

type Obj = Record<string, Json>;
const ROOT = `wardensec/${INSTALL_ID}/`;
const CROCK = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** A ULID at `ms` with a fixed random part. */
function ulidAt(ms: number, n: number): string {
  let t = "";
  for (let i = 0, v = ms; i < 10; i++, v = Math.floor(v / 32)) t = CROCK[v % 32] + t;
  return `${t}${n
    .toString(32)
    .toUpperCase()
    .replace(/[ILOU]/g, "Z")
    .padStart(16, "0")}`;
}
const hourOf = (ms: number): string => new Date(ms).toISOString().slice(0, 13).replace(/[-T]/g, "");
const sha = (c: string): string => c.repeat(64);

function principal(
  type: "iam.user" | "iam.role",
  arn: string,
  unique_id?: string,
): Extract<ExactTarget, { kind: "iam.user" | "iam.role" }> {
  const target = {
    cloud: "aws" as const,
    account: arn.split(":")[4] as string,
    region: "global",
    type,
    arn,
    ...(unique_id ? { unique_id } : {}),
  };
  return { kind: type, target };
}

/** A world whose Defend scope holds the fake estate's account, with alice (a user) and app (a role) in it. */
function world() {
  const w = new VerifierWorld({ held: "account", classes: ["identity", "contain", "exposure"] });
  const alice = w.fake.addUser("alice");
  const app = w.fake.addRole("app");
  return { w, alice, app };
}

/** The case the scanner hands Defend: alice is the origin, named by her ARN alone. */
function caseFor(arn: string, n = 1, unique_id?: string): CaseForDefend {
  return caseOf([actor("alice", "principal", principal("iam.user", arn, unique_id), { role_in_case: "origin" })], {
    case_id: sha(String(n % 10)),
    case_sha256: sha("abcdef"[n % 6] as string),
  });
}

function put(w: VerifierWorld, key: string, text: string, ms: number): void {
  w.state.clock = () => ms;
  w.state.put(`${ROOT}${key}`, text);
  w.state.clock = null;
}

function handCase(w: VerifierWorld, c: CaseForDefend, ms: number): void {
  put(w, `${CASES_PREFIX}${c.case_sha256}.json`, canon(c as unknown as Json), ms);
}

/** The case page's ask, as the console files it (src/defend/contain.ts casePlanAskText). */
function ask(w: VerifierWorld, c: CaseForDefend, ms: number, n: number): string {
  const id = ulidAt(ms, n);
  const body = {
    v: 1,
    kind: "defend.case_plan_request",
    instance_id: INSTALL_ID,
    created: formatUtcSeconds(Math.floor(ms / 1000) * 1000),
    actor_sub: "keeper@example.test",
    case_id: c.case_id,
    case_sha256: c.case_sha256,
    linked: [],
    remainder_of: null,
  };
  put(w, `${CASE_PLANS_PREFIX}${hourOf(ms)}/${id}.json`, canon(body), ms);
  return id;
}

const objectText = (w: VerifierWorld, key: string): string | null =>
  w.state.objects.find((o) => o.key === `${ROOT}${key}`)?.body.toString("utf8") ?? null;

async function sweep(w: VerifierWorld, ms: number, memos = w.memos()) {
  w.at = ms;
  w.state.clock = () => ms;
  const r = await verifierWake(w.wiring({ standing_orders: () => Promise.resolve("ok") }, memos));
  w.state.clock = null;
  return r;
}

describe("protected principals through the verifier's planning step", () => {
  it.each([
    ["deployer", "deploy"],
    ["operator", "operator"],
    ["borrowed-node", "service"],
    ["installer", "installer"],
    ["sealed-installer", "installer"],
    ["recovery", "recovery"],
    ["gate-recovery", "recovery"],
    ["Wardensec-Defend-Act", "reserved"],
    ["aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_example", "reserved"],
  ])("refuses %s in a case and in a finding request", async (name, reason) => {
    const account = name === "operator" ? HUB_ACCOUNT : TARGET_ACCOUNT;
    const arn = `arn:aws:iam::${account}:role/${name}`;
    const unique_id = uniqueIdOf(arn);
    const params: Record<string, [string, string, string]> = {
      operator: ["hub", "OperatorRoleName", name],
      installer: ["base", "InstallerPrincipals", arn],
      "sealed-installer": ["base", "InstallerPrincipals", arn],
      "gate-recovery": ["gate", "BreakglassPrincipals", arn],
      "borrowed-node": ["base", "NodeRoleArn", arn],
    };
    const param = params[name];
    const w = new VerifierWorld({
      ...(account === HUB_ACCOUNT ? {} : { held: "account" }),
      targetAccount: account,
      settings: {
        deploy_assumers: name === "deployer" ? [{ arn, unique_id }] : [],
        ...(name === "recovery" ? { breakglass: [{ arn, unique_id }] } : {}),
      },
      params: param
        ? [
            {
              stack: param[0],
              name: param[1],
              value_sha256: createHash("sha256").update(param[2]).digest("hex"),
              shown: name === "sealed-installer" ? "" : param[2],
            },
          ]
        : [],
    });
    const roleName = name.slice(name.lastIndexOf("/") + 1);
    w.fake.addRole(roleName, { id: unique_id, path: `/${name.slice(0, name.lastIndexOf("/") + 1)}` });
    const ms = w.at;
    const exact = principal("iam.role", arn);
    const c = caseOf([actor("subject", "principal", exact, { role_in_case: "origin" })]);
    handCase(w, c, ms);
    const caseId = ask(w, c, ms, 1);
    const findingId = ulidAt(ms, 2);
    put(
      w,
      `${PLAN_REQUESTS_PREFIX}${hourOf(ms)}/${findingId}.json`,
      canon({
        v: 1,
        kind: "defend.plan",
        instance_id: INSTALL_ID,
        created: formatUtcSeconds(ms),
        actor_sub: "keeper@example.test",
        intent: "apply",
        items: [{ action: "aws.iam.role.quarantine", time_box_s: 600, target: exact.target }],
        evidence: { kind: "keeper_statement", statement: "Contain the affected role." },
      } as unknown as Json),
      ms,
    );
    await sweep(w, ms + 1000);
    for (const id of [caseId, findingId]) {
      expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
      expect(objectText(w, `defend/plan-refs/${id}.json`)).toBeNull();
      expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({
        why: "protected_target",
        protection: reason,
        target: { arn, unique_id },
      });
    }
    expect(w.fake.calls.some((c) => c.operation === "GetRole" && c.params.RoleName === roleName)).toBe(true);
    expect(w.fake.calls.filter((c) => !/^(Get|List)/.test(c.operation))).toEqual([]);
  });
});

describe("step 11 answers a case plan ask through the verifier's entry", () => {
  it("builds the plan under the ask's own id, pinned to alice's live id, and moves the case's current pointer", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const c = caseFor(alice.arn);
    handCase(w, c, ms);
    const id = ask(w, c, ms, 1);
    const r = await sweep(w, ms + 1000);
    expect("outcomes" in r.result && r.result.outcomes.plan_requests).toBe("ok");

    const text = objectText(w, `defend/plans/${id}.json`);
    expect(text).not.toBeNull();
    const plan = parsePlan(text as string);
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    // The console's checks: the verifier's own reader, its canonical bytes, its id and words.
    expect(canon(plan.value as unknown as Json)).toBe(text);
    expect(plan.value.plan_id).toBe(id);
    expect(plan.value.case_id).toBe(c.case_id);
    expect(plan.value.instance_id).toBe(INSTALL_ID);
    expect(planWordsMismatch(plan.value)).toBeNull();
    // The ARN the case named is bound to the id IAM returned now.
    expect(plan.value.steps.length).toBeGreaterThan(0);
    for (const s of plan.value.steps) expect(s.target.unique_id).toBe(alice.id);
    expect(plan.value.steps.map((s) => s.act)).toContain("aws.iam.user.fence");

    expect(objectText(w, currentPlanKey(c.case_id))).toBe(currentPlanBytes(c.case_id, id).toString("utf8"));
    // Every read was made under an observe session bound to this plan and its target, and nothing was written.
    const observe = w.assumes.filter((a) => a.tags?.some((t) => t.key === "wd-act" && t.value === id));
    expect(observe.length).toBeGreaterThan(0);
    for (const a of observe) {
      expect(Object.fromEntries((a.tags ?? []).map((t) => [t.key, t.value]))).toMatchObject({ "wd-mode": "observe" });
      expect(a.roleArn).toBe(`arn:aws:iam::${TARGET_ACCOUNT}:role/Wardensec-Defend-Act`);
    }
    expect(w.fake.calls.filter((x) => !/^(Get|List)/.test(x.operation))).toEqual([]);

    // A second sweep answers nothing twice.
    const before = w.state.objects.length;
    await sweep(w, ms + 61_000);
    expect(w.state.objects.filter((o) => o.key.includes("/defend/plans/")).length).toBe(
      w.state.objects.slice(0, before).filter((o) => o.key.includes("/defend/plans/")).length,
    );
  });

  it("answers the scanner's case_plan proposal under the proposal's id", async () => {
    const { w, app } = world();
    const ms = w.at;
    const c = caseOf(
      [
        actor("app", "principal", principal("iam.role", app.arn), {
          role_in_case: "origin",
          facts: { shared_role_test_passed: true },
        }),
      ],
      { case_id: sha("7"), case_sha256: sha("8") },
    );
    handCase(w, c, ms);
    const id = ulidAt(ms, 9);
    const proposal = {
      v: 1,
      kind: "case_plan",
      instance_id: INSTALL_ID,
      run_id: ulidAt(ms - 60_000, 1),
      created: new Date(ms).toISOString(),
      request: { case_id: c.case_id, case_sha256: c.case_sha256, built_at: new Date(ms).toISOString(), requests: [] },
    };
    put(w, `${PROPOSALS_PREFIX}${hourOf(ms)}/${id}.json`, JSON.stringify(proposal), ms);
    await sweep(w, ms + 1000);
    const plan = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    expect(new Set(plan.value.steps.map((s) => s.target.unique_id))).toEqual(new Set([app.id]));
  });

  it("builds at most five plans a sweep; the sixth ask waits for the next sweep", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const ids: string[] = [];
    for (let n = 1; n <= PLANS_PER_SWEEP + 1; n++) {
      const c = caseFor(alice.arn, n);
      handCase(w, c, ms);
      ids.push(ask(w, c, ms + n, n));
    }
    const memos = w.memos();
    await sweep(w, ms + 1000, memos);
    const answered = () => ids.filter((id) => objectText(w, `defend/plans/${id}.json`) !== null);
    expect(answered()).toEqual(ids.slice(0, PLANS_PER_SWEEP));
    await sweep(w, ms + 61_000, memos);
    expect(answered()).toEqual(ids);
  });

  it("does not plan a principal recreated under the same name: its id is not the one the case saw", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const c = caseFor(alice.arn, 1, "AIDAOLDOLDOLDOLDOLDO");
    handCase(w, c, ms);
    const id = ask(w, c, ms, 1);
    await sweep(w, ms + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "no_steps" });
  });

  it("answers an ask whose case version it does not hold with a closed refusal, once", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const id = ask(w, caseFor(alice.arn), ms, 1);
    await sweep(w, ms + 1000);
    expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toEqual({
      v: 1,
      plan_id: id,
      case_id: sha("1"),
      why: "no_case",
    });
    expect(w.assumes.filter((a) => a.tags?.some((t) => t.value === id))).toEqual([]);
  });

  it("refuses both scanner and human requests to plan from an advisory attack", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const c = { ...caseFor(alice.arn), origin: "model-found", status: "active_attack" as const };
    // Even a misplaced advisory record under the response-planning prefix cannot be read as a Defend case.
    handCase(w, c, ms);
    const human = ask(w, c, ms, 1);
    const automatic = ulidAt(ms, 9);
    const at = new Date(ms).toISOString();
    const proposal = {
      v: 1,
      kind: "case_plan",
      instance_id: INSTALL_ID,
      run_id: ulidAt(ms - 60_000, 1),
      created: at,
      request: { case_id: c.case_id, case_sha256: c.case_sha256, built_at: at, requests: [] },
    };
    put(w, `${PROPOSALS_PREFIX}${hourOf(ms)}/${automatic}.json`, JSON.stringify(proposal), ms);
    await sweep(w, ms + 1000);
    for (const id of [human, automatic]) {
      expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
      expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "no_case" });
      expect(w.assumes.filter((a) => a.tags?.some((t) => t.value === id))).toEqual([]);
    }
  });

  it("builds nothing for an install whose Defend scope does not hold the target's account", async () => {
    const w = new VerifierWorld();
    const alice = w.fake.addUser("alice");
    const c = caseFor(alice.arn);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    expect(w.assumes.filter((a) => a.tags?.some((t) => t.value === id))).toEqual([]);
  });
});

describe("step 11 within its sweep", () => {
  it("leaves step 12 its time for a 400-actor case whose every STS call is slow", async () => {
    const { w } = world();
    const ms = w.at;
    const actors = Array.from({ length: 400 }, (_, n) => {
      const u = w.fake.addUser(`user${n}`);
      return actor(`u${n}`, "principal", principal("iam.user", u.arn), n === 0 ? { role_in_case: "origin" } : {});
    });
    const c = caseOf(actors, { case_id: sha("4"), case_sha256: sha("5") });
    handCase(w, c, ms);
    const ids = Array.from({ length: PLANS_PER_SWEEP }, (_, k) => ask(w, c, ms + k + 1, k + 1));
    // Every assume takes a second of the sweep's clock.
    const aws = w.aws.bind(w);
    w.aws = () => {
      const a = aws();
      return {
        ...a,
        sts: {
          ...a.sts,
          assumeRole: (input) => {
            w.at += 1000;
            return a.sts.assumeRole(input);
          },
        },
      };
    };
    const start = ms + 1000;
    const r = await sweep(w, start);
    expect("outcomes" in r.result && r.result.outcomes.health).not.toBe("deferred");
    expect(w.at - start).toBeLessThanOrEqual(SWEEP_TIMEOUT_MS - STEP_RESERVE_MS);
    // Its parts went in from the last to the first: part 1, the answer itself, was written after all of them.
    const written = w.state.objects.filter((o) => /\/defend\/plans\/[0-9A-Z]{26}\.json$/.test(o.key)).map((o) => o.key);
    expect(written.length).toBeGreaterThan(1);
    expect(written.at(-1)).toBe(`${ROOT}defend/plans/${ids[0]}.json`);
    // The first ask was planned within its caps; the rest wait for the next sweep, unrefused and untried.
    expect(parsePlan(objectText(w, `defend/plans/${ids[0]}.json`) ?? "").ok).toBe(true);
    for (const id of ids.slice(1)) {
      expect(objectText(w, `defend/plans/refused/${id}.json`)).toBeNull();
      expect(objectText(w, `${PLAN_TRIES_PREFIX}${id}/1.json`)).toBeNull();
    }
  });
});

describe("an ask that keeps failing", () => {
  it("waits behind fresh asks, then is refused unread after its last try", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const stale: string[] = [];
    for (let n = 1; n <= PLANS_PER_SWEEP; n++) {
      const c = caseFor(alice.arn, n);
      handCase(w, c, ms);
      stale.push(ask(w, c, ms + n, n));
    }
    w.stsWorks = false;
    await sweep(w, ms + 1000);
    for (const id of stale) {
      expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
      expect(objectText(w, `${PLAN_TRIES_PREFIX}${id}/1.json`)).not.toBeNull();
    }
    // A fresh ask is answered ahead of the five that failed, though it is the newest.
    w.stsWorks = true;
    const c = caseFor(alice.arn, 6);
    handCase(w, c, ms);
    const fresh = ask(w, c, ms + 30_000, 6);
    w.stsWorks = false;
    const sts = w.aws.bind(w);
    w.aws = () => {
      const a = sts();
      return {
        ...a,
        sts: {
          ...a.sts,
          assumeRole: (input) =>
            input.tags?.some((t) => t.value === fresh)
              ? (() => {
                  w.stsWorks = true;
                  const out = a.sts.assumeRole(input);
                  w.stsWorks = false;
                  return out;
                })()
              : a.sts.assumeRole(input),
        },
      };
    };
    await sweep(w, ms + 61_000);
    expect(objectText(w, `defend/plans/${fresh}.json`)).not.toBeNull();
    // One of the five waited a sweep behind the fresh ask, so the last is refused a sweep later.
    for (let k = 3; k <= MAX_PLAN_TRIES + 1; k++) await sweep(w, ms + k * 60_000);
    for (const id of stale) {
      expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "unread" });
    }
  });

  it("is refused unread when it fails in the last hour the sweep lists", async () => {
    const { w, alice } = world();
    const ms = w.at;
    const c = caseFor(alice.arn);
    handCase(w, c, ms);
    const id = ask(w, c, ms, 1);
    w.stsWorks = false;
    const late = (Math.floor(ms / 3_600_000) + 2) * 3_600_000 + 60_000;
    await sweep(w, late);
    expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "unread" });
  });
});

describe("the ask readers", () => {
  const key = `${CASE_PLANS_PREFIX}2026102310/01J00000000000000000000000.json`;
  const body = (o: Obj = {}) =>
    canon({
      v: 1,
      kind: "defend.case_plan_request",
      instance_id: INSTALL_ID,
      created: "2026-10-23T10:00:00Z",
      actor_sub: "k",
      case_id: sha("1"),
      case_sha256: sha("2"),
      linked: ["a/x"],
      remainder_of: null,
      ...o,
    });
  it("reads the console's ask strictly, for this install only", () => {
    expect(readAsk(key, body(), INSTALL_ID)).toEqual({
      id: "01J00000000000000000000000",
      case_id: sha("1"),
      case_sha256: sha("2"),
      linked: ["a/x"],
      remainder_of: null,
    });
    expect(readAsk(key, body(), "prod-2")).toBeNull();
    expect(readAsk(key, body({ case_id: "x" }), INSTALL_ID)).toBeNull();
    expect(readAsk(key, body({ linked: ["not an actor"] }), INSTALL_ID)).toBeNull();
    expect(readAsk(key, "{not json", INSTALL_ID)).toBeNull();
    expect(readAsk(`${CASE_PLANS_PREFIX}x/y.json`, body(), INSTALL_ID)).toBeNull();
  });
  it("names later parts by ULIDs of the ask's own instant", () => {
    const id = "01J00000000000000000000000";
    expect(partId(id, 1)).toBe(id);
    expect(partId(id, 2)).toMatch(/^01J0000000[0-9A-HJKMNP-TV-Z]{16}$/);
    expect(partId(id, 2)).not.toBe(partId(id, 3));
  });
});

it("answers an ECS cluster request with the named action and mails the reason", async () => {
  const { w } = world();
  const ms = w.at;
  const id = ulidAt(ms, 1);
  const action_id = "k8s.pod.isolate";
  const path = `${PLAN_REQUESTS_PREFIX}${hourOf(ms)}/${id}.json`;
  put(
    w,
    path,
    canon({
      v: 1,
      kind: "defend.plan",
      instance_id: INSTALL_ID,
      created: formatUtcSeconds(ms),
      actor_sub: "keeper@example.test",
      intent: "apply",
      items: [
        {
          action: action_id,
          time_box_s: 600,
          target: {
            cloud: "k8s",
            cluster_arn: `arn:aws:eks:eu-west-1:${TARGET_ACCOUNT}:cluster/watched`,
            kind: "Pod",
            namespace: "default",
            name: "app",
            uid: "12345678-1234-1234-1234-123456789abc",
          },
        },
      ],
      evidence: { kind: "keeper_statement", statement: "Isolate the affected pod." },
    }),
    ms,
  );
  w.at = ms + 1000;
  const wiring = w.wiring({ standing_orders: () => Promise.resolve("ok") });
  await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_HOSTING: "ecs" }) });
  expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({
    action_id,
    action_name: "Isolate pod",
    field: "action",
    why: "not_allowed",
    reason: "this install runs on ECS and has no cluster",
  });
  expect(w.assumes.filter((a) => a.tags?.some((t) => t.value === id))).toEqual([]);
  expect(w.published).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        subject: "Warden Defend request refused",
        message: "Isolate pod (k8s.pod.isolate) was refused because this install runs on ECS and has no cluster.",
      }),
    ]),
  );
});

it("builds a held ECS plan from the installed task observer with read-only sessions", async () => {
  const w = new VerifierWorld({ held: "account", targetAccount: String(taskTarget.account) });
  const { api, writes } = taskFixture();
  const aws = w.aws.bind(w);
  vi.spyOn(w, "aws").mockImplementation((...args) => ({ ...aws(...args), ecsAs: () => api }));
  const member = actor(
    "task",
    "workload",
    { kind: "ecs.task", target: taskTarget },
    { because: { statement_ids: ["s/task"], events: [] } },
  );
  const c = caseOf([member], {
    status: "suspected",
    request: {
      built_at: formatUtcSeconds(Math.floor(w.at / 1000) * 1000),
      urgency: "suspected",
      items: [{ act: "aws.ecs.task.isolate", actor_id: member.actor_id, statement_ids: ["s/task"] }],
    },
  });
  handCase(w, c, w.at);
  const id = ask(w, c, w.at, 1);
  await sweep(w, w.at + 1000);
  const parsed = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
  expect(parsed.ok).toBe(true);
  if (!parsed.ok) return;
  expect(parsed.value.steps[0]).toMatchObject({
    act: "aws.ecs.task.isolate",
    class: "critical",
    tranche: "held",
    binding: { forward: [{ op: "isolate_task_rules", params: network }] },
  });
  const sessions = w.assumes.filter((x) => x.tags?.some((t) => t.value === "aws.ecs.task.isolate"));
  expect(sessions).toHaveLength(1);
  expect(sessions[0]?.tags).toContainEqual({ key: "wd-mode", value: "observe" });
  expect(sessions[0]?.policy).toContain(String(taskTarget.arn));
  expect(writes).toEqual([]);
});

describe("installed EC2 instance observer in step 11", () => {
  const ec2Case = (w: VerifierWorld, hostId: string, vpc: string): CaseForDefend => {
    const member = actor(
      "host",
      "workload",
      {
        kind: "ec2.instance",
        target: {
          cloud: "aws",
          account: w.fake.account,
          region: w.fake.region,
          type: "ec2.instance",
          arn: `arn:aws:ec2:${w.fake.region}:${w.fake.account}:instance/${hostId}`,
          instance_id: hostId,
        },
        vpc_id: vpc,
        role: null,
      },
      { because: { statement_ids: ["s/host"], events: [] } },
    );
    return caseOf([member], {
      status: "suspected",
      request: {
        built_at: formatUtcSeconds(Math.floor(w.at / 1000) * 1000),
        urgency: "suspected",
        items: [{ act: "aws.ec2.instance.isolate", actor_id: member.actor_id, statement_ids: ["s/host"] }],
      },
    });
  };

  it.each([
    ["wardensec:install", INSTALL_ID],
    ["eks:nodegroup-name", "WARDENSEC-control"],
    ["eks:nodegroup-name", "signed-nodes"],
    ["wardensec.ai/node-group", "dedicated-workers"],
  ])("refuses protected EC2 workers during planning (%s = %s)", async (key, value) => {
    const w = new VerifierWorld({
      held: "account",
      settings: { wardensec_node_groups: ["signed-nodes"] },
      params: [
        {
          stack: "cluster",
          name: "NodeGroupName",
          shown: "dedicated-workers",
          value_sha256: createHash("sha256").update("dedicated-workers").digest("hex"),
        },
      ],
    });
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    host.tags.set(key, value);
    const c = ec2Case(w, host.id, vpc);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    expect(objectText(w, `defend/plans/refused/${id}.json`)).toContain('"why":"protected_target"');
    expect(w.fake.calls.some((c) => c.operation === "DescribeNetworkInterfaces")).toBe(false);
    // One page for the refusal, in fixed words, however often the ask is read again.
    await sweep(w, w.at + 61_000);
    const pages = w.published.filter((m) => m.subject === "Warden Defend request refused");
    expect(pages.map((m) => m.message)).toEqual([
      "Isolate instance (aws.ec2.instance.isolate) was refused because the host is protected.",
    ]);
  });

  it.each([
    ["wardensec:install", ""],
    ["wardensec:install", "another"],
    ["wardensec:edge", "private"],
  ])("plans the isolation of a host whose tag is not this install's own (%s = %s)", async (key, value) => {
    const { w } = world();
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    host.tags.set(key, value);
    const c = ec2Case(w, host.id, vpc);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toContain('"act":"aws.ec2.instance.isolate"');
  });

  it("observes the live EC2 instance, binds VPC, per-ENI, and ASG ARNs, and omits standby outside a group", async () => {
    const { w } = world();
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const worker = w.fake.addSecurityGroup(vpc, "worker");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id], [worker.id]] });
    const c = ec2Case(w, host.id, vpc);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);

    const parsed = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(planWordsMismatch(parsed.value)).toBeNull();
    const step = parsed.value.steps[0];
    expect(step).toMatchObject({ act: "aws.ec2.instance.isolate", tranche: "held", class: "standard" });
    const fwd = (step?.binding.forward ?? []) as Obj[];
    expect(fwd.map((f) => [f.op, f.resource_arn])).toEqual([
      ["prepare_isolation_group", `arn:aws:ec2:${w.fake.region}:${w.fake.account}:vpc/${vpc}`],
      ["tag_instance", `arn:aws:ec2:${w.fake.region}:${w.fake.account}:instance/${host.id}`],
      ...[...host.enis]
        .sort()
        .map((eni) => ["isolate_enis", `arn:aws:ec2:${w.fake.region}:${w.fake.account}:network-interface/${eni}`]),
      ["disable_metadata", `arn:aws:ec2:${w.fake.region}:${w.fake.account}:instance/${host.id}`],
    ]);
    // Read-only observe session only: zero EC2 writes during planning.
    expect(w.fake.calls.filter((call) => call.service === "ec2" && !/^Describe/.test(call.operation))).toEqual([]);
    expect(w.refused).toEqual([]);

    // An instance inside an Auto Scaling group binds enter_standby to the exact ASG ARN.
    const asgHost = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const asg = w.fake.addAsg("web-asg", { min: 1, max: 3, instances: [asgHost.id, host.id] });
    const c2 = { ...ec2Case(w, asgHost.id, vpc), case_id: sha("9"), case_sha256: sha("a") };
    handCase(w, c2, w.at);
    const id2 = ask(w, c2, w.at, 2);
    await sweep(w, w.at + 61_000);
    const parsed2 = parsePlan(objectText(w, `defend/plans/${id2}.json`) ?? "");
    expect(parsed2.ok).toBe(true);
    if (!parsed2.ok) return;
    const fwd2 = (parsed2.value.steps[0]?.binding.forward ?? []) as Obj[];
    expect(fwd2.at(-1)).toMatchObject({ op: "enter_standby", resource_arn: asg.arn });
  });

  it.each([
    "missing_instance",
    "stopped",
    "empty_enis",
    "incomplete_enis",
    "tampered_iso",
    "default_egress_iso",
    "vpc_mismatch",
  ] as const)("fails closed with no_steps when live EC2 observation sees %s", async (fault) => {
    const { w } = world();
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id], [web.id]] });
    if (fault === "stopped") host.state = "stopped";
    if (fault === "empty_enis") host.enis = [];
    if (fault === "incomplete_enis") {
      const dropped = w.fake.enis.get(host.enis[1] as string);
      if (dropped !== undefined) dropped.instanceId = null;
    }
    if (fault === "tampered_iso") {
      w.fake.addSecurityGroup(vpc, "wardensec-isolation", {
        tags: { "wardensec:isolation": vpc },
        rules: [{ isEgress: false, protocol: "tcp", cidr: "0.0.0.0/0" }],
      });
    }
    if (fault === "default_egress_iso") {
      w.fake.addSecurityGroup(vpc, "wardensec-isolation", {
        tags: { "wardensec:isolation": vpc },
        rules: [{ isEgress: true, protocol: "-1", cidr: "0.0.0.0/0" }],
      });
    }
    const targetId = fault === "missing_instance" ? "i-0deadbeef00000001" : host.id;
    const caseVpc = fault === "vpc_mismatch" ? "vpc-0fedcba9" : vpc;
    const c = ec2Case(w, targetId, caseVpc);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}")).toMatchObject({ why: "no_steps" });
    expect(w.fake.calls.filter((call) => call.service === "ec2" && !/^Describe/.test(call.operation))).toEqual([]);
  });

  it("exhausts paginated Auto Scaling membership reads and fails closed on truncated pagination", async () => {
    const { w } = world();
    const vpc = "vpc-0123abcd";
    const web = w.fake.addSecurityGroup(vpc, "web");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[web.id]] });
    const asg = w.fake.addAsg("paged-asg", { min: 1, max: 3, instances: [host.id] });
    const origAws = w.aws.bind(w);
    // Page 1 returns empty with a NextToken; page 2 returns the membership.
    let mode: "two_pages" | "truncated" = "two_pages";
    w.aws = () => {
      const a = origAws();
      return {
        ...a,
        asgAs: (keys, region) => {
          const client = a.asgAs(keys, region);
          return {
            ...client,
            describeAutoScalingInstances: (ids, token) => {
              if (mode === "truncated") return Promise.resolve({ items: [], next: "forever-page" });
              if (token === null) return Promise.resolve({ items: [], next: "page-2" });
              return client.describeAutoScalingInstances(ids, null);
            },
          };
        },
      };
    };
    const c = ec2Case(w, host.id, vpc);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    const parsed = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      const fwd = (parsed.value.steps[0]?.binding.forward ?? []) as Obj[];
      expect(fwd.at(-1)).toMatchObject({ op: "enter_standby", resource_arn: asg.arn });
    }

    // Truncated/overflowing pagination must fail closed, never treating the host as non-ASG.
    mode = "truncated";
    const c2 = { ...ec2Case(w, host.id, vpc), case_id: sha("b"), case_sha256: sha("c") };
    handCase(w, c2, w.at);
    const id2 = ask(w, c2, w.at, 2);
    await sweep(w, w.at + 61_000);
    expect(objectText(w, `defend/plans/${id2}.json`)).toBeNull();
  });
});

describe("pod containment through signed cluster scope", () => {
  const cluster = `arn:aws:eks:us-east-1:${TARGET_ACCOUNT}:cluster/work`;
  const other = `${cluster}-other`;
  const target: DefendTarget = { ...podTarget("api"), cluster_arn: cluster };
  const vpc = "vpc-0123abcd";
  // An isolation is offered only after the namespace's other policies are read.
  const policies = "/apis/networking.k8s.io/v1/namespaces/default/networkpolicies";
  const podReads = [["/api/v1/namespaces/default/pods/api"], [policies]];
  // Whether this selects the pod depends on the value of a label Warden has not written yet.
  const byValue = {
    podSelector: {
      matchExpressions: [
        { key: "wardensec.ai/quarantine", operator: "NotIn", values: [`${target.uid}-${"0".repeat(12)}`] },
      ],
    },
    ingress: [{}],
  };
  function scenario(mode: "ecs" | "outside" | "denied" | "missing" | "value" | "active" | "mixed") {
    const w = new VerifierWorld({ held: "account", clusters: [mode === "outside" ? other : cluster] });
    const group = w.fake.addSecurityGroup(vpc, "workers");
    const host = w.fake.addInstance({ vpcId: vpc, subnetId: "subnet-0123abcd", interfaces: [[group.id]] });
    const node = { target: instanceTarget(host.id, w.fake.account), vpc_id: vpc };
    const user = w.fake.addUser("alice");
    const pod = actor("pod", "workload", { kind: "k8s.pod", target, node, role: null });
    const outside = actor("outside", "workload", {
      kind: "k8s.pod",
      target: { ...target, cluster_arn: other },
      node,
      role: null,
    });
    const c = caseOf([...caseFor(user.arn).actors, pod, ...(mode === "mixed" ? [outside] : [])]);
    const getObject = vi.fn((path: string) => {
      if (mode === "denied")
        return Promise.reject(
          Object.assign(new Error("Kubernetes refused the request"), { kind: "client", code: "Kubernetes403" }),
        );
      if (mode === "missing") return Promise.resolve(null);
      if (path === policies)
        return Promise.resolve({
          kind: "NetworkPolicyList",
          metadata: {},
          items: mode === "value" ? [{ spec: byValue }] : [],
        });
      expect(path).toBe("/api/v1/namespaces/default/pods/api");
      return Promise.resolve({
        apiVersion: "v1",
        kind: "Pod",
        metadata: { name: "api", namespace: "default", uid: String(target.uid), resourceVersion: "1" },
        spec: {},
      });
    });
    const write = vi.fn();
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => ({ ...aws(...args), kubeAs: () => ({ getObject, write }) }));
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    w.at += 1000;
    const wiring = w.wiring({ standing_orders: () => Promise.resolve("ok") });
    const run = async () => {
      await verifierWake({ ...wiring, env: () => ({ ...w.env, WD_HOSTING: mode === "ecs" ? "ecs" : "eks" }) });
      const parsed = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
      if (!parsed.ok) throw Error(`No readable response plan for ${mode}: ${parsed.path}`);
      expect(planWordsMismatch(parsed.value)).toBeNull();
      expect(parsed.value.steps.some((s) => s.act === "aws.iam.user.fence")).toBe(true);
      expect(write).not.toHaveBeenCalled();
      return parsed.value;
    };
    return { run, getObject, host, w };
  }
  it.each(["ecs", "outside", "denied", "missing", "value"] as const)(
    "keeps manual pod and held node isolation plus IAM for %s",
    async (mode) => {
      const { run, getObject, host, w } = scenario(mode);
      const plan = await run();
      expect(plan.keeper_tasks).toContainEqual(expect.objectContaining({ code: "isolate_pod_yourself", target }));
      expect(plan.steps).toContainEqual(
        expect.objectContaining({
          act: "aws.ec2.instance.isolate",
          class: "critical",
          tranche: "held",
          target: expect.objectContaining({ instance_id: host.id }),
        }),
      );
      expect(plan.steps.some((s) => s.act === "k8s.pod.isolate")).toBe(false);
      const attempts = mode === "ecs" || mode === "outside" ? 0 : 1;
      expect(getObject).toHaveBeenCalledTimes(mode === "value" ? 2 : attempts);
      expect(w.assumes.filter((a) => a.roleArn.endsWith("Wardensec-Defend-K8s"))).toHaveLength(attempts);
    },
  );
  it("offers the observed pod in an active EKS cluster without node isolation", async () => {
    const { run, getObject } = scenario("active");
    const plan = await run();
    expect(getObject.mock.calls).toEqual(podReads);
    expect(plan.steps).toContainEqual(expect.objectContaining({ act: "k8s.pod.isolate", target }));
    expect(plan.steps.some((s) => s.act === "aws.ec2.instance.isolate")).toBe(false);
    expect(plan.keeper_tasks.some((t) => t.code === "isolate_pod_yourself")).toBe(false);
  });

  it("scopes observations to the exact pod when another cluster has the same UID", async () => {
    const { run, getObject } = scenario("mixed");
    const plan = await run();
    expect(getObject.mock.calls).toEqual(podReads);
    expect(plan.steps.filter((s) => s.act === "k8s.pod.isolate").map((s) => s.target)).toEqual([target]);
    expect(plan.steps).toContainEqual(expect.objectContaining({ act: "aws.ec2.instance.isolate", tranche: "held" }));
    expect(plan.keeper_tasks).toContainEqual(
      expect.objectContaining({ code: "isolate_pod_yourself", target: { ...target, cluster_arn: other } }),
    );
  });

  it.each([
    ["Pod", "k8s.pod.isolate", ["ensure_quarantine_policy", "label_pod"]],
    ["Node", "k8s.node.cordon", ["cordon_node"]],
    ["CronJob", "k8s.cronjob.suspend", ["suspend_cronjob"]],
  ] as const)("plans a scoped %s request through the installed EKS reader", async (kind, action, ops) => {
    const w = new VerifierWorld({ held: "account", clusters: [cluster] });
    const { namespace, ...base } = target;
    const resource = { ...base, kind, ...(kind === "Node" ? {} : { namespace }) };
    const getObject = vi.fn((path: string): Promise<Obj> => {
      if (path === policies) return Promise.resolve({ kind: "NetworkPolicyList", metadata: {}, items: [] });
      return Promise.resolve({
        kind,
        apiVersion: kind === "CronJob" ? "batch/v1" : "v1",
        metadata: {
          name: "api",
          uid: String(target.uid),
          resourceVersion: "1",
          managedFields: [{ manager: "creator" }],
          ...(kind === "Node" ? {} : { namespace: "default" }),
        },
        spec: {},
      });
    });
    const write = vi.fn();
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => ({ ...aws(...args), kubeAs: () => ({ getObject, write }) }));
    const id = ulidAt(w.at, 1);
    put(
      w,
      `${PLAN_REQUESTS_PREFIX}${hourOf(w.at)}/${id}.json`,
      canon({
        v: 1,
        kind: "defend.plan",
        instance_id: INSTALL_ID,
        created: formatUtcSeconds(w.at),
        actor_sub: "keeper@example.test",
        intent: "apply",
        items: [{ action, time_box_s: 600, target: resource }],
        evidence: { kind: "keeper_statement", statement: "Contain the affected workload." },
      }),
      w.at,
    );
    await sweep(w, w.at + 1000);
    const plan = JSON.parse(objectText(w, `defend/plans/${id}.json`) ?? "{}");
    expect(plan.items?.[0]?.target).toEqual(resource);
    expect(plan.items[0].binding.forward.map((s: Obj) => s.op)).toEqual(ops);
    expect(getObject).toHaveBeenCalledTimes(kind === "Pod" ? 2 : 1);
    expect(write).not.toHaveBeenCalled();
  });
});

describe("a pod whose isolation is unproven, with nothing else to do", () => {
  const cluster = `arn:aws:eks:us-east-1:${TARGET_ACCOUNT}:cluster/work`;
  const target: DefendTarget = { ...podTarget("api"), cluster_arn: cluster };
  const allow = (podSelector: Obj): Obj => ({ spec: { podSelector, ingress: [{}] } });
  const values = [`${target.uid}-${"0".repeat(12)}`];
  const byValue = allow({ matchExpressions: [{ key: "wardensec.ai/quarantine", operator: "NotIn", values }] });
  const denied = Object.assign(new Error("Kubernetes refused the request"), { kind: "client", code: "Kubernetes403" });

  /** One ask answered from the pod and the namespace's other policies: its refusal, with no plan and no write. */
  async function refusal(kind: "action" | "case", pod: Obj | Error | null, items: Obj[] | Error): Promise<Obj> {
    const w = new VerifierWorld({ held: "account", clusters: [cluster] });
    const listed = items instanceof Error ? items : { kind: "NetworkPolicyList", metadata: {}, items };
    const getObject = (path: string): Promise<Obj | null> => {
      const found = path.endsWith("/networkpolicies") ? listed : pod;
      return found instanceof Error ? Promise.reject(found) : Promise.resolve(found);
    };
    const write = vi.fn();
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => ({ ...aws(...args), kubeAs: () => ({ getObject, write }) }));
    let id = ulidAt(w.at, 1);
    if (kind === "case") {
      // What the scan hands over for a pod: no node and no role, so no other step can stand in for it.
      const c = caseOf([actor("pod", "workload", { kind: "k8s.pod", target, node: null, role: null })]);
      handCase(w, c, w.at);
      id = ask(w, c, w.at, 1);
    } else {
      const request = {
        v: 1,
        kind: "defend.plan",
        instance_id: INSTALL_ID,
        created: formatUtcSeconds(w.at),
        actor_sub: "keeper@example.test",
        intent: "apply",
        items: [{ action: "k8s.pod.isolate", time_box_s: 600, target }],
        evidence: { kind: "keeper_statement", statement: "Isolate the affected pod." },
      };
      put(w, `${PLAN_REQUESTS_PREFIX}${hourOf(w.at)}/${id}.json`, canon(request as unknown as Json), w.at);
    }
    await sweep(w, w.at + 1000);
    expect(objectText(w, `defend/plans/${id}.json`)).toBeNull();
    expect(write).not.toHaveBeenCalled();
    return JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}");
  }
  const live = (spec: Obj = {}, uid = String(target.uid)): Obj => ({
    apiVersion: "v1",
    kind: "Pod",
    metadata: { name: "api", namespace: "default", uid, resourceVersion: "1" },
    spec,
  });

  it.each<[string, Obj, Obj[] | Error, string]>([
    ["selects on the label's value", live(), [byValue], "policy_undecided"],
    ["allows its traffic", live(), [allow({})], "policy_allows_pod"],
    ["cannot be read", live(), denied, "policies_unread"],
    ["cannot reach the host network", live({ hostNetwork: true }), [], "host_network"],
  ])("names the reason for one action and for a case when a policy %s", async (_name, pod, items, why) => {
    expect(await refusal("action", pod, items)).toMatchObject({ why, field: "target" });
    const answered = await refusal("case", pod, items);
    // Only the closed code: the shape every console already reads.
    expect(Object.keys(answered).sort()).toEqual(["case_id", "plan_id", "v", "why"]);
    expect(answered.why).toBe(why);
  });

  it("still says a pod that is gone or recreated is, and leaves its case's isolation to a person", async () => {
    const recreated = live({}, "99999999-1234-1234-1234-123456789abc");
    for (const pod of [null, recreated])
      expect(await refusal("action", pod, [])).toMatchObject({ why: "target_identity_changed", field: "target" });
    for (const pod of [null, recreated, denied])
      expect(await refusal("case", pod, [])).toMatchObject({ why: "isolate_pod_yourself" });
  });
});

describe("additional live case targets", () => {
  const cluster = `arn:aws:eks:us-east-1:${TARGET_ACCOUNT}:cluster/work`;
  it.each([
    ["Node", "k8s.node", "k8s.node.cordon"],
    ["CronJob", "k8s.cronjob", "k8s.cronjob.suspend"],
  ] as const)("requires the exact %s UID for the case action", async (kind, exact, act) => {
    const w = new VerifierWorld({ held: "account", clusters: [cluster] });
    const { namespace, ...base } = podTarget("api");
    const ns: Obj = kind === "CronJob" ? { namespace: String(namespace) } : {};
    const target: DefendTarget = { ...base, cluster_arn: cluster, kind, ...ns };
    const stale = { ...target, uid: "b9652e37-2be6-4f7b-9d75-d703003334c5" };
    const aws = w.aws.bind(w);
    vi.spyOn(w, "aws").mockImplementation((...args) => ({
      ...aws(...args),
      kubeAs: () => ({
        getObject: async () => ({
          kind,
          apiVersion: kind === "Node" ? "v1" : "batch/v1",
          metadata: {
            name: "api",
            uid: String(target.uid),
            resourceVersion: "1",
            managedFields: [{ manager: "creator" }],
            ...ns,
          },
          spec: {},
        }),
        write: vi.fn(),
      }),
    }));
    const c = caseOf([
      actor("observed", "workload", { kind: exact, target }),
      actor("replaced", "workload", { kind: exact, target: stale }),
    ]);
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    const plan = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
    expect(plan.ok && plan.value.steps.map((s) => [s.act, s.target.uid])).toEqual([[act, target.uid]]);
  });
  it.each(["id", "reference"])(
    "observes only an active access key still listed for the pinned owner by %s",
    async (mode) => {
      const { w, alice } = world();
      const key_id = "AKIA" + "EXAMPLEKEY000001";
      alice.keys.set(key_id, "Active");
      const target: DefendTarget = {
        ...principal("iam.user", alice.arn, alice.id).target,
        type: "iam.access_key",
        key_id,
      };
      const stale = { ...target, key_id: "AKIA" + "CHANGEDKEY000001" };
      const pin = (t: DefendTarget) => (mode === "reference" ? scanTarget(t) : t);
      const c = caseOf([
        actor("observed", "access_key", { kind: "iam.access_key", target: pin(target) }),
        actor("missing", "access_key", { kind: "iam.access_key", target: pin(stale) }),
      ]);
      handCase(w, c, w.at);
      const id = ask(w, c, w.at, 1);
      await sweep(w, w.at + 1000);
      const plan = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
      expect(
        plan.ok && plan.value.steps.filter((s) => s.act === "aws.iam.access_key.deactivate").map((s) => s.target),
      ).toEqual([target]);
      expect(alice.keys.get(key_id)).toBe("Active");
    },
  );
});

function manualPlan(w: VerifierWorld, action: string, target: Obj, n: number) {
  const id = ulidAt(w.at, n);
  put(
    w,
    `${PLAN_REQUESTS_PREFIX}${hourOf(w.at)}/${id}.json`,
    canon({
      v: 1,
      kind: "defend.plan",
      instance_id: INSTALL_ID,
      created: formatUtcSeconds(w.at),
      actor_sub: "keeper@example.test",
      intent: "apply",
      items: [{ action, time_box_s: 600, target }],
      evidence: { kind: "keeper_statement", statement: "Contain this observed exposure." },
    }),
    w.at,
  );
  return id;
}

it("binds manual share actions to live outside grants and rejects inside-only shares", async () => {
  const { w } = world();
  const image = w.fake.addImage([TARGET_ACCOUNT, "999999999999"]);
  const snapshot = w.fake.addSnapshot(["all", TARGET_ACCOUNT]);
  const inside = w.fake.addSnapshot([TARGET_ACCOUNT, HUB_ACCOUNT]);
  const base = { cloud: "aws", account: TARGET_ACCOUNT, region: w.fake.region };
  const plan = (a: typeof image, n: number) =>
    manualPlan(w, "aws.ec2.snapshot.unshare", { ...base, type: "ec2.snapshot", arn: a.arn, snapshot_id: a.id }, n);
  const ids = [
    plan(snapshot, 1),
    manualPlan(w, "aws.ec2.image.unshare", { ...base, type: "ec2.image", arn: image.arn, image_id: image.id }, 2),
  ];
  const refused = plan(inside, 3);
  await sweep(w, w.at + 1000);
  for (const [i, id] of ids.entries()) {
    const result = JSON.parse(objectText(w, `defend/plans/${id}.json`) ?? "{}");
    expect(result.items?.[0]).toMatchObject({
      binding: { inverse_rule: "reshare_signed_only" },
      info: { prior: { public: i === 0, outside_accounts: i ? ["999999999999"] : [] } },
    });
  }
  expect(objectText(w, `defend/plans/refused/${refused}.json`)).not.toBeNull();
  expect(w.fake.calls.every((c) => /^(Get|List|Describe)/.test(c.operation))).toBe(true);
});

it.each(["valid", "off", "owner", "keeper", "private", "wrong_set", "unreferenced", "already_ipv6"] as const)(
  "requires an enabled, verified WAF set and an unprotected address (%s)",
  async (mode) => {
    const address =
        mode === "already_ipv6" ? "2606:4700::9/128" : mode === "private" ? "10.22.11.17/32" : "198.50.113.9/32",
      region = "us-east-1",
      account = TARGET_ACCOUNT;
    const w = new VerifierWorld({
      held: "account",
      classes: ["identity", "contain", "exposure"],
      settings: {
        block_sets: mode !== "off",
        estate_egress: { own: mode === "owner" ? [address] : [], keepers: mode === "keeper" ? [address] : [] },
      },
    });
    const ipset_id = "0f0e0d0c-0b0a-4908-8706-0504030201ab",
      name = mode === "already_ipv6" ? BLOCK_SET_V6 : BLOCK_SET_V4;
    const prefix = `arn:aws:wafv2:${region}:${account}:regional/`;
    const arn = `${prefix}ipset/${name}/${ipset_id}`;
    const acl = { arn: `${prefix}webacl/front/${ipset_id}`, id: ipset_id, name: "front" };
    const aws = w.aws.bind(w);
    const getIPSet = vi.fn().mockResolvedValue({
      arn: mode === "wrong_set" ? `${arn}1` : arn,
      id: ipset_id,
      name,
      ipVersion: mode === "already_ipv6" ? "IPV6" : "IPV4",
      addresses: mode === "already_ipv6" ? ["2606:4700:0000:0000:0000:0000:0000:0009/128"] : ["198.51.100.2/32"],
      lockToken: ipset_id,
      description: null,
    });
    const updateIPSet = vi.fn();
    vi.spyOn(w, "aws").mockImplementation((...args) => ({
      ...aws(...args),
      wafAs: () => ({
        listWebACLs: async () => ({ items: [acl], next: null }),
        webAclIpSetArns: async () => (mode === "unreferenced" ? [] : [arn]),
        getIPSet,
        updateIPSet,
      }),
    }));
    const id = manualPlan(
      w,
      "aws.wafv2.ipset.block",
      { cloud: "aws", type: "wafv2.ipset", account, region, ipset_id, arn, address },
      1,
    );
    await sweep(w, w.at + 1000);
    const answer = objectText(w, `defend/plans/${id}.json`);
    if (mode === "valid") {
      expect(getIPSet).toHaveBeenCalledWith("REGIONAL", name, ipset_id);
      expect(JSON.parse(answer ?? "{}").items?.[0]).toMatchObject({
        binding: { inverse_rule: "unblock_if_unheld" },
        info: { prior: { addresses: ["198.51.100.2/32"], referenced_by: [acl.arn] } },
      });
    } else {
      expect(answer).toBeNull();
      expect(objectText(w, `defend/plans/refused/${id}.json`)).not.toBeNull();
      if (mode === "private")
        expect(JSON.parse(objectText(w, `defend/plans/refused/${id}.json`) ?? "{}").why).toBe("non_public_address");
      if (mode === "already_ipv6") expect(getIPSet).toHaveBeenCalledOnce();
      else if (mode !== "wrong_set") expect(getIPSet).not.toHaveBeenCalled();
    }
    expect(updateIPSet).not.toHaveBeenCalled();
  },
);

it.each(["last", "peer", "unknown", "stale", "removed"] as const)(
  "compares the signed plan to a separately observed account administrator census (%s)",
  async (mode) => {
    const w = new VerifierWorld({ held: "account", settings: { raise_class: ["aws.iam.role.quarantine"] } });
    const role = w.fake.addRole("admin");
    const peer = w.fake.addUser("other-admin");
    const adminPolicy = "arn:aws:iam::aws:policy/AdministratorAccess";
    role.attached.push(adminPolicy);
    if (mode !== "removed") peer.attached.push(adminPolicy);
    const me = principal("iam.role", role.arn, role.id).target;
    const other = principal("iam.user", peer.arn, mode === "stale" ? "AIDAEXAMPLEUSERID0001" : peer.id).target;
    const c = caseOf(
      [actor("admin", "principal", principal("iam.role", role.arn), { facts: { shared_role_test_passed: true } })],
      mode === "unknown" ? {} : { admin_candidates: mode === "last" ? [me] : [me, other] },
    );
    handCase(w, c, w.at);
    const id = ask(w, c, w.at, 1);
    await sweep(w, w.at + 1000);
    const plan = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
    if (!plan.ok) throw new Error("missing administrator plan");
    expect(plan.value.steps).toHaveLength(1);
    expect(plan.value.steps[0]).toMatchObject({ act: "aws.iam.role.quarantine", tranche: "held", class: "critical" });
    expect(plan.value.steps[0]?.caveats.includes("last_admin_path")).toBe(mode === "last");
    const preview = plan.value.preview.join(" ");
    expect(preview.includes("every verified administrator")).toBe(mode === "last");
    expect(preview).not.toContain("only the root user");
    if (mode === "peer")
      expect(
        w.fake.calls.some((c) => c.operation === "ListAttachedUserPolicies" && c.params.UserName === peer.name),
      ).toBe(true);
  },
);

it.each(["Node", "CronJob"] as const)("keeps the principal when the %s observation throws", async (kind) => {
  const cluster_arn = `arn:aws:eks:us-east-1:${TARGET_ACCOUNT}:cluster/work`;
  const w = new VerifierWorld({ held: "account", clusters: [cluster_arn] });
  const role = w.fake.addRole("app");
  const { namespace, ...base } = podTarget("api");
  const target: DefendTarget = {
    ...base,
    kind,
    cluster_arn,
    ...(kind === "CronJob" ? { namespace: String(namespace) } : {}),
  };
  const c = caseOf([
    actor("work", "workload", { kind: kind === "Node" ? "k8s.node" : "k8s.cronjob", target }),
    actor("app", "principal", principal("iam.role", role.arn), { facts: { shared_role_test_passed: true } }),
  ]);
  const aws = w.aws.bind(w);
  const read = vi.fn().mockRejectedValue(new Error("unread"));
  vi.spyOn(w, "aws").mockImplementation((...args) => ({
    ...aws(...args),
    kubeAs: () => ({ getObject: read, write: vi.fn() }),
  }));
  handCase(w, c, w.at);
  const id = ask(w, c, w.at, 1);
  await sweep(w, w.at + 1000);
  const plan = parsePlan(objectText(w, `defend/plans/${id}.json`) ?? "");
  expect(read).toHaveBeenCalledOnce();
  expect(plan.ok && plan.value.steps.map((s) => s.act)).toEqual(["aws.iam.role.quarantine"]);
});
