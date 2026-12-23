import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import { s3Client } from "../../awslite/s3.js";
import { iamClient } from "../../awslite/svc/iam.js";
import { Bucket } from "../../testing/__fixtures__/awslite-bucket.js";
import { actHash } from "../challenge.js";
import { ACT12_MARK } from "../judge/plan.js";
import { Ledger, loadLedger } from "../ledger.js";
import { executeAccepted, type Hands, reconcile } from "../reconcile.js";
import { DefendStore } from "../store.js";
import { type Caller, FakeAws } from "../testing/fake-aws.js";
import { type Binding, observeCaller, sessionGate, stepCaller } from "../testing/session-gate.js";
import { IAM_OPS, type IamApi, iamHand, READ_BACK_MS } from "./iam.js";

// The IAM hands for role and user quarantine. The attach form attaches DenyAll; the boundary form tags the hold first,
// then records the boundary under the hold and sets DenyAllBoundary. Every call observes first (done is `already`),
// every inverse undoes only Warden's own part, an answer AWS gave is an outcome and a lost one throws, and the
// read-back retries for up to 30 seconds.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const DEV_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/dev-boundary`;
const ACT = "0123456789ab".padEnd(64, "c");
const ACT12 = ACT.slice(0, 12);
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/ci-deployer`;
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${ACT.slice(0, 32)}`,
  source_identity: `wd-defend-${ACT.slice(0, 32)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const ACTOR: Caller = { name: "act", principal: SESSION.role_arn as string };

/** The item a principal's calls serve: the quarantine of that role or user. */
const bindingOf = (arn: string, act_hash = ACT): Binding => ({
  act_hash,
  action: arn.includes(":user/") ? "aws.iam.user.quarantine" : "aws.iam.role.quarantine",
  target: {
    cloud: "aws",
    account: ACCOUNT,
    region: "global",
    type: arn.includes(":user/") ? "iam.user" : "iam.role",
    arn,
  },
  actRole: ACTOR.principal,
});

// Every hand call runs under the session policy the verifier would assume it with (testing/session-gate.ts): the
// reads under the item's observe session, each write under its step's own session.
function world(o: { quota?: number; act?: string } = {}) {
  const gate = sessionGate();
  const fake = new FakeAws({ account: ACCOUNT, authorise: gate.authorise, managedPolicyQuota: o.quota ?? 10 });
  fake.addPolicy(DENY_ALL, "{}");
  fake.addPolicy(DENY_BOUNDARY, "{}");
  fake.addPolicy(DEV_BOUNDARY, "{}");
  const client = (c: Caller) =>
    iamClient({ region: fake.region, credentials: fake.credentialsFor(c), transport: fake.transport });
  const api = client(ACTOR);
  const observers = new Map<string, IamApi>();
  const observer = (arn: string): IamApi => {
    const got = observers.get(arn) ?? client(observeCaller(bindingOf(arn, o.act)));
    observers.set(arn, got);
    return got;
  };
  // The observe reader of the principal each read names.
  const reader = new Proxy({} as IamApi, {
    get:
      (_t, n: string) =>
      (name: string, ...rest: unknown[]) => {
        const arn = `arn:aws:iam::${ACCOUNT}:${/Role/.test(n) ? "role" : "user"}/${name}`;
        return (observer(arn) as unknown as Record<string, (...a: unknown[]) => unknown>)[n]?.(name, ...rest);
      },
  });
  let t = 0;
  const slept: number[] = [];
  const hand = iamHand({
    reader,
    writer: (c) => client(stepCaller(bindingOf(String(c.resource_arn), o.act), c)),
    now: () => t,
    sleep: (ms) => {
      slept.push(ms);
      t += ms;
      return Promise.resolve();
    },
  });
  return { fake, api, client, hand, slept, refused: gate.refused, clock: { get: () => t } };
}

const call = (op: string, params: Obj, step = 0, arn = ROLE_ARN, extra: Obj = {}): Obj => ({
  item: 0,
  step,
  op,
  account: ACCOUNT,
  region: "global",
  resource_arn: arn,
  params,
  session: SESSION,
  ...extra,
});

// the act session for attach_role_policy may make only AttachRolePolicy of DenyAll on its one
// role. The hand read the role's attached policies through it, was refused, and attached nothing; its revert was
// refused the same way every minute. The reads now go through the observe session.
describe("the session policy holds every hand call", () => {
  const TARGET = `arn:aws:iam::${ACCOUNT}:role/wd-c2-defend-target`;
  const attach = call("attach_role_policy", { PolicyArn: DENY_ALL }, 0, TARGET);

  it("the step session refuses the read the old hand made through it; the observe session admits it", async () => {
    const { fake, client } = world();
    fake.addRole("wd-c2-defend-target");
    const step = client(stepCaller(bindingOf(TARGET), attach));
    await expect(step.listAttachedRolePolicies("wd-c2-defend-target", null)).rejects.toMatchObject({
      code: "AccessDenied",
    });
    const observe = client(observeCaller(bindingOf(TARGET)));
    expect((await observe.listAttachedRolePolicies("wd-c2-defend-target", null)).items).toEqual([]);
  });

  it("a hand reading through the step session fails and writes nothing", async () => {
    const { fake, client, refused } = world();
    const role = fake.addRole("wd-c2-defend-target");
    const step = client(stepCaller(bindingOf(TARGET), attach));
    const old = iamHand({ reader: step, writer: () => step, now: () => 0, sleep: () => Promise.resolve() });
    expect(await old.call(ACT, attach)).toEqual({ outcome: "AccessDenied" });
    expect(role.attached).toEqual([]);
    expect(refused.map((r) => r.action)).toEqual(["iam:ListAttachedRolePolicies"]);
    expect(fake.calls.filter((c) => c.operation === "AttachRolePolicy")).toEqual([]);
  });

  it("attach and detach, role and user, act and revert: each call admitted, each effect read back", async () => {
    const { fake, hand, refused } = world();
    const role = fake.addRole("wd-c2-defend-target");
    const user = fake.addUser("ci-deployer");
    const forward = [attach, call("attach_user_policy", { PolicyArn: DENY_ALL }, 0, USER_ARN)];
    for (const fwd of forward) {
      expect(await hand.call(ACT, fwd)).toEqual({
        outcome: "ok",
        aws_request_id: "f00dfeed-0000-4000-8000-000000000000",
      });
      expect(await hand.readBack(ACT, [fwd])).toBe(true);
    }
    expect([role.attached, user.attached]).toEqual([[DENY_ALL], [DENY_ALL]]);
    for (const fwd of forward) {
      expect(await hand.call(ACT, { ...hand.inverse(ACT, fwd), session: SESSION } as Obj)).toEqual({
        outcome: "ok",
        aws_request_id: "f00dfeed-0000-4000-8000-000000000000",
      });
      expect(await hand.observe(ACT, fwd)).toBe("none");
    }
    expect([role.attached, user.attached]).toEqual([[], []]);
    expect(refused).toEqual([]);
    expect(fake.calls.map((c) => c.operation).filter((o) => !/^(Get|List)/.test(o))).toEqual([
      "AttachRolePolicy",
      "AttachUserPolicy",
      "DetachRolePolicy",
      "DetachUserPolicy",
    ]);
  });
});

describe("role and user quarantine", () => {
  it("covers exactly the IAM principal and access-key ops", () => {
    expect([...IAM_OPS].sort()).toEqual(
      [
        "attach_role_policy",
        "attach_user_policy",
        "detach_role_policy",
        "detach_user_policy",
        "put_role_permissions_boundary",
        "put_user_permissions_boundary",
        "restore_role_permissions_boundary",
        "restore_user_permissions_boundary",
        "tag_role",
        "tag_user",
        "untag_role",
        "untag_user",
        // Key deactivation joins the IAM hands.
        "deactivate_access_key",
        "reactivate_access_key",
      ].sort(),
    );
  });

  it("attach form: attaches DenyAll, again is `already`, reads back, and the inverse detaches only ours", async () => {
    const { fake, hand } = world();
    const role = fake.addRole("ci-deployer", { attached: [DEV_BOUNDARY] });
    const fwd = call("attach_role_policy", { PolicyArn: DENY_ALL });
    expect(await hand.prior(ACT, fwd as never)).toBeUndefined();
    expect(await hand.observe(ACT, fwd)).toBe("none");
    expect(await hand.call(ACT, fwd)).toMatchObject({ outcome: "ok" });
    expect(await hand.call(ACT, fwd)).toMatchObject({ outcome: "already" });
    expect(await hand.observe(ACT, fwd)).toBe("effect");
    expect(await hand.readBack(ACT, [fwd])).toBe(true);
    const inv = hand.inverse(ACT, fwd);
    expect(inv).toMatchObject({ op: "detach_role_policy", step: 0, params: { PolicyArn: DENY_ALL } });
    expect(await hand.call(ACT, { ...inv, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    expect(role.attached).toEqual([DEV_BOUNDARY]);
    expect(await hand.call(ACT, { ...inv, session: SESSION } as Obj)).toMatchObject({ outcome: "already" });
  });

  it("leaves a customer's own AWSDenyAll in place through the act and its revert, attached or as the boundary", async () => {
    const { fake, hand } = world();
    const AWS_DENY_ALL = "arn:aws:iam::aws:policy/AWSDenyAll";
    fake.addPolicy(AWS_DENY_ALL, "{}");
    const role = fake.addRole("ci-deployer", { attached: [AWS_DENY_ALL] });
    const other = fake.addRole("ops-runner", { boundary: AWS_DENY_ALL });
    const OTHER_ARN = `arn:aws:iam::${ACCOUNT}:role/ops-runner`;
    const attach = call("attach_role_policy", { PolicyArn: DENY_ALL });
    expect(await hand.call(ACT, attach)).toMatchObject({ outcome: "ok" });
    expect(role.attached).toEqual([AWS_DENY_ALL, DENY_ALL]);
    expect(await hand.call(ACT, { ...hand.inverse(ACT, attach), session: SESSION } as Obj)).toMatchObject({
      outcome: "ok",
    });
    expect(role.attached).toEqual([AWS_DENY_ALL]);
    await hand.call(ACT, call("tag_role", { Key: "wardensec-held", Value: ACT12_MARK }, 0, OTHER_ARN));
    const put = call("put_role_permissions_boundary", { PermissionsBoundary: DENY_BOUNDARY }, 1, OTHER_ARN);
    const prior = await hand.prior(ACT, put as never);
    expect(prior).toEqual({ PermissionsBoundary: AWS_DENY_ALL });
    const putWithPrior = { ...put, recorded_prior: prior as Json };
    await hand.call(ACT, putWithPrior);
    expect(other.boundary).toBe(DENY_BOUNDARY);
    await hand.call(ACT, { ...hand.inverse(ACT, putWithPrior), session: SESSION } as Obj);
    expect(other.boundary).toBe(AWS_DENY_ALL);
    // The one write that names it is the restore putting the customer's boundary back.
    const named = fake.calls.filter(
      (c) => !/^(Get|List)/.test(c.operation) && JSON.stringify(c).includes("AWSDenyAll"),
    );
    expect(named.map((c) => c.operation)).toEqual(["PutRolePermissionsBoundary"]);
  });

  it("boundary form: the hold tag first, the prior read under it, DenyAllBoundary, and back exactly", async () => {
    const { fake, hand } = world();
    const role = fake.addRole("ci-deployer", { boundary: DEV_BOUNDARY });
    const tag = call("tag_role", { Key: "wardensec-held", Value: ACT12_MARK });
    const put = call("put_role_permissions_boundary", { PermissionsBoundary: DENY_BOUNDARY }, 1);
    expect(await hand.call(ACT, tag)).toMatchObject({ outcome: "ok" });
    expect(role.tags.get("wardensec-held")).toBe(ACT12);
    const prior = await hand.prior(ACT, put as never);
    expect(prior).toEqual({ PermissionsBoundary: DEV_BOUNDARY });
    const putWithPrior = { ...put, recorded_prior: prior as Json };
    expect(await hand.call(ACT, putWithPrior)).toMatchObject({ outcome: "ok" });
    expect(role.boundary).toBe(DENY_BOUNDARY);
    expect(await hand.readBack(ACT, [tag, putWithPrior])).toBe(true);
    // Inverses, newest step first.
    const restore = hand.inverse(ACT, putWithPrior);
    expect(restore).toMatchObject({
      op: "restore_role_permissions_boundary",
      step: 1,
      recorded_prior: { PermissionsBoundary: DEV_BOUNDARY },
    });
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    const untag = hand.inverse(ACT, tag);
    expect(untag).toMatchObject({ op: "untag_role", params: { Key: "wardensec-held" } });
    expect(await hand.call(ACT, { ...untag, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    expect([role.boundary, role.tags.has("wardensec-held")]).toEqual([DEV_BOUNDARY, false]);
  });

  it("restores no boundary by deleting ours, and the user verbs for a user", async () => {
    const { fake, hand } = world();
    const user = fake.addUser("ci-deployer");
    const tag = call("tag_user", { Key: "wardensec-held", Value: ACT12_MARK }, 0, USER_ARN);
    const put = call("put_user_permissions_boundary", { PermissionsBoundary: DENY_BOUNDARY }, 1, USER_ARN);
    await hand.call(ACT, tag);
    const prior = await hand.prior(ACT, put as never);
    expect(prior).toEqual({ PermissionsBoundary: null });
    await hand.call(ACT, { ...put, recorded_prior: prior as Json });
    expect(user.boundary).toBe(DENY_BOUNDARY);
    const restore = hand.inverse(ACT, { ...put, recorded_prior: prior as Json });
    expect(await hand.call(ACT, { ...restore, session: SESSION } as Obj)).toMatchObject({ outcome: "ok" });
    expect(user.boundary).toBeNull();
    const attach = call("attach_user_policy", { PolicyArn: DENY_ALL }, 0, USER_ARN);
    await hand.call(ACT, attach);
    expect(user.attached).toEqual([DENY_ALL]);
    expect(new Set(fake.calls.map((c) => c.operation))).toEqual(
      new Set([
        "GetUser",
        "TagUser",
        "PutUserPermissionsBoundary",
        "DeleteUserPermissionsBoundary",
        "ListAttachedUserPolicies",
        "AttachUserPolicy",
      ]),
    );
  });

  it("refuses a hold tag another act holds, and changes nothing", async () => {
    const { fake, hand } = world();
    const role = fake.addRole("ci-deployer", { tags: { "wardensec-held": "ffffffffffff" } });
    expect(await hand.call(ACT, call("tag_role", { Key: "wardensec-held", Value: ACT12_MARK }))).toMatchObject({
      outcome: "HoldTagConflict",
    });
    expect(role.tags.get("wardensec-held")).toBe("ffffffffffff");
    expect(await hand.call(ACT, call("tag_role", { Key: "wardensec-held", Value: "x" }))).toMatchObject({
      outcome: "BadParams",
    });
  });

  it("never undoes what it did not make: another boundary, another act's tag, a policy not attached", async () => {
    const { fake, hand } = world();
    const role = fake.addRole("ci-deployer", { boundary: DEV_BOUNDARY, tags: { "wardensec-held": "ffffffffffff" } });
    const restore = call("restore_role_permissions_boundary", {}, 1, ROLE_ARN, {
      recorded_prior: { PermissionsBoundary: null },
    });
    expect(await hand.call(ACT, restore)).toMatchObject({ outcome: "already" });
    expect(await hand.call(ACT, call("untag_role", { Key: "wardensec-held" }))).toMatchObject({ outcome: "already" });
    expect(await hand.call(ACT, call("detach_role_policy", { PolicyArn: DENY_ALL }))).toMatchObject({
      outcome: "already",
    });
    expect([role.boundary, role.tags.get("wardensec-held")]).toEqual([DEV_BOUNDARY, "ffffffffffff"]);
    expect(fake.calls.filter((c) => !/^(Get|List)/.test(c.operation))).toEqual([]);
  });

  it("refuses to restore a boundary with no recorded prior", async () => {
    const { fake, hand } = world();
    fake.addRole("ci-deployer", { boundary: DENY_BOUNDARY });
    expect(await hand.call(ACT, call("restore_role_permissions_boundary", {}, 1))).toMatchObject({
      outcome: "NoRecordedPrior",
    });
  });

  it("an inverse on a principal that is gone is `already`; an answer AWS gave is the outcome; a lost one throws", async () => {
    const { fake, hand } = world({ quota: 1 });
    expect(await hand.call(ACT, call("detach_role_policy", { PolicyArn: DENY_ALL }))).toMatchObject({
      outcome: "already",
    });
    fake.addRole("ci-deployer", { attached: [DEV_BOUNDARY] });
    expect(await hand.call(ACT, call("attach_role_policy", { PolicyArn: DENY_ALL }))).toMatchObject({
      outcome: "LimitExceeded",
    });
    fake.intercept = (c, run) => (c.operation === "AttachRolePolicy" ? Promise.reject(new Error("socket")) : run());
    await expect(hand.call(ACT, call("attach_role_policy", { PolicyArn: DENY_ALL }))).rejects.toThrow();
  });

  it("treats a throttle or a server error as an answer lost, never as an outcome", async () => {
    const { fake, api } = world();
    fake.addRole("ci-deployer");
    for (const [kind, code, status] of [
      ["throttled", "Throttling", 400],
      ["server", "ServiceFailure", 500],
    ] as const) {
      const hand = iamHand({
        reader: api,
        writer: () => ({
          ...api,
          getRole: (n: string) => api.getRole(n),
          listAttachedRolePolicies: (n: string, tk: string | null) => api.listAttachedRolePolicies(n, tk),
          attachRolePolicy: () => Promise.reject(new AwsError("iam", "AttachRolePolicy", kind, status, code, null)),
        }),
        now: () => 0,
        sleep: () => Promise.resolve(),
      });
      await expect(hand.call(ACT, call("attach_role_policy", { PolicyArn: DENY_ALL })), code).rejects.toThrow(AwsError);
    }
  });

  it("reads back for up to 30 seconds, then fails", async () => {
    const lagging = world();
    const role = lagging.fake.addRole("ci-deployer");
    const fwd = call("attach_role_policy", { PolicyArn: DENY_ALL });
    lagging.fake.intercept = (c, run) => {
      if (c.operation === "ListAttachedRolePolicies" && lagging.clock.get() >= 10_000) role.attached = [DENY_ALL];
      return run();
    };
    expect(await lagging.hand.readBack(ACT, [fwd])).toBe(true);
    expect(lagging.clock.get()).toBeGreaterThanOrEqual(10_000);
    const never = world();
    never.fake.addRole("ci-deployer");
    expect(await never.hand.readBack(ACT, [fwd])).toBe(false);
    expect(never.clock.get()).toBe(READ_BACK_MS);
    expect(READ_BACK_MS).toBe(30_000);
  });
});

describe("access-key deactivation", () => {
  it.each([
    { lag: 8_000, outcome: "ok", status: "Inactive" },
    { lag: 15_000, outcome: "AccessDenied", status: "Active" },
  ])("bounds retries when authorization takes $lag ms to see the hold tag", async ({ lag, outcome, status }) => {
    const fake = new FakeAws({ account: ACCOUNT, authorise: () => "allow" });
    const api = iamClient({ region: fake.region, credentials: fake.credentialsFor(ACTOR), transport: fake.transport });
    const slept: number[] = [];
    let now = 0;
    const hand = iamHand({
      reader: api,
      writer: () => api,
      now: () => now,
      sleep: (ms) => {
        slept.push(ms);
        now += ms;
        return Promise.resolve();
      },
    });
    const key = "AKIAEXAMPLEKEY000001";
    const user = fake.addUser("ci-deployer", { tags: { "wardensec-key-held": ACT12 }, keys: { [key]: "Active" } });
    const denied = {
      status: 403,
      headers: {},
      body: Buffer.from(
        "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Denied</Message></Error></ErrorResponse>",
      ),
    };
    fake.intercept = (c, run) => (c.operation === "UpdateAccessKey" && now < lag ? denied : run());
    const deactivate = call("deactivate_access_key", { Status: "Inactive", AccessKeyId: key }, 1, USER_ARN);
    expect(await hand.call(ACT, deactivate)).toMatchObject({ outcome });
    expect(slept).toEqual([250, 500, 1000, 2000, 4000, 4000]);
    expect(user.keys.get(key)).toBe(status);
  });
});

describe("with write-ahead execution", () => {
  const vector = JSON.parse(
    readFileSync(join(import.meta.dirname, "..", "__vectors__", "records", "00.json"), "utf8"),
  ) as {
    text: string;
  };

  it("runs the boundary form through the ledger, recovers a lost answer, and reads back once", async () => {
    const req = JSON.parse(vector.text) as Obj;
    const body = req.body as Obj;
    body.created = "2026-10-19T11:59:00Z";
    body.not_after = "2026-10-19T12:14:00Z";
    const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
    (item.binding as Obj).forward = [
      {
        account: ACCOUNT,
        i: 0,
        op: "tag_role",
        params: { Key: "wardensec-held", Value: ACT12_MARK },
        region: "global",
        resource_arn: ROLE_ARN,
      },
      {
        account: ACCOUNT,
        i: 1,
        op: "put_role_permissions_boundary",
        params: { PermissionsBoundary: DENY_BOUNDARY },
        region: "global",
        resource_arn: ROLE_ARN,
      },
    ];
    (item.binding as Obj).inverse_rule = "restore_recorded_boundary";
    const act_hash = actHash(canon(body));
    const { fake, hand } = world({ act: act_hash });
    const role = fake.addRole("ci-deployer", { boundary: DEV_BOUNDARY });
    // The boundary call lands but its answer is lost.
    let lose = true;
    fake.intercept = (c, run) => {
      const r = run();
      if (c.operation === "PutRolePermissionsBoundary" && lose) {
        lose = false;
        return Promise.reject(new Error("answer lost"));
      }
      return r;
    };
    const bucket = new Bucket("wd-state");
    const s3 = s3Client({
      region: "eu-west-1",
      credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40) }),
      transport: bucket.transport,
    });
    const store = new DefendStore({ s3, bucket: "wd-state", instance: "prod" });
    let t = Date.UTC(2026, 9, 19, 12, 0, 0);
    let keys = 0;
    const hands: Hands = {
      ...hand,
      session: (_h, _c, mode) => {
        keys++;
        return Promise.resolve({ ...SESSION, mode, access_key_id: `ASIA${String(keys).padStart(16, "0")}` });
      },
      trail: () => Promise.resolve("seen"),
    };
    const open = async () => {
      const loaded = await loadLedger(store);
      if (!loaded.ok) throw new Error(loaded.reason);
      return new Ledger({
        store,
        loaded,
        echo: { putLogEvents: () => Promise.resolve({}) },
        verifier_build: "b".repeat(64),
        authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 },
        now: () => t,
      });
    };
    const ledger = await open();
    const acc = await ledger.append({
      kind: "accepted",
      matches_suggestion: false,
      act_hash,
      request: req,
      expires_at: "2026-10-19T13:00:00Z",
      t: { judge_ms: 40, hands_ms: 0, read_back_ms: null },
    });
    if (!acc.ok) throw new Error("accept");
    await executeAccepted({ ledger, hands, now: () => t, mayStartEffect: () => true }, acc.entry);
    t += 61_000;
    const entries = (): Obj[] => {
      const out: Obj[] = [];
      for (const o of bucket.objects
        .filter((x) => x.key.includes("/defend/ledger/"))
        .sort((a, b) => (a.key < b.key ? -1 : 1)))
        out.push(JSON.parse(o.body.toString("utf8")) as Obj);
      return out;
    };
    await reconcile({ ledger: await open(), hands, now: () => t, mayStartEffect: () => true }, entries() as never);
    t += 61_000;
    await reconcile({ ledger: await open(), hands, now: () => t, mayStartEffect: () => true }, entries() as never);
    const kinds = entries().map((e) => e.kind as string);
    expect(kinds).toEqual(["accepted", "intent", "applied", "intent", "applied", "read_back_ok"]);
    const intents = entries().filter((e) => e.kind === "intent");
    expect(intents.map((e) => (e.call as Obj).recorded_prior ?? null)[1]).toEqual({
      PermissionsBoundary: DEV_BOUNDARY,
    });
    const applied = entries().filter((e) => e.kind === "applied");
    // Step 0 landed directly (carries aws_request_id); step 1 recovered a lost answer via already (omits aws_request_id).
    expect(applied.map((e) => (e.call as Obj).aws_request_id)).toEqual([
      "f00dfeed-0000-4000-8000-000000000000",
      undefined,
    ]);
    expect([role.boundary, role.tags.get("wardensec-held")]).toEqual([DENY_BOUNDARY, act_hash.slice(0, 12)]);
  });

  it("omits aws_request_id on already no-ops and when a writer returns no request id", async () => {
    const emptyReader = {
      getRole: () => Promise.resolve({ permissionsBoundaryArn: null, tags: [] }),
      listAttachedRolePolicies: () => Promise.resolve({ items: [], next: null }),
    } as unknown as IamApi;
    const attachAlready = {
      ...emptyReader,
      listAttachedRolePolicies: () => Promise.resolve({ items: [{ policyArn: DENY_ALL }], next: null }),
    } as unknown as IamApi;
    const silentWriter = {
      attachRolePolicy: () => Promise.resolve({ requestId: null }),
      putRolePermissionsBoundary: () => Promise.resolve(undefined),
    } as unknown as IamApi;
    const hSilent = iamHand({
      reader: emptyReader,
      writer: () => silentWriter,
      now: () => 0,
      sleep: () => Promise.resolve(),
    });
    const attachCall = call("attach_role_policy", { PolicyArn: DENY_ALL }, 0);
    expect(await hSilent.call(ACT, attachCall)).toEqual({ outcome: "ok" });
    expect(
      await hSilent.call(ACT, call("put_role_permissions_boundary", { PermissionsBoundary: DENY_BOUNDARY }, 1)),
    ).toEqual({ outcome: "ok" });
    const hAlready = iamHand({
      reader: attachAlready,
      writer: () => silentWriter,
      now: () => 0,
      sleep: () => Promise.resolve(),
    });
    expect(await hAlready.call(ACT, attachCall)).toEqual({ outcome: "already" });
  });
});
