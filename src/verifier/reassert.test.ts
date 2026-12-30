import { describe, expect, it } from "vitest";
import type { Json } from "../authority/kernel/strictjson.js";
import { iamClient } from "../awslite/svc/iam.js";
import { ledgerCodes } from "../defend/ledger-codes.js";
import { DENY_ALL_BOUNDARY_DOCUMENT, DENY_ALL_DOCUMENT } from "./actions/held-docs.js";
import { iamHand } from "./hands/iam.js";
import { heldDocumentOf, type TrailRecord } from "./hands/transport.js";
import { ACT12_MARK } from "./judge/plan.js";
import { neverFought, type Undoer } from "./judge/protected.js";
import { MAX_REASSERTIONS, type ReassertContext, reassertLive, UNNAMED, undoerOf } from "./reassert.js";
import { type CallDraft, executeAccepted, forwardDeadline, itemViews, reconcile } from "./reconcile.js";
import { revertDue } from "./revert.js";
import { MAIL_OF_ENTRY } from "./steps.js";
import { neverFoughtOf } from "./steps-hold.js";
import { ACT_START, actLedger } from "./testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws } from "./testing/fake-aws.js";
import { touches, UNDO_GRACE_MS, undoneByOf } from "./undone-by.js";

// re-assertion. A live effect undone by anyone but the root user, the act role, the deploy role and its users, or
// signed break-glass is put back with the same signed step and a fresh credential, recorded `reasserted`, and raises
// DEFEND_HOLD_UNDONE; after three on one act, `held_contested` once and a page.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const DEV_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/dev-boundary`;
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const EXPIRY = ACT_START + 3_600_000;
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: "wd-a-0123456789abcdef0123456789abcdef",
  source_identity: "wd-defend-0123456789abcdef0123456789abcdef",
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const ACTOR: Caller = { name: "act", principal: SESSION.role_arn as string };

const INTRUDER: Undoer = { arn: `arn:aws:iam::${ACCOUNT}:role/Intruder`, unique_id: "AROAINTRUDERINTRUDER1" };
const ADMIN: Undoer = { arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAADMINADMINADMIN01" };
const BREAKGLASS: Undoer = { arn: `arn:aws:iam::${ACCOUNT}:role/BreakGlass`, unique_id: "AROABREAKGLASSBREAK01" };
const ROOT: Undoer = { arn: `arn:aws:iam::${ACCOUNT}:root`, unique_id: ACCOUNT };
const NEVER = {
  act_roles: ["AROAACTACTACTACTACT01"],
  deploy: [],
  deploy_assumers: [ADMIN.unique_id],
  breakglass: [BREAKGLASS.unique_id],
};

const step = (i: number, op: string, params: Obj, arn = ROLE_ARN): Obj => ({
  i,
  op,
  account: ACCOUNT,
  region: "global",
  resource_arn: arn,
  params,
});
const ATTACH = [step(0, "attach_role_policy", { PolicyArn: DENY_ALL })];
const BOUNDARY = [
  step(0, "tag_role", { Key: "wardensec-held", Value: ACT12_MARK }),
  step(1, "put_role_permissions_boundary", { PermissionsBoundary: DENY_BOUNDARY }),
];

async function world(forward: Obj[]) {
  const fake = new FakeAws({ account: ACCOUNT, authorise: () => "allow" });
  for (const p of [DENY_ALL, DENY_BOUNDARY, DEV_BOUNDARY]) fake.addPolicy(p, "{}");
  const role = fake.addRole("ci-deployer", { boundary: DEV_BOUNDARY });
  const api = iamClient({ region: fake.region, credentials: fake.credentialsFor(ACTOR), transport: fake.transport });
  const L = await actLedger(forward, (clock) => iamHand({ reader: api, writer: () => api, ...clock }), {
    inverse_rule: "detach_denyall",
    session: SESSION,
  });
  await executeAccepted(
    { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
    L.accepted,
  );
  let undoer: Undoer | "unknown" | "unnamed" = INTRUDER;
  const sinces: number[] = [];
  const memo = new Map<string, number>();
  const ctx = async (): Promise<ReassertContext> => ({
    ledger: await L.open(),
    hands: L.hands,
    now: L.clock.now,
    mayStartEffect: () => true,
    undoneBy: (_h, _i, since) => {
      sinces.push(since.getTime());
      return Promise.resolve(undoer);
    },
    neverFought: (u: Undoer) => neverFought(u, NEVER),
    memo,
  });
  const sweep = async () => reassertLive(await ctx(), L.entries() as never);
  return {
    fake,
    role,
    L,
    sweep,
    ctxOf: ctx,
    sinces,
    setUndoer: (u: Undoer | "unknown" | "unnamed") => {
      undoer = u;
    },
  };
}

const tail = (kinds: string[], n: number) => kinds.slice(-n);

describe("re-assertion", () => {
  it("restores verified containment past the signing deadline, still bounded by both live and signed boxes", async () => {
    const w = await world(ATTACH);
    const ctx = await w.ctxOf();
    const [v] = itemViews(w.L.entries() as never, new Set(ctx.ledger.state.active.keys()));
    if (!v?.verified || !v.warrantEnd || !v.originalEnd) throw new Error("expected a verified standalone item");
    w.L.clock.set(v.warrantEnd + 60_000);
    w.role.attached = [];
    expect(forwardDeadline(ctx, v)).toBeLessThan(ctx.now());
    expect(forwardDeadline(ctx, { ...v, verified: false }, true)).toBeLessThan(ctx.now());
    expect(forwardDeadline(ctx, { ...v, renewedEnd: ctx.now() + 1000 }, true)).toBe(ctx.now() + 1000);
    expect(forwardDeadline(ctx, { ...v, renewedEnd: EXPIRY + 60_000 }, true)).toBe(EXPIRY);
    expect(await w.sweep()).toMatchObject({ reasserted: 1 });
    expect(w.role.attached).toEqual([DENY_ALL]);
  });

  it.each(["ensure_quarantine_policy", "label_pod", "cordon_node", "suspend_cronjob"])(
    "reports Kubernetes drift on %s without attributing or undoing an administrator's action",
    async (op) => {
      const w = await world(ATTACH);
      const ctx = await w.ctxOf();
      const forward = [step(0, op, {}, `arn:aws:eks:eu-west-1:${ACCOUNT}:cluster/prod`)];
      const entries = w.L.entries().map((e) => {
        if (e.kind === "accepted") return { ...e, kind: "plan_cursor", drill: false, cursor: { n: 0, forward } };
        return e.call ? { ...e, call: { ...(e.call as Obj), op } } : e;
      });
      const before = w.L.kinds();
      let lookups = 0;
      const result = await reassertLive(
        {
          ...ctx,
          hands: { ...ctx.hands, observe: async () => "none" },
          undoneBy: () => {
            lookups++;
            return Promise.resolve("unnamed");
          },
        },
        entries as never,
      );
      expect(lookups).toBe(0);
      expect(result).toMatchObject({ checked: 1, reasserted: 0, findings: [{ code: "DEFEND_HOLD_UNDONE" }] });
      expect(w.L.kinds()).toEqual(before);
    },
  );

  it("does nothing while the effect holds", async () => {
    const w = await world(ATTACH);
    const before = w.L.kinds().length;
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ checked: 1, reasserted: 0, findings: [] });
    expect(w.L.kinds()).toHaveLength(before);
  });

  it("holds an undone standing firing until its evidence authorizes the write", async () => {
    const w = await world(ATTACH);
    const entries = w.L.entries().map((e) =>
      e.kind === "accepted" ? { ...e, kind: "standing_fired", firing: (e.request as Obj).body } : e,
    );
    w.role.attached = [];
    w.L.clock.advance(60_000);
    const ctx = await w.ctxOf();
    for (const allowed of [false, true]) {
      const result = await reassertLive({ ...ctx, allowFiring: async () => allowed }, entries as never);
      expect(result.reasserted).toBe(Number(allowed));
      expect(w.role.attached).toEqual(allowed ? [DENY_ALL] : []);
    }
  });

  it("puts back the same signed step with a fresh credential, records `reasserted` and raises DEFEND_HOLD_UNDONE", async () => {
    const w = await world(ATTACH);
    const keysBefore = new Set(
      w.L.entries().map((e) => ((e.call as Obj | undefined)?.session as Obj | undefined)?.access_key_id),
    );
    w.role.attached = [];
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r).toMatchObject({ reasserted: 1, contested: [] });
    expect(r.findings).toEqual([
      {
        code: "DEFEND_HOLD_UNDONE",
        act_hash: w.L.act_hash,
        item: 0,
        principal_arn: INTRUDER.arn,
        unique_id: INTRUDER.unique_id,
      },
    ]);
    expect(w.role.attached).toEqual([DENY_ALL]);
    expect(tail(w.L.kinds(), 3)).toEqual([
      "intent:attach_role_policy",
      "applied:attach_role_policy",
      "reasserted:attach_role_policy",
    ]);
    const intent = w.L.entries()
      .filter((e) => e.kind === "intent")
      .at(-1) as Obj;
    const call = intent.call as Obj;
    // The signed step exactly: same op, target and params; a credential minted for this call alone.
    expect([call.op, call.resource_arn, call.params]).toEqual([
      "attach_role_policy",
      ROLE_ARN,
      { PolicyArn: DENY_ALL },
    ]);
    expect(keysBefore.has((call.session as Obj).access_key_id)).toBe(false);
    expect((call.session as Obj).mode).toBe("act");
  });

  it("re-applies only the undone steps, keeping the prior the first intent recorded, so the revert restores it", async () => {
    const w = await world(BOUNDARY);
    const firstIntent = w.L.entries().find((e) => e.kind === "intent" && (e.call as Obj).step === 1) as Obj;
    const firstPrior = (firstIntent.call as Obj).recorded_prior;
    w.role.boundary = DEV_BOUNDARY;
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ reasserted: 1 });
    const intents = w.L.entries().filter((e) => e.kind === "intent");
    expect(intents.map((e) => (e.call as Obj).op)).toEqual([
      "tag_role",
      "put_role_permissions_boundary",
      "put_role_permissions_boundary",
    ]);
    expect(((intents.at(-1) as Obj).call as Obj).recorded_prior).toEqual(firstPrior);
    expect(w.role.boundary).toBe(DENY_BOUNDARY);
    // The box is never extended, and at its end the revert puts the original boundary back.
    w.L.clock.set(EXPIRY);
    expect(
      (
        await revertDue(
          {
            ledger: await w.L.open(),
            hands: w.L.hands,
            now: w.L.clock.now,
            mayStartEffect: () => true,
            renewalPending: () => Promise.resolve(false),
            foreignWrites: () => Promise.resolve("none"),
          },
          w.L.entries() as never,
        )
      ).reverted,
    ).toBe(1);
    expect(w.role.boundary).toBe(DEV_BOUNDARY);
  });

  it("never fights the root user, the deploy role's users, break-glass or the act role", async () => {
    for (const u of [
      ROOT,
      ADMIN,
      BREAKGLASS,
      { arn: SESSION.role_arn as string, unique_id: "AROAACTACTACTACTACT01" },
    ]) {
      const w = await world(ATTACH);
      w.role.attached = [];
      w.setUndoer(u);
      w.L.clock.advance(60_000);
      const before = w.L.kinds().length;
      expect(await w.sweep()).toMatchObject({ spared: 1, reasserted: 0, findings: [] });
      expect(w.role.attached).toEqual([]);
      expect(w.L.kinds()).toHaveLength(before);
    }
  });

  it("waits when the undoer cannot be named yet, and never re-applies on a failed read", async () => {
    const w = await world(ATTACH);
    w.role.attached = [];
    w.setUndoer("unknown");
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ waiting: 1, reasserted: 0, findings: [] });
    expect(w.role.attached).toEqual([]);
    w.fake.roles.delete("ci-deployer");
    w.setUndoer(INTRUDER);
    expect(await w.sweep()).toMatchObject({ waiting: 1, reasserted: 0 });
  });

  it("stops after three re-assertions on one item: `held_contested` once, a page, then only reads", async () => {
    const w = await world(ATTACH);
    for (let n = 0; n < MAX_REASSERTIONS; n++) {
      w.role.attached = [];
      w.L.clock.advance(60_000);
      expect(await w.sweep()).toMatchObject({ reasserted: 1 });
    }
    expect(w.sinces.at(-1)).toBeGreaterThan(ACT_START); // later undos are looked for since the last re-assertion
    w.role.attached = [];
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r).toMatchObject({ reasserted: 0, contested: [w.L.act_hash] });
    expect(r.findings).toHaveLength(1);
    expect(w.role.attached).toEqual([]);
    expect(w.L.kinds().filter((k) => k.startsWith("held_contested"))).toHaveLength(1);
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ checked: 1, contested: [], findings: [] });
    expect(w.role.attached).toEqual([]);
    expect(w.L.kinds().filter((k) => k.startsWith("held_contested"))).toHaveLength(1);
  });

  it("a re-assertion the thief makes fail never ends the containment: it counts, pages and the item stays live", async () => {
    const w = await world(BOUNDARY.concat(ATTACH.map((x) => ({ ...x, i: 2 }))));
    const live = async () => (await w.L.open()).state.active.size;
    expect(await live()).toBe(1);
    // The thief detaches the deny policy and deletes it, so the re-attach answers NoSuchEntity.
    w.role.attached = [];
    w.fake.policies.delete(DENY_ALL);
    for (let n = 0; n < MAX_REASSERTIONS; n++) {
      w.L.clock.advance(60_000);
      const r = await w.sweep();
      expect(r).toMatchObject({ reasserted: 0, contested: [] });
      expect(r.findings.map((f) => f.code)).toEqual(["DEFEND_HOLD_UNDONE"]);
      // The reconciler's sweep must not compensate: the boundary and the tag stay, the item stays active.
      await reconcile(await w.ctxOf(), w.L.entries() as never);
      expect(w.role.boundary).toBe(DENY_BOUNDARY);
      expect(await live()).toBe(1);
    }
    expect(w.L.kinds()).not.toContain("compensated");
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r.contested).toEqual([w.L.act_hash]);
    expect(w.role.boundary).toBe(DENY_BOUNDARY);
    expect(await live()).toBe(1);
  });

  it("treats a delivered undo it cannot name as foreign: raises DEFEND_HOLD_UNDONE and puts the effect back", async () => {
    const w = await world(ATTACH);
    w.role.attached = [];
    w.setUndoer("unnamed");
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r).toMatchObject({ reasserted: 1, waiting: 0 });
    expect(r.findings).toEqual([
      { code: "DEFEND_HOLD_UNDONE", act_hash: w.L.act_hash, item: 0, principal_arn: UNNAMED, unique_id: UNNAMED },
    ]);
    expect(w.role.attached).toEqual([DENY_ALL]);
  });

  it("leaves an expired item to the revert engine", async () => {
    const w = await world(ATTACH);
    w.role.attached = [];
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ checked: 0, reasserted: 0 });
  });
});

// The fixed policies (account mode): each sweep reads the default version of every fixed policy a live act holds with
// and compares it with the template's; a change is `policy_tampered` once, pages, and is never put back.
describe("re-assertion: the fixed policies a live act holds with", () => {
  async function held(forward: Obj[], read?: (call: Obj) => Promise<"match" | "mismatch" | null>) {
    const w = await world(forward);
    const policy = (arn: string) => w.fake.policies.get(arn) as { document: string };
    policy(DENY_ALL).document = JSON.stringify(DENY_ALL_DOCUMENT);
    policy(DENY_BOUNDARY).document = JSON.stringify(DENY_ALL_BOUNDARY_DOCUMENT);
    const api = iamClient({
      region: w.fake.region,
      credentials: w.fake.credentialsFor(ACTOR),
      transport: w.fake.transport,
    });
    const reads: string[] = [];
    const heldDocument = (_h: string, call: Obj) => {
      reads.push(String(call.op));
      return read !== undefined ? read(call) : heldDocumentOf(api, () => Promise.resolve([]), call);
    };
    const sweep = async () => {
      const c = await w.ctxOf();
      return reassertLive({ ...c, hands: { ...c.hands, heldDocument } }, w.L.entries() as never);
    };
    return { ...w, policy, sweep, reads };
  }
  const allowAll = JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
  });

  it("reads each fixed policy's live document every sweep and does nothing while it is the template's", async () => {
    const w = await held(ATTACH);
    const before = w.L.kinds().length;
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ checked: 1, reasserted: 0, tampered: [], findings: [] });
    expect(w.reads).toEqual(["attach_role_policy"]);
    expect(w.L.kinds()).toHaveLength(before);
  });

  it("records a changed DenyAll `policy_tampered` once, which pages, and never puts it back", async () => {
    const w = await held(ATTACH);
    // A new default version of DenyAll that allows everything, then the attachment taken off.
    w.policy(DENY_ALL).document = allowAll;
    w.role.attached = [];
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r.tampered).toEqual([{ act_hash: w.L.act_hash, item: 0, step: 0, policy: "deny_all" }]);
    expect(r).toMatchObject({ reasserted: 0, findings: [] });
    expect(w.role.attached).toEqual([]);
    expect(tail(w.L.kinds(), 1)).toEqual(["policy_tampered:attach_role_policy"]);
    const entry = w.L.entries().at(-1) as Obj;
    expect(MAIL_OF_ENTRY[entry.kind as keyof typeof MAIL_OF_ENTRY]).toBe("policy_tampered");
    expect(ledgerCodes([entry], null, Date.parse(String(entry.at)), ACCOUNT as never).signals).toEqual([
      { code: "DEFEND_POLICY_TAMPERED", account: ACCOUNT, subject: `act:${w.L.act_hash.slice(0, 12)}` },
    ]);
    // Once: the next sweep reads it again and writes nothing.
    const n = w.L.kinds().length;
    w.L.clock.advance(60_000);
    expect((await w.sweep()).tampered).toEqual([]);
    expect(w.L.kinds()).toHaveLength(n);
    expect(w.reads).toHaveLength(2);
  });

  it("checks the boundary form's DenyAllBoundary, and only the step that sets it", async () => {
    const w = await held(BOUNDARY);
    w.policy(DENY_BOUNDARY).document = JSON.stringify(DENY_ALL_DOCUMENT);
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(w.reads).toEqual(["put_role_permissions_boundary"]);
    expect(r.tampered).toEqual([{ act_hash: w.L.act_hash, item: 0, step: 1, policy: "deny_all_boundary" }]);
    expect(tail(w.L.kinds(), 1)).toEqual(["policy_tampered:put_role_permissions_boundary"]);
  });

  it("goes on re-asserting when a fixed policy cannot be read: an unread document is not a mismatch", async () => {
    const w = await held(ATTACH, () => Promise.reject(new Error("AccessDenied")));
    w.role.attached = [];
    w.L.clock.advance(60_000);
    const r = await w.sweep();
    expect(r).toMatchObject({ reasserted: 1, tampered: [] });
    expect(w.role.attached).toEqual([DENY_ALL]);
  });
});

describe("undoerOf: the principal from AWS-written fields", () => {
  const ev = (userIdentity: Obj) => JSON.stringify({ eventID: "x", userIdentity });
  it("names an assumed role by its session issuer, never by the session name or a worn identity", () => {
    const u = undoerOf(
      ev({
        type: "AssumedRole",
        principalId: "AROAINTRUDERINTRUDER1:Wardensec-Defend-Act",
        arn: `arn:aws:sts::${ACCOUNT}:assumed-role/Intruder/wd-defend-0000`,
        sessionContext: {
          sessionIssuer: { type: "Role", arn: INTRUDER.arn, principalId: INTRUDER.unique_id },
          sourceIdentity: "wd-defend-0000",
        },
      }),
    );
    expect(u).toEqual(INTRUDER);
  });
  it("names a user and the root user; anything else is null", () => {
    expect(
      undoerOf(ev({ type: "IAMUser", arn: `arn:aws:iam::${ACCOUNT}:user/ci`, principalId: "AIDACICICICICICICI01" })),
    ).toEqual({
      arn: `arn:aws:iam::${ACCOUNT}:user/ci`,
      unique_id: "AIDACICICICICICICI01",
    });
    expect(undoerOf(ev({ type: "Root", arn: ROOT.arn, principalId: ACCOUNT }))).toEqual(ROOT);
    // sts:GetFederationToken: the federated session is named by the IAM user that issued it.
    expect(
      undoerOf(
        ev({
          type: "FederatedUser",
          principalId: `${ACCOUNT}:thief`,
          arn: `arn:aws:sts::${ACCOUNT}:federated-user/thief`,
          sessionContext: {
            sessionIssuer: {
              type: "IAMUser",
              principalId: "AIDACICICICICICICI01",
              arn: `arn:aws:iam::${ACCOUNT}:user/ci`,
              userName: "ci",
            },
          },
        }),
      ),
    ).toEqual({ arn: `arn:aws:iam::${ACCOUNT}:user/ci`, unique_id: "AIDACICICICICICICI01" });
    expect(
      undoerOf(
        ev({
          type: "FederatedUser",
          sessionContext: { sessionIssuer: { type: "Role", principalId: "AROAX", arn: "x" } },
        }),
      ),
    ).toBeNull();
    expect(undoerOf(ev({ type: "AWSService", invokedBy: "x" }))).toBeNull();
    expect(undoerOf(ev({ type: "IAMUser", arn: "x", principalId: "not-an-id" }))).toBeNull();
    expect(undoerOf("{")).toBeNull();
  });
});

// The production `undoneBy` over CloudTrail, and the never-fought set the hold check builds from the
// signed configuration.
describe("who undid it, from the trail", () => {
  const T0 = Date.parse("2026-10-19T12:00:00Z");
  const rec = (issuer: Obj | null, t: number, more: Obj = {}): TrailRecord => ({
    eventName: "DetachRolePolicy",
    eventSource: "iam.amazonaws.com",
    eventTime: new Date(t),
    readOnly: "false",
    accessKeyId: "ASIAEXAMPLE",
    cloudTrailEvent: JSON.stringify(
      issuer === null
        ? more
        : { userIdentity: { type: "AssumedRole", sessionContext: { sessionIssuer: issuer } }, ...more },
    ),
  });
  const role = (u: Undoer, name: string): Obj => ({
    type: "Role",
    arn: u.arn,
    principalId: u.unique_id,
    userName: name,
  });
  const ACT_ROLE: Obj = {
    type: "Role",
    arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
    accountId: ACCOUNT,
    principalId: "AROAACTACTACTACTACT01",
    userName: "Wardensec-Defend-Act",
  };

  function adapter(answer: () => readonly TrailRecord[] | null) {
    let now = T0;
    const waiting = new Map<string, number>();
    const by = undoneByOf({
      onTarget: async () => answer(),
      now: () => now,
      waiting,
      owner: () => ({ account: ACCOUNT, partition: "aws" }),
    });
    return { by, at: (ms: number) => (now = ms), waiting };
  }

  const otherIssuers: Obj[] = [
    { arn: `arn:aws:iam::${ACCOUNT}:role/app/Wardensec-Defend-Act` },
    { arn: "arn:aws:iam::000000000007:role/Wardensec-Defend-Act", accountId: "000000000007" },
    { arn: `arn:aws-cn:iam::${ACCOUNT}:role/Wardensec-Defend-Act` },
    { accountId: "000000000007" },
    { accountId: null },
    { type: "User" },
  ];
  it.each(otherIssuers)("treats a different or incomplete issuer as foreign %j", async (over) => {
    const a = adapter(() => [rec({ ...ACT_ROLE, ...over }, T0)]);
    expect(await a.by("h", 0, new Date(T0))).not.toBe("unknown");
  });

  it("names the newest write that a Defend role did not make", async () => {
    const a = adapter(() => [
      rec(ACT_ROLE, T0 + 3),
      rec(role(INTRUDER, "Intruder"), T0 + 2),
      rec(role(ADMIN, "Admin"), T0 + 1),
    ]);
    expect(await a.by("h", 0, new Date(T0))).toEqual(INTRUDER);
  });

  const HOST = "i-0123456789abcdef0";
  const ENI = "eni-0123456789abcdef0";
  const hostStep = (op: string, prior: Obj | null = null): CallDraft => ({
    item: 0,
    step: 2,
    op,
    account: ACCOUNT,
    region: "eu-west-1",
    resource_arn: `arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/${HOST}`,
    params: {},
    ...(prior === null ? {} : { recorded_prior: prior }),
  });
  const ENIS = hostStep("isolate_enis", { Enis: [{ NetworkInterfaceId: ENI, Groups: [] }] });
  const groupSet = { items: [{ groupId: "sg-0123456789abcdef0" }] };
  const tag = (id: string, key: string) => ({
    resourcesSet: { items: [{ resourceId: id }] },
    tagSet: { items: [{ key }] },
  });

  it.each([
    ["ModifyNetworkInterfaceAttribute", { networkInterfaceId: ENI, groupSet }, ENIS, true],
    ["ModifyNetworkInterfaceAttribute", { networkInterfaceId: "eni-0ffffffffffffffff", groupSet }, ENIS, false],
    ["ModifyNetworkInterfaceAttribute", { networkInterfaceId: ENI, description: { value: "x" } }, ENIS, false],
    ["ModifyNetworkInterfaceAttribute", { groupSet }, ENIS, null],
    ["ModifyNetworkInterfaceAttribute", null, ENIS, null],
    ["ModifyInstanceAttribute", { instanceId: HOST, groupSet }, ENIS, true],
    ["ModifyInstanceAttribute", { instanceId: HOST, disableApiTermination: { value: true } }, ENIS, false],
    ["DetachNetworkInterface", { attachmentId: "eni-attach-0123" }, ENIS, null],
    ["DeleteTags", tag(ENI, "wardensec:isolated"), ENIS, true],
    ["DeleteTags", { resourcesSet: { items: [{ resourceId: ENI }] } }, ENIS, true],
    ["CreateTags", tag(ENI, "Name"), ENIS, false],
    ["CreateTags", tag(ENI, "wardensec:isolated"), hostStep("tag_instance"), false],
    ["CreateTags", tag(HOST, "wardensec:isolated"), hostStep("tag_instance"), true],
    ["CreateTags", null, hostStep("tag_instance"), null],
    [
      "ModifyInstanceMetadataOptions",
      { instanceId: HOST, httpEndpoint: "enabled" },
      hostStep("disable_metadata"),
      true,
    ],
    [
      "ModifyInstanceMetadataOptions",
      { instanceId: HOST, httpTokens: "optional" },
      hostStep("disable_metadata"),
      false,
    ],
    ["ModifyInstanceMetadataOptions", { instanceId: HOST, httpEndpoint: "enabled" }, ENIS, false],
    ["ExitStandby", { instanceIds: [HOST] }, hostStep("enter_standby"), true],
    ["ExitStandby", { instanceIds: ["i-0fedcba9876543210"] }, hostStep("enter_standby"), false],
    ["StopInstances", { instancesSet: { items: [{ instanceId: HOST }] } }, ENIS, false],
  ] as [string, Obj | null, CallDraft, boolean | null][])("reads what %s changed (%j)", (eventName, p, about, want) => {
    const e = { ...rec(null, T0, p === null ? {} : { requestParameters: p }), eventName };
    expect(touches(e, about, HOST)).toBe(want);
    const refused = { errorCode: "UnauthorizedOperation", ...(p === null ? {} : { requestParameters: p }) };
    if (about.op !== "enter_standby")
      expect(touches({ ...e, ...rec(null, T0, refused), eventName }, about, HOST)).toBe(false);
  });

  it("says so when someone whose undo stands moved an interface before a later foreign write", async () => {
    const stands = (u: Undoer) => u.unique_id === ADMIN.unique_id;
    const move = (u: Undoer, at: number, eventName = "ModifyNetworkInterfaceAttribute", about?: Obj) => ({
      ...rec(role(u, "x"), at, {
        requestParameters: about ?? {
          ...(eventName.includes("Instance") ? { instanceId: HOST } : { networkInterfaceId: ENI }),
          groupSet,
        },
      }),
      eventName,
    });
    const later = move(INTRUDER, T0 + 2);
    const ask = (events: TrailRecord[], s?: typeof stands) =>
      adapter(() => events).by("h", 0, new Date(T0), s, s && { step: ENIS, host: HOST });
    expect(await ask([later, move(ADMIN, T0 + 1)], stands)).toBe("earlier");
    expect(await ask([later, move(ADMIN, T0 + 1, "ModifyInstanceAttribute")], stands)).toBe("earlier");
    // Any other write of theirs says nothing about the groups, and a caller that does not ask is not told.
    expect(await ask([later, move(ADMIN, T0 + 1, "CreateTags", tag(ENI, "Name"))], stands)).toEqual(INTRUDER);
    const words = { networkInterfaceId: ENI, description: { value: "x" } };
    expect(await ask([later, move(ADMIN, T0 + 1, undefined, words)], stands)).toEqual(INTRUDER);
    // Their newest write that does not say what it changed is not taken for theirs, nor undone.
    expect(await ask([move(ADMIN, T0 + 3, undefined, {})], stands)).toBe("earlier");
    // A step none of the delivered writes can have undone still waits for its event.
    expect(await ask([move(INTRUDER, T0 + 1, undefined, words)], stands)).toBe("unknown");
    expect(await ask([later, move(INTRUDER, T0 + 1)], stands)).toEqual(INTRUDER);
    expect(await ask([later, move(ADMIN, T0 + 1)])).toEqual(INTRUDER);
    expect(await ask([move(ADMIN, T0 + 3), later], stands)).toEqual(ADMIN);
  });

  it("answers unnamed for a delivered write undoerOf cannot name", async () => {
    const a = adapter(() => [rec(null, T0, { userIdentity: { type: "AWSService" } })]);
    expect(await a.by("h", 0, new Date(T0))).toBe(UNNAMED);
  });

  it("waits for an undelivered event only for the grace, then calls the undo foreign", async () => {
    for (const answer of [() => [rec(ACT_ROLE, T0)], () => null]) {
      const a = adapter(answer);
      expect(await a.by("h", 0, new Date(T0))).toBe("unknown");
      a.at(T0 + UNDO_GRACE_MS - 1);
      expect(await a.by("h", 0, new Date(T0))).toBe("unknown");
      a.at(T0 + UNDO_GRACE_MS);
      expect(await a.by("h", 0, new Date(T0))).toBe(UNNAMED);
      // A later undo (counted from the re-assertion) gets its own grace.
      expect(await a.by("h", 0, new Date(T0 + UNDO_GRACE_MS))).toBe("unknown");
    }
  });

  // (judge/protected.ts) the deploy role is spared by the unique id a keeper signed in the
  // deploy-assumer snapshot, in the act's own account, never by its name: anyone with iam:CreateRole can make a role
  // called Wardensec-Deploy, and member accounts have none of Warden's own.
  it("never fights the root user, the signed deploy role and assumers or break-glass; fights anyone else", () => {
    const deploy = { arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`, unique_id: "AROADEPLOYDEPLOYDEP01" };
    const cfg = {
      breakglass: [BREAKGLASS],
      settings: { deploy_assumers: [{ arn: ADMIN.arn, unique_id: ADMIN.unique_id }, deploy] },
    } as never;
    const OTHER = "333333333333";
    const accountOf = (act_hash: string) => (act_hash === "member-act" ? OTHER : ACCOUNT);
    const spared = neverFoughtOf(cfg, accountOf);
    for (const u of [ROOT, ADMIN, BREAKGLASS, deploy]) expect(spared(u, "hub-act"), u.arn).toBe(true);
    expect(spared(INTRUDER, "hub-act")).toBe(false);
    expect(
      spared({ arn: `arn:aws:iam::${ACCOUNT}:role/x/Wardensec-Deploy`, unique_id: "AROAOTHEROTHEROTHER1" }, "hub-act"),
    ).toBe(false);
    // A same-named role with another unique id (deleted and made again, or never signed) is fought.
    expect(spared({ ...deploy, unique_id: "AROARECREATEDRECREAT1" }, "hub-act")).toBe(false);
    // Wardensec-Deploy in another account than the act's is fought, even under the signed id.
    const planted = { arn: `arn:aws:iam::${OTHER}:role/Wardensec-Deploy`, unique_id: "AROAPLANTEDPLANTEDPL1" };
    expect(spared(planted, "member-act")).toBe(false);
    expect(spared(deploy, "member-act")).toBe(false);
    // With no signed configuration only the root user stands.
    expect(neverFoughtOf(null, accountOf)(ADMIN, "hub-act")).toBe(false);
    expect(neverFoughtOf(null, accountOf)(deploy, "hub-act")).toBe(false);
    expect(neverFoughtOf(null, accountOf)(ROOT, "hub-act")).toBe(true);
  });
});
