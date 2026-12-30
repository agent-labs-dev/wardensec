import { describe, expect, it } from "vitest";
import type { Json } from "../authority/kernel/strictjson.js";
import { AwsError } from "../awslite/http.js";
import { iamClient } from "../awslite/svc/iam.js";
import { isoSecondWords } from "../console/words/when.js";
import { ledgerCodes } from "../defend/ledger-codes.js";
import { LATE_UNDO_WORDS } from "../defend/words.js";
import { defendActFacts } from "./act-facts.js";
import { pagerMail } from "./echo.js";
import { iamHand } from "./hands/iam.js";
import { ACT12_MARK } from "./judge/plan.js";
import type { DefendEntry } from "./ledger.js";
import { type CallDraft, executeAccepted, reconcile, runStep } from "./reconcile.js";
import {
  ENDING_MIN_MS,
  endingDue,
  endingLeadMs,
  type RevertContext,
  revertDue,
  revertNow,
  STUCK_AFTER_MS,
  UNREAD_RETRY_MS,
} from "./revert.js";
import { mailInputFor } from "./steps.js";
import { ACT_START, actLedger } from "./testing/__fixtures__/act-ledger.js";
import { type Caller, FakeAws } from "./testing/fake-aws.js";
import { CONFIRM_AFTER_MS, confirm, DELIVERY_MS } from "./trail-confirm.js";

// The revert engine. Renewal is processed before any revert; an unchanged target gets every inverse and `reverted`; a
// target back at its prior or gone is `moot`; a target someone else changed gets only Warden's own separable part,
// or is held; a revert that cannot finish within 60 minutes of expiry is `revert_failed` with the exact remaining
// inverse; a revert once started is finished without deciding again.

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const DENY_ALL = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const DEV_BOUNDARY = `arn:aws:iam::${ACCOUNT}:policy/dev-boundary`;
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/ci-deployer`;
const USER_ARN = `arn:aws:iam::${ACCOUNT}:user/ci`;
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
const KEY = [
  step(0, "tag_user", { Key: "wardensec-key-held", Value: ACT12_MARK }, USER_ARN),
  step(1, "deactivate_access_key", { AccessKeyId: "AKIAEXAMPLEEXAMPLE01", Status: "Inactive" }, USER_ARN),
];

async function world(forward: Obj[], o: { failInverse?: boolean } = {}) {
  const fake = new FakeAws({ account: ACCOUNT, authorise: () => "allow" });
  for (const p of [DENY_ALL, DENY_BOUNDARY, DEV_BOUNDARY]) fake.addPolicy(p, "{}");
  const role = fake.addRole("ci-deployer", { boundary: DEV_BOUNDARY });
  const user = fake.addUser("ci", { keys: { AKIAEXAMPLEEXAMPLE01: "Active" } });
  const api = iamClient({ region: fake.region, credentials: fake.credentialsFor(ACTOR), transport: fake.transport });
  const failing = {
    ...api,
    detachRolePolicy: () =>
      Promise.reject(new AwsError("iam", "DetachRolePolicy", "denied", 403, "AccessDenied", null)),
  };
  const L = await actLedger(
    forward,
    (clock) =>
      iamHand({
        reader: api,
        writer: (c) => (o.failInverse && c.op === "detach_role_policy" ? failing : api),
        ...clock,
      }),
    { inverse_rule: "detach_denyall", session: SESSION },
  );
  await executeAccepted(
    { ledger: await L.open(), hands: L.hands, now: L.clock.now, mayStartEffect: () => true },
    L.accepted,
  );
  let renewal = false;
  let foreign: "none" | "some" | "unknown" = "none";
  const ctx = async (): Promise<RevertContext> => ({
    ledger: await L.open(),
    hands: L.hands,
    now: L.clock.now,
    mayStartEffect: () => true,
    renewalPending: () => Promise.resolve(renewal),
    foreignWrites: () => Promise.resolve(foreign),
  });
  const sweep = async () => revertDue(await ctx(), L.entries() as never);
  const writes = () => fake.calls.filter((c) => !/^(Get|List)/.test(c.operation) && c.outcome === "ok").length;
  return {
    fake,
    role,
    user,
    L,
    ctx,
    sweep,
    writes,
    setRenewal: (b: boolean) => {
      renewal = b;
    },
    setForeign: (f: typeof foreign) => {
      foreign = f;
    },
  };
}

const ends = (kinds: string[]) => kinds.filter((k) => /^(reverted|moot|revert_failed)/.test(k));

describe("the revert engine", () => {
  it.each(["restore_metadata", "restore_eni_groups", "reshare_image", "reshare_snapshot"])(
    "does not poll a deleted target on %s for signed or automatic recovery",
    async (op) => {
      for (const mode of ["signed", true] as const) {
        const w = await world(ATTACH);
        const ctx = await w.ctx();
        let polls = 0;
        const hands = {
          ...ctx.hands,
          call: () => Promise.resolve({ outcome: "TargetIdentityMissing" }),
          readBack: () => {
            polls++;
            return Promise.resolve(false);
          },
        };
        const draft = {
          item: 0,
          step: 0,
          op,
          region: "eu-west-1",
          account: ACCOUNT,
          resource_arn: `arn:aws:ec2:eu-west-1:${ACCOUNT}:instance/i-0123456789abcdef0`,
          params: {},
          recorded_prior: {},
        };
        expect(await runStep({ ...ctx, hands }, w.L.act_hash, draft, "revert", undefined, mode)).toMatchObject({
          result: "done",
          outcome: "TargetIdentityMissing",
        });
        expect(polls).toBe(0);
      }
    },
  );

  it.each(["NoSuchBucket", "ResourceNotFoundException", "ListenerNotFound", "WAFNonexistentItemException"])(
    "ends missing targets on %s without treating an unavailable service as deletion",
    async (code) => {
      const w = await world(ATTACH);
      w.L.clock.advance(3_601_000);
      const ctx = await w.ctx();
      const check = (code: string) =>
        revertDue(
          {
            ...ctx,
            hands: { ...ctx.hands, observe: () => Promise.reject({ code }) },
          },
          w.L.entries() as never,
        );
      expect(await check("ThrottlingException")).toMatchObject({ waiting: 1, moot: 0 });
      expect(await check(code)).toMatchObject({ moot: 1, failed: 0 });
    },
  );
  it("does nothing before expiry, and processes a pending renewal before any revert", async () => {
    const w = await world(ATTACH);
    w.L.clock.set(EXPIRY - 1);
    expect(await w.sweep()).toMatchObject({ due: 0 });
    w.L.clock.set(EXPIRY);
    w.setRenewal(true);
    expect(await w.sweep()).toMatchObject({ due: 1, waiting: 1, reverted: 0 });
    expect(w.role.attached).toEqual([DENY_ALL]);
    w.setRenewal(false);
    expect(await w.sweep()).toMatchObject({ reverted: 1 });
    expect(w.L.kinds().slice(-3)).toEqual([
      "revert_intent:detach_role_policy",
      "applied:detach_role_policy",
      "reverted:detach_role_policy",
    ]);
    expect(w.role.attached).toEqual([]);
    expect((await w.L.open()).state.active.size).toBe(0);
    expect(await w.sweep()).toMatchObject({ due: 0 });
  });

  it("unchanged: every inverse newest first, restoring the recorded prior, then `reverted`", async () => {
    const w = await world(BOUNDARY);
    expect([w.role.boundary, w.role.tags.size]).toEqual([DENY_BOUNDARY, 1]);
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ reverted: 1 });
    expect(w.L.kinds().filter((k) => k.startsWith("revert_intent"))).toEqual([
      "revert_intent:restore_role_permissions_boundary",
      "revert_intent:untag_role",
    ]);
    expect([w.role.boundary, w.role.tags.size]).toEqual([DEV_BOUNDARY, 0]);
  });

  it("moot: no effect of ours remains, or the target is gone; nothing is written to the target", async () => {
    const back = await world(ATTACH);
    back.role.attached = [];
    back.setForeign("some");
    back.L.clock.set(EXPIRY);
    const before = back.writes();
    expect(await back.sweep()).toMatchObject({ moot: 1, reverted: 0 });
    expect(ends(back.L.kinds())).toEqual(["moot:attach_role_policy"]);
    expect(back.writes()).toBe(before);

    const gone = await world(ATTACH);
    gone.fake.roles.delete("ci-deployer");
    gone.L.clock.set(EXPIRY);
    expect(await gone.sweep()).toMatchObject({ moot: 1 });
  });

  it("changed by someone else: only Warden's own separable part is undone", async () => {
    const w = await world(BOUNDARY);
    w.role.attached.push(DEV_BOUNDARY);
    w.setForeign("some");
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ reverted: 1, held: 0 });
    expect([w.role.boundary, w.role.tags.size, w.role.attached]).toEqual([DEV_BOUNDARY, 0, [DEV_BOUNDARY]]);
  });

  // A held item is recorded (`revert_held`, once) and bounded by the 60-minute stuck rule, so a key left
  // off past its box raises `revert_failed` and DEFEND_REVERT_STUCK rather than staying silent. This replaces the
  // earlier "never stuck" expectation.
  it("changed by someone else where restoring would overwrite: held once in the ledger, never written, stuck at 60 minutes", async () => {
    const w = await world(KEY);
    expect(w.user.keys.get("AKIAEXAMPLEEXAMPLE01")).toBe("Inactive");
    w.setForeign("some");
    for (const t of [EXPIRY, EXPIRY + STUCK_AFTER_MS - 1]) {
      w.L.clock.set(t);
      const before = w.writes();
      const r = await w.sweep();
      expect(r).toMatchObject({ held: 1, reverted: 0, failed: 0 });
      expect(r.findings).toEqual([{ code: "DEFEND_REVERT_HELD", act_hash: w.L.act_hash, item: 0 }]);
      expect(w.writes()).toBe(before);
    }
    expect(w.L.kinds().filter((k) => k.startsWith("revert_held"))).toHaveLength(1);
    expect(ends(w.L.kinds())).toEqual([]);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS);
    const before = w.writes();
    const r = await w.sweep();
    expect(r).toMatchObject({ held: 1, failed: 1, reverted: 0 });
    expect(r.findings.map((f) => f.code)).toEqual(["DEFEND_REVERT_HELD", "DEFEND_REVERT_STUCK"]);
    expect(r.findings[1]?.remaining?.map((d) => d.op)).toContain("reactivate_access_key");
    expect(w.writes()).toBe(before);
    expect(w.user.keys.get("AKIAEXAMPLEEXAMPLE01")).toBe("Inactive");
    expect(ends(w.L.kinds())).toEqual([expect.stringMatching(/^revert_failed/)]);
    expect(await w.sweep()).toMatchObject({ due: 0 });
    expect(w.L.kinds().filter((k) => k.startsWith("revert_held"))).toHaveLength(1);
  });

  it("a signed undo after `revert_failed` runs, with its own hour", async () => {
    const w = await world(KEY);
    w.setForeign("some");
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS);
    await w.sweep();
    expect(ends(w.L.kinds())).toEqual([expect.stringMatching(/^revert_failed/)]);
    const sign = async (digit: string) =>
      expect(
        await (await w.L.open()).append({
          kind: "revert_accepted",
          act_hash: w.L.act_hash,
          request_hash: digit.repeat(64),
        }),
      ).toMatchObject({ ok: true });
    await sign("a");
    expect(await w.sweep()).toMatchObject({ due: 1, reverted: 1, failed: 0 });
    expect([w.user.keys.get("AKIAEXAMPLEEXAMPLE01"), w.user.tags.size]).toEqual(["Active", 0]);
    expect((await w.L.open()).state.active.size).toBe(0);
  });

  it("a second signed undo restarts the hour of a first one that was given up on", async () => {
    const o = { failInverse: true };
    const w = await world(ATTACH, o);
    const sign = async (digit: string) =>
      (await w.L.open()).append({ kind: "revert_accepted", act_hash: w.L.act_hash, request_hash: digit.repeat(64) });
    await sign("a");
    await w.sweep();
    w.L.clock.set(ACT_START + STUCK_AFTER_MS + 60_000);
    expect(await w.sweep()).toMatchObject({ failed: 1 });
    o.failInverse = false;
    expect(await w.sweep()).toMatchObject({ due: 0 });
    expect(w.role.attached).toEqual([DENY_ALL]);
    await sign("b");
    expect(await w.sweep()).toMatchObject({ reverted: 1, failed: 0 });
    expect(w.role.attached).toEqual([]);
  });

  it("waits, without a held entry, while the trail cannot be read", async () => {
    const w = await world(KEY);
    w.setForeign("unknown");
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ held: 0, waiting: 1 });
    expect(w.L.kinds().filter((k) => k.startsWith("revert_held"))).toEqual([]);
  });

  it("a revert that keeps failing is `revert_failed` once after 60 minutes, with the exact remaining inverse", async () => {
    const w = await world(ATTACH, { failInverse: true });
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ waiting: 1, failed: 0 });
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS - 1);
    expect(await w.sweep()).toMatchObject({ waiting: 1, failed: 0 });
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS);
    const r = await w.sweep();
    expect(r).toMatchObject({ failed: 1 });
    expect(r.findings).toEqual([
      {
        code: "DEFEND_REVERT_STUCK",
        act_hash: w.L.act_hash,
        item: 0,
        remaining: [expect.objectContaining({ op: "detach_role_policy", params: { PolicyArn: DENY_ALL } })],
      },
    ]);
    expect(ends(w.L.kinds())).toEqual(["revert_failed:detach_role_policy"]);
    expect(await w.sweep()).toMatchObject({ due: 0 });
    expect(w.role.attached).toEqual([DENY_ALL]);
  });

  // The box ended while nothing could run: the first sweep that can work is already past the hour.
  it("tries the undo once when the first working sweep comes more than 60 minutes after the box ended", async () => {
    const w = await world(BOUNDARY);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
    expect(await w.sweep()).toMatchObject({ due: 1, reverted: 1, failed: 0, findings: [] });
    expect([w.role.boundary, w.role.tags.size]).toEqual([DEV_BOUNDARY, 0]);
    expect((await w.L.open()).state.active.size).toBe(0);
  });

  it("gives an overdue box one try, not a retry every sweep", async () => {
    const w = await world(ATTACH, { failInverse: true });
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
    const r = await w.sweep();
    expect(r).toMatchObject({ failed: 1, reverted: 0 });
    expect(r.findings.map((f) => f.code)).toEqual(["DEFEND_REVERT_STUCK"]);
    w.L.clock.advance(60_000);
    expect(await w.sweep()).toMatchObject({ due: 0 });
    expect(w.L.kinds().filter((k) => k.startsWith("revert_intent"))).toHaveLength(1);
    expect(ends(w.L.kinds())).toEqual(["revert_failed:detach_role_policy"]);
  });

  it("never gives up on an overdue box because the sweep ran out of time before or between its inverses", async () => {
    const w = await world(BOUNDARY);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
    for (const [calls, done] of [
      [0, 0],
      [1, 1],
    ] as const) {
      let left: number = calls;
      const c = await w.ctx();
      expect(await revertDue({ ...c, mayStartEffect: () => left-- > 0 }, w.L.entries() as never)).toMatchObject({
        waiting: 1,
        failed: 0,
      });
      expect(w.L.kinds().filter((k) => k.startsWith("revert_intent"))).toHaveLength(done);
      w.L.clock.advance(60_000);
    }
    expect(await w.sweep()).toMatchObject({ reverted: 1, failed: 0 });
    expect([w.role.boundary, w.role.tags.size]).toEqual([DEV_BOUNDARY, 0]);
  });

  const lateMarks = (w: Awaited<ReturnType<typeof world>>) =>
    w.L.entries().flatMap((e) => (e.kind === "revert_held" ? [(e.call as Obj).outcome ?? null] : []));
  /** What a person is told about the item's late undo: the mail's lead and the routed finding codes. */
  async function told(w: Awaited<ReturnType<typeof world>>) {
    const entries = w.L.entries() as never as DefendEntry[];
    const leads: (string | undefined)[] = [];
    for (const e of entries.filter((x) => x.kind === "revert_held")) {
      const input = await mailInputFor(e, entries, { act: () => Promise.resolve(null) });
      leads.push(pagerMail(input as never, {}).text.split("\n")[1]);
    }
    const { signals } = ledgerCodes(entries, null, w.L.clock.now(), ACCOUNT as never);
    return { leads, codes: signals.map((s) => s.code) };
  }

  it("still tries an overdue undo once when the first sweep back could not read the trail", async () => {
    const w = await world(ATTACH);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 10 * 60_000);
    w.setForeign("unknown");
    const r = await w.sweep();
    expect(r).toMatchObject({ waiting: 1, failed: 0 });
    expect(r.findings.map((f) => f.code)).toEqual(["DEFEND_REVERT_STUCK"]);
    expect(await told(w)).toEqual({ leads: [LATE_UNDO_WORDS.UndoUnread], codes: ["DEFEND_REVERT_STUCK"] });
    w.L.clock.advance(5 * 60_000);
    w.setForeign("none");
    expect(await w.sweep()).toMatchObject({ reverted: 1, failed: 0 });
    expect(w.role.attached).toEqual([]);
  });

  it("gives up on an overdue undo it still cannot read ten minutes later", async () => {
    const w = await world(ATTACH);
    w.setForeign("unknown");
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS);
    await w.sweep();
    w.L.clock.advance(UNREAD_RETRY_MS - 1_000);
    expect(await w.sweep()).toMatchObject({ failed: 0, findings: [] });
    w.L.clock.advance(1_000);
    expect(await w.sweep()).toMatchObject({ failed: 1 });
    expect([ends(w.L.kinds()), lateMarks(w)]).toEqual([["revert_failed:detach_role_policy"], ["UndoUnread"]]);
  });

  it.each([0, 1])(
    "waits for a session, and pages once, when an overdue undo gets none after %i of its inverses",
    async (had) => {
      const w = await world(BOUNDARY);
      w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
      const c = await w.ctx();
      let left = had;
      const session: typeof c.hands.session = (...a) =>
        left-- > 0 ? c.hands.session(...a) : Promise.reject(new Error("throttled"));
      for (let n = 0; n < 3; n++) {
        const r = await revertDue({ ...c, hands: { ...c.hands, session } }, w.L.entries() as never);
        expect(r).toMatchObject({ waiting: 1, failed: 0 });
        expect(r.findings).toHaveLength(n === 0 ? 1 : 0);
        w.L.clock.advance(60_000);
      }
      expect(lateMarks(w)).toEqual(["UndoDeferred"]);
      expect(await w.sweep()).toMatchObject({ reverted: 1, failed: 0 });
      expect([w.role.boundary, w.role.tags.size]).toEqual([DEV_BOUNDARY, 0]);
    },
  );

  it("gives an overdue inverse whose prior does not read ten minutes, then leaves it to a person", async () => {
    const w = await world(ATTACH);
    w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
    const c = await w.ctx();
    const prior = () => Promise.reject(new Error("throttled"));
    const sweep = () => revertDue({ ...c, hands: { ...c.hands, prior } }, w.L.entries() as never);
    expect(await sweep()).toMatchObject({ waiting: 1, failed: 0 });
    expect(lateMarks(w)).toEqual(["UndoUnread"]);
    w.L.clock.advance(UNREAD_RETRY_MS);
    expect(await sweep()).toMatchObject({ failed: 1 });
    expect(w.L.kinds().filter((k) => k.startsWith("revert_intent"))).toEqual([]);
  });

  it("reports a late undo that landed by how it ended, and a real hold as held", async () => {
    const end = async (w: Awaited<ReturnType<typeof world>>) =>
      defendActFacts({ entries: w.L.entries(), state: (await w.L.open()).state }, 0).acts[0]?.end;
    for (const late of ["UndoUnread", "UndoDeferred"]) {
      const w = await world(ATTACH);
      w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
      if (late === "UndoUnread") {
        w.setForeign("unknown");
        await w.sweep();
      } else await revertDue({ ...(await w.ctx()), mayStartEffect: () => false }, w.L.entries() as never);
      expect([lateMarks(w), await end(w)]).toEqual([[late], "live"]);
      w.setForeign("none");
      w.L.clock.advance(60_000);
      expect(await w.sweep()).toMatchObject({ reverted: 1 });
      expect(await end(w)).toBe("expired");
    }
    const w = await world(KEY);
    w.setForeign("some");
    w.L.clock.set(EXPIRY);
    expect(await w.sweep()).toMatchObject({ held: 1 });
    expect(await end(w)).toBe("held");
  });

  it.each(["none", "unknown"] as const)(
    "tells a person once that an undo is late while no sweep may start one (trail: %s), and never gives up",
    async (foreign) => {
      const w = await world(ATTACH);
      w.setForeign(foreign);
      const shut = async () => revertDue({ ...(await w.ctx()), mayStartEffect: () => false }, w.L.entries() as never);
      w.L.clock.set(EXPIRY + STUCK_AFTER_MS - 60_000);
      expect((await shut()).findings).toEqual([]);
      w.L.clock.set(EXPIRY + STUCK_AFTER_MS + 60_000);
      expect((await shut()).findings.map((f) => f.code)).toEqual(["DEFEND_REVERT_STUCK"]);
      for (let n = 0; n < 5; n++) {
        w.L.clock.advance(3_600_000);
        expect(await shut()).toMatchObject({ failed: 0, findings: [] });
      }
      expect(lateMarks(w)).toEqual(["UndoDeferred"]);
      expect((await told(w)).leads).toEqual([LATE_UNDO_WORDS.UndoDeferred]);
      // The window to read starts once a sweep can work, not when the wait did.
      w.setForeign("unknown");
      expect(await w.sweep()).toMatchObject({ failed: 0 });
      w.setForeign("none");
      expect(await w.sweep()).toMatchObject({ reverted: 1 });
    },
  );

  it("finishes a revert once started, without deciding again", async () => {
    const w = await world(BOUNDARY);
    w.L.clock.set(EXPIRY);
    // The gate shuts after the first inverse: the boundary is restored, the tag is still ours.
    let calls = 0;
    const c = await w.ctx();
    await revertDue({ ...c, mayStartEffect: () => calls++ < 1 }, w.L.entries() as never);
    expect([w.role.boundary, w.role.tags.size]).toEqual([DEV_BOUNDARY, 1]);
    // Now the boundary step reads as no effect, and the trail shows our own revert: a fresh decision would say held
    // or separable; a started revert just finishes.
    w.setForeign("unknown");
    expect(await w.sweep()).toMatchObject({ reverted: 1 });
    expect(w.role.tags.size).toBe(0);
    expect(ends(w.L.kinds())).toEqual(["reverted:untag_role"]);
  });

  it("reverts an act at once on a CloudTrail deviation, before its box ends, and Defend pauses", async () => {
    const w = await world(ATTACH);
    // Confirmation looks a key up once it has expired (12:15) and CloudTrail has delivered: still inside the box.
    const due = Math.max(ACT_START + CONFIRM_AFTER_MS, Date.parse("2026-10-19T12:15:00Z") + DELIVERY_MS);
    expect(due).toBeLessThan(EXPIRY);
    w.L.clock.set(due);
    const entries = w.L.entries() as never;
    const rctx = await w.ctx();
    const off = {
      eventName: "PutRolePolicy",
      eventSource: "iam.amazonaws.com",
      readOnly: "false",
      accessKeyId: null,
      cloudTrailEvent: JSON.stringify({ eventName: "PutRolePolicy", readOnly: false }),
    };
    const r = await confirm(
      {
        ledger: rctx.ledger,
        now: w.L.clock.now,
        iam_region: "us-east-1",
        lookup: () => Promise.resolve({ outcome: "read", events: [off] }),
        revert: (h) => revertNow(rctx, entries, h),
      },
      entries,
    );
    expect(r.deviation).toBe(1);
    expect(w.role.attached).toEqual([]);
    expect(ends(w.L.kinds())).toEqual(["reverted:detach_role_policy"]);
    expect((await w.L.open()).state).toMatchObject({ paused: { by: "deviation" } });
    expect((await w.L.open()).state.active.size).toBe(0);
  });

  // A contradicted follow firing undoes its own items, never the rest of the plan it rides on.
  it("reverts only the items it names when asked for some, and leaves every other item live", async () => {
    const w = await world(ATTACH);
    const h = String(w.L.accepted.act_hash);
    expect(await revertNow(await w.ctx(), w.L.entries() as never, h, { items: new Set([101]) })).toBe(true);
    expect(w.role.attached).toEqual([DENY_ALL]);
    expect(ends(w.L.kinds())).toEqual([]);
    expect(await revertNow(await w.ctx(), w.L.entries() as never, h, { items: new Set([0]) })).toBe(true);
    expect(w.role.attached).toEqual([]);
    expect(ends(w.L.kinds())).toEqual(["reverted:detach_role_policy"]);
  });
});

// The notice before a box ends (U-END): one `expiring` entry per act and end, never after the act is undone, and its
// mail is ENDING with the end and where to renew.
// A fence's deny policy comes off while its hold tag is still there: the writer refuses a principal without the tag.
describe.each(["role", "user"])("the undo order of a %s fence", (kind) => {
  async function fenced(refused: boolean) {
    const arn = kind === "role" ? ROLE_ARN : USER_ARN;
    const L = await actLedger(
      [
        step(0, `tag_${kind}`, { Key: "wardensec-fenced", Value: ACT12_MARK }, arn),
        step(1, `write_${kind}_fence`, {}, arn),
      ],
      () => ({
        prior: () => Promise.resolve(undefined),
        call: (_h, c) =>
          Promise.resolve({ outcome: refused && String(c.op).startsWith("write_") ? "FenceMismatch" : "ok" }),
        observe: () => Promise.resolve("effect"),
        inverse: (_h, f) => ({
          ...(f as unknown as CallDraft),
          op: String(f.op).startsWith("write_") ? `remove_${kind}_fence` : `untag_${kind}`,
        }),
        readBack: () => Promise.resolve(true),
      }),
      { inverse_rule: "remove_fence", session: SESSION },
    );
    const ctx: RevertContext = {
      ledger: await L.open(),
      hands: L.hands,
      now: L.clock.now,
      mayStartEffect: () => true,
      renewalPending: () => Promise.resolve(false),
      foreignWrites: () => Promise.resolve("none"),
    };
    await executeAccepted(ctx, L.accepted);
    return { L, ctx };
  }
  const undone = (kinds: string[]) => kinds.filter((k) => k.startsWith("revert_intent"));
  const order = [`revert_intent:remove_${kind}_fence`, `revert_intent:untag_${kind}`];

  it("removes the policy before the tag at the box's end", async () => {
    const { L, ctx } = await fenced(false);
    L.clock.set(EXPIRY);
    expect(await revertDue(ctx, L.entries() as never)).toMatchObject({ reverted: 1 });
    expect(undone(L.kinds())).toEqual(order);
  });

  it("removes the policy before the tag when a refused fence is compensated", async () => {
    const { L } = await fenced(true);
    expect(undone(L.kinds())).toEqual(order);
  });
});

describe("a standing firing whose rollback is refused", () => {
  it("stops after ten minutes with one `revert_failed`, and stays live for a person", async () => {
    const w = await world(ATTACH);
    const L = await actLedger(
      [...ATTACH, step(1, "tag_role", { Key: "wardensec-held", Value: ACT12_MARK })],
      () => ({
        prior: () => Promise.resolve(undefined),
        call: (_h, c) => Promise.resolve({ outcome: c.op === "attach_role_policy" ? "ok" : "AccessDenied" }),
        observe: () => Promise.resolve("effect"),
        inverse: (_h, f) => ({
          ...(f as unknown as CallDraft),
          op: f.op === "attach_role_policy" ? "detach_role_policy" : "untag_role",
        }),
        readBack: () => Promise.resolve(true),
      }),
      { inverse_rule: "detach_denyall", session: SESSION },
    );
    const fired = () =>
      L.entries().map((e) =>
        e.kind === "accepted" ? { ...e, kind: "standing_fired", firing: (e.request as Obj).body } : e,
      );
    const sweep = async () => {
      const ctx = { ...(await w.ctx()), ledger: await L.open(), hands: L.hands, now: L.clock.now };
      return reconcile({ ...ctx, allowFiring: () => Promise.resolve(true) }, fired() as never);
    };
    for (let n = 0; n < 30; n++) {
      await sweep();
      L.clock.advance(60_000);
    }
    const tries = L.kinds().filter((k) => k === "revert_intent:detach_role_policy").length;
    expect(tries).toBeGreaterThan(1);
    expect(tries).toBeLessThanOrEqual(12);
    expect(ends(L.kinds())).toEqual(["revert_failed:detach_role_policy"]);
    expect((await L.open()).state.active.size).toBe(1);
  });
});

describe("the ending notice", () => {
  const ending = (k: string[]) => k.filter((x) => x === "expiring");
  const due = async (w: Awaited<ReturnType<typeof world>>) => endingDue(await w.ctx(), w.L.entries() as never);

  it("is written once inside its notice, and pages ENDING with the end and where to renew", async () => {
    const w = await world(ATTACH);
    const lead = endingLeadMs(EXPIRY - ACT_START);
    expect(lead).toBe(ENDING_MIN_MS);
    w.L.clock.set(EXPIRY - lead - 60_000);
    expect(await due(w)).toBe(0);
    w.L.clock.set(EXPIRY - lead + 60_000);
    expect(await due(w)).toBe(1);
    expect(await due(w)).toBe(0);
    w.L.clock.set(EXPIRY - 60_000);
    expect(await due(w)).toBe(0);
    expect(ending(w.L.kinds())).toEqual(["expiring"]);
    const entries = w.L.entries();
    const entry = entries.find((e) => e.kind === "expiring") as Obj;
    expect(entry.expires_at).toBe(new Date(EXPIRY).toISOString().replace(/\.\d{3}Z$/, "Z"));
    const input = await mailInputFor(entry as never, entries as never, { act: () => Promise.resolve(null) });
    const m = pagerMail(input as never, {});
    expect(m.text.split("\n")[0]).toBe("ENDING");
    expect(m.text).toContain(`Ends by itself: ${isoSecondWords(String(entry.expires_at))}`);
    expect(m.text).toContain(`To renew, open action ${String(entry.act_hash).slice(0, 12)} in Defend in your console.`);
  });

  it("is written once per box, even when the items of one hash end at different times (a plan's steps)", async () => {
    const w = await world(ATTACH);
    w.L.clock.set(EXPIRY - ENDING_MIN_MS + 60_000);
    expect(await due(w)).toBe(1);
    // The same hash, a later item end in the same box: no second ENDING.
    const c = await w.ctx();
    const later = new Date(EXPIRY + 5 * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const active = new Map([...c.ledger.state.active].map(([k, a]) => [k, { ...a, expires_at: later }]));
    const ledger = new Proxy(c.ledger, {
      get(target, key) {
        if (key === "state") return { ...target.state, active };
        const v = Reflect.get(target, key, target);
        return typeof v === "function" ? v.bind(target) : v;
      },
    });
    w.L.clock.set(EXPIRY + 60_000);
    expect(await endingDue({ ...c, ledger }, w.L.entries() as never)).toBe(0);
    expect(ending(w.L.kinds())).toEqual(["expiring"]);
  });

  it("is not written once the box has ended and the act is reverted, nor after an early undo", async () => {
    const ended = await world(ATTACH);
    ended.L.clock.set(EXPIRY);
    expect(await ended.sweep()).toMatchObject({ reverted: 1 });
    expect(await due(ended)).toBe(0);
    const undone = await world(ATTACH);
    expect(await revertNow(await undone.ctx(), undone.L.entries() as never, String(undone.L.accepted.act_hash))).toBe(
      true,
    );
    undone.L.clock.set(EXPIRY - 60_000);
    expect(await due(undone)).toBe(0);
    expect(ending([...ended.L.kinds(), ...undone.L.kinds()])).toEqual([]);
  });

  it("measures the notice over the current box: after a renewal, from the renewal, not from when the act took effect", async () => {
    const w = await world(ATTACH);
    const renewedAt = EXPIRY - 30 * 60_000;
    const end = renewedAt + 4 * 3_600_000;
    const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    w.L.clock.set(renewedAt);
    const ledger = await w.L.open();
    expect(
      (await ledger.append({ kind: "renewed", act_hash: String(w.L.accepted.act_hash), expires_at: iso(end) })).ok,
    ).toBe(true);
    // The renewed box is 4 hours: an hour's notice (from acceptance it would be 4.5 hours, over an hour).
    w.L.clock.set(end - 61 * 60_000);
    expect(await due(w)).toBe(0);
    w.L.clock.set(end - 59 * 60_000);
    expect(await due(w)).toBe(1);
    expect((w.L.entries().find((e) => e.kind === "expiring") as Obj).expires_at).toBe(iso(end));
  });

  it("pages a plan's ending once for the plan, linking to the plan page", async () => {
    const plan_hash = "c".repeat(64);
    const plan_id = "01JC0000000000000000000002";
    const taken = { kind: "plan_accepted", act_hash: plan_hash, plan: { plan_id } };
    const expiring = { kind: "expiring", act_hash: plan_hash, expires_at: "2026-10-19T14:00:00Z" };
    const input = await mailInputFor(expiring as never, [taken, expiring] as never, {
      act: () => Promise.resolve(null),
    });
    expect(input).toEqual({ kind: "plan_ending", plan_hash, plan_id, box_end: "2026-10-19T14:00:00Z" });
    const m = pagerMail(input as never, {});
    expect(m.text).toContain(`To renew, open plan ${plan_hash.slice(0, 12)} in Defend in your console.`);
  });

  it("gives a long box a quarter of it as notice", () => {
    expect(endingLeadMs(4 * 3_600_000)).toBe(3_600_000);
    expect(endingLeadMs(30 * 60_000)).toBe(ENDING_MIN_MS);
  });
});
