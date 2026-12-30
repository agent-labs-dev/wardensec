import { describe, expect, it } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { runFenceWriter, type WriterIam } from "../../fence-writer/index.js";
import { FENCE_DOCUMENT, fencePolicyArn } from "../actions/fence.js";
import { ACT12_MARK } from "../judge/plan.js";
import { executeAccepted } from "../reconcile.js";
import { revertNow } from "../revert.js";
import { ACT_START, actLedger } from "../testing/__fixtures__/act-ledger.js";
import { confirm, type TrailEvent, UNCONFIRMED_AFTER_MS } from "../trail-confirm.js";
import { type Hand, routeHands } from "./common.js";
import { IAM_OPS, type IamApi, iamHand } from "./iam.js";
import {
  FENCE_OPS,
  fenceHand,
  fenceMismatch,
  fenceOutsideWrites,
  fenceTrailVerdict,
  type WriterAnswer,
  type WriterRequest,
} from "./iam-fence.js";

type Obj = { [k: string]: Json };
const ACCOUNT = "444455556666";
const ROLE_ID = "AROAEXAMPLE000000001";
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/app/orders-api`;
const POLICY = fencePolicyArn(ROLE_ARN, "abcdefgh");
const AT = "2026-10-19T12:00:00Z";
const SESSION: Obj = {
  role_arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`,
  session_name: `wd-a-${"0123456789abcdef".repeat(2)}`,
  source_identity: `wd-defend-${"0123456789abcdef".repeat(2)}`,
  access_key_id: "ASIAEXAMPLEEXAMPLE02",
  mode: "act",
  expires: "2026-10-19T12:15:00Z",
};
const FORWARD: Obj[] = [
  {
    i: 0,
    op: "tag_role",
    account: ACCOUNT,
    region: "global",
    resource_arn: ROLE_ARN,
    params: { Key: "wardensec-fenced", Value: ACT12_MARK },
  },
  {
    i: 1,
    op: "write_role_fence",
    account: ACCOUNT,
    region: "global",
    resource_arn: ROLE_ARN,
    params: { PolicyArn: POLICY },
  },
];

/** One account: the role's tags and attached policies, the writer over them, and a reader that may lie. */
function account() {
  const tags = new Map<string, string>();
  const attached = new Set<string>();
  const document = JSON.stringify(FENCE_DOCUMENT);
  const invokes: WriterRequest[] = [];
  let tamper: ((d: string) => string) | null = null;
  let lose = false;
  const iam = {
    getRole: () =>
      Promise.resolve({ permissionsBoundaryArn: null, tags: [...tags].map(([key, value]) => ({ key, value })) }),
    tagRole: (_n: string, t: readonly { key: string; value: string }[]) => {
      for (const x of t) tags.set(x.key, x.value);
      return Promise.resolve({});
    },
    untagRole: (_n: string, keys: readonly string[]) => {
      for (const k of keys) tags.delete(k);
      return Promise.resolve({});
    },
  } as unknown as IamApi;
  const writerIam: WriterIam = {
    getRole: () => Promise.resolve({ arn: ROLE_ARN, roleId: ROLE_ID }),
    getUser: () => Promise.reject(new Error("unused")),
    attachRolePolicy: (_n, p) => {
      attached.add(p);
      return Promise.resolve({ requestId: "attach-request" });
    },
    detachRolePolicy: (_n, p) => {
      attached.delete(p);
      return Promise.resolve({ requestId: "detach-request" });
    },
    listAttachedRolePolicies: () =>
      Promise.resolve({
        items: [...attached].map((policyArn) => ({ policyArn })),
        next: null,
      }),
    attachUserPolicy: () => Promise.reject(new Error("unused")),
    detachUserPolicy: () => Promise.reject(new Error("unused")),
    listAttachedUserPolicies: () => Promise.reject(new Error("unused")),
    getPolicy: () => Promise.resolve({ defaultVersionId: "v1" }),
    getPolicyVersion: () => Promise.resolve({ document }),
    // The writer reads the hold tag the IAM hand's tag_role set (bound to the signed target).
    listRoleTags: () => Promise.resolve({ items: [...tags].map(([key, value]) => ({ key, value })), next: null }),
    listUserTags: () => Promise.reject(new Error("unused")),
  };
  const mismatches: string[] = [];
  const make = (clock: { now: () => number; sleep: (ms: number) => Promise<void> }): Hand =>
    routeHands([
      [IAM_OPS, iamHand({ reader: iam, writer: () => iam, ...clock }) as unknown as Hand],
      [
        FENCE_OPS,
        fenceHand({
          install: "abcdefgh",
          reader: {
            ...writerIam,
            getPolicyVersion: () => Promise.resolve({ document: tamper === null ? document : tamper(document) }),
          },
          writer: () => ({
            invoke: async (req: WriterRequest): Promise<WriterAnswer> => {
              invokes.push(req);
              if (req.op === "remove") tags.set("wardensec-fence-removing", req.act12);
              if (lose) throw new Error("the invoke timed out before the writer ran");
              return (await runFenceWriter(
                { ...req, principal_id: ROLE_ID, write_until_ms: null },
                {
                  iam: writerIam,
                  account: ACCOUNT,
                  install: "abcdefgh",
                  protected: [],
                  now: clock.now,
                  sleep: clock.sleep,
                },
                req.op === "remove",
              )) as WriterAnswer;
            },
          }),
          mismatch: (h) => {
            mismatches.push(h);
            return Promise.resolve();
          },
          ...clock,
        }) as unknown as Hand,
      ],
    ]);
  return {
    tags,
    attached,
    invokes,
    mismatches,
    make,
    setTamper: (f: ((d: string) => string) | null) => {
      tamper = f;
    },
    setLose: (v: boolean) => {
      lose = v;
    },
  };
}

const ctxOf = async (L: Awaited<ReturnType<typeof actLedger>>) => ({
  ledger: await L.open(),
  hands: L.hands,
  now: L.clock.now,
  mayStartEffect: () => true,
});

describe("the fence hand", () => {
  it("tags, attaches the fixed policy, and records its ARN and principal after readback", async () => {
    const a = account();
    const L = await actLedger(FORWARD, a.make, { inverse_rule: "remove_fence", session: SESSION });
    await executeAccepted(await ctxOf(L), L.accepted);
    const act12 = L.act_hash.slice(0, 12);
    expect(a.tags.get("wardensec-fenced")).toBe(act12);
    expect(a.invokes).toEqual([{ op: "write", principal_arn: ROLE_ARN, act12, policy_arn: POLICY }]);
    expect(a.attached).toEqual(new Set([POLICY]));
    expect(L.kinds()).toEqual([
      "accepted",
      "intent:tag_role",
      "applied:tag_role",
      "intent:write_role_fence",
      "applied:write_role_fence",
      "read_back_ok:write_role_fence",
    ]);
    const applied = L.entries().find((e) => e.kind === "applied" && (e.call as Obj).op === "write_role_fence");
    expect(applied?.call).toMatchObject({
      resource_arn: ROLE_ARN,
      params: { PolicyArn: POLICY },
      aws_request_id: "attach-request",
    });
  });

  it("re-issues a call whose answer was lost with the same policy ARN", async () => {
    const a = account();
    const L = await actLedger(FORWARD, a.make, { inverse_rule: "remove_fence", session: SESSION });
    a.setLose(true);
    await executeAccepted(await ctxOf(L), L.accepted);
    a.setLose(false);
    L.clock.advance(5 * 60_000);
    const { reconcile } = await import("../reconcile.js");
    await reconcile(await ctxOf(L), L.entries() as never);
    expect(a.invokes.map((r) => r.policy_arn)).toEqual([POLICY, POLICY]);
    expect(a.attached).toEqual(new Set([POLICY]));
  });

  it("undoes the fence: the writer verifies removal before the hold tag comes off", async () => {
    const a = account();
    const L = await actLedger(FORWARD, a.make, { inverse_rule: "remove_fence", session: SESSION });
    await executeAccepted(await ctxOf(L), L.accepted);
    const ctx = await ctxOf(L);
    expect(
      await revertNow(
        { ...ctx, renewalPending: () => Promise.resolve(false), foreignWrites: () => Promise.resolve("none") },
        L.entries() as never,
        L.act_hash,
      ),
    ).toBe(true);
    expect(a.attached.size).toBe(0);
    expect(a.tags.has("wardensec-fenced")).toBe(false);
    expect(a.invokes.at(-1)).toMatchObject({ op: "remove", policy_arn: POLICY });
  });

  it("refuses params a compromised verifier might bind before any invoke", async () => {
    const a = account();
    const bad: readonly Obj[] = [
      { RevokeBefore: "@apply", DenySources: [] },
      { PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess" },
      { PolicyArn: POLICY, Document: "{}" },
    ];
    for (const params of bad) {
      const L = await actLedger([FORWARD[0] as Obj, { ...(FORWARD[1] as Obj), params }], a.make, {
        inverse_rule: "remove_fence",
        session: SESSION,
      });
      await executeAccepted(await ctxOf(L), L.accepted);
      expect(L.kinds()).toContain("step_failed:write_role_fence");
    }
    expect(a.invokes.filter((r) => r.op === "write")).toEqual([]);
    expect(a.attached.size).toBe(0);
  });

  it("reports a changed default policy version as a mismatch", async () => {
    const a = account();
    const L = await actLedger(FORWARD, a.make, { inverse_rule: "remove_fence", session: SESSION });
    a.setTamper((d) => d.replace("Deny", "Allow"));
    await executeAccepted(await ctxOf(L), L.accepted);
    expect(L.kinds()).toContain("read_back_failed:write_role_fence");
    expect(a.attached.has(POLICY)).toBe(true);
    expect(a.mismatches).toEqual([L.act_hash]);
    // The mismatch pauses Defend and raises the critical finding.
    const ledger = await L.open();
    const applied = L.entries().find((e) => e.kind === "applied" && (e.call as Obj).op === "write_role_fence") as Obj;
    expect(await fenceMismatch(ledger, L.act_hash, applied.call as Obj)).toEqual({
      code: "DEFEND_FENCE_MISMATCH",
      act_hash: L.act_hash,
    });
    expect(L.kinds().slice(-2)).toEqual(["deviation:write_role_fence", "paused"]);
    expect(ledger.state.paused).not.toBeNull();
  });
});

// ---- CloudTrail.

const WRITER_ISSUER = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-FenceWriter`;
function attach(policyArn: string, issuer = WRITER_ISSUER, extra: Obj = {}): TrailEvent {
  return {
    eventName: "AttachRolePolicy",
    eventSource: "iam.amazonaws.com",
    readOnly: "false",
    accessKeyId: "ASIAWRITERWRITER0001",
    cloudTrailEvent: JSON.stringify({
      userIdentity: { sessionContext: { sessionIssuer: { arn: issuer } } },
      requestParameters: { roleName: "orders-api", policyArn },
      requestID: "attach-request",
      eventTime: AT,
      ...extra,
    }),
  };
}

describe("fenceTrailVerdict", () => {
  const act_hash = "1c154ab822a1".padEnd(64, "0");
  const call = { ...(FORWARD[1] as Obj), aws_request_id: "attach-request" };

  it("confirms only the writer's own successful attachment of the exact policy and request", () => {
    expect(fenceTrailVerdict(act_hash, call, [attach(POLICY)])).toBe("confirmed");
    expect(fenceTrailVerdict(act_hash, call, [attach("OtherPolicy")])).toBe("missing");
    expect(fenceTrailVerdict(act_hash, call, [attach(POLICY, WRITER_ISSUER, { errorCode: "AccessDenied" })])).toBe(
      "missing",
    );
    expect(fenceTrailVerdict(act_hash, call, [attach(POLICY, WRITER_ISSUER, { requestID: "old-request" })])).toBe(
      "missing",
    );
    expect(fenceTrailVerdict(act_hash, call, [attach(POLICY)], Date.parse(AT) + 1000)).toBe("missing");
    expect(fenceTrailVerdict(act_hash, call, [attach(POLICY, WRITER_ISSUER.replace(ACCOUNT, "111122223333"))])).toBe(
      "missing",
    );
  });

  it("ignores another principal's attachment of the same policy, before or after the writer's own", () => {
    const own = attach(POLICY);
    const other = attach(POLICY, WRITER_ISSUER.replace("Wardensec-Defend-FenceWriter", "ops-admin"));
    expect(fenceTrailVerdict(act_hash, call, [other, own])).toBe("confirmed");
    expect(fenceTrailVerdict(act_hash, call, [own, other])).toBe("confirmed");
    expect(fenceTrailVerdict(act_hash, call, [other])).toBe("missing");
  });

  it("counts another principal's successful attach or detach of the same policy, and none of the writer's", () => {
    const other = WRITER_ISSUER.replace("FenceWriter", "Act");
    const detach = { ...attach(POLICY, other), eventName: "DetachRolePolicy" };
    const refused = attach(POLICY, other, { errorCode: "AccessDenied" });
    expect(fenceOutsideWrites(call, [attach(POLICY), attach(POLICY, other), detach, refused])).toBe(2);
    expect(fenceOutsideWrites(call, [attach(POLICY), attach("OtherPolicy", other)])).toBe(0);
    expect(fenceOutsideWrites(call, [attach(POLICY, other)], Date.parse(AT) + 1000)).toBe(0);
  });

  it("drives the sweep: the writer's write confirms a fence call, and another's attachment never undoes or pauses", async () => {
    const other = attach(POLICY, WRITER_ISSUER.replace("FenceWriter", "Act"));
    for (const [events, want] of [
      [[other, attach(POLICY)], "confirmed"],
      [[other], "unconfirmed"],
    ] as const) {
      const a = account();
      const L = await actLedger(FORWARD, a.make, { inverse_rule: "remove_fence", session: SESSION });
      await executeAccepted(await ctxOf(L), L.accepted);
      const evs = events;
      L.clock.set(Date.parse("2026-10-19T12:15:00Z") + UNCONFIRMED_AFTER_MS);
      const reverts: string[] = [];
      const fenceLookups: string[] = [];
      const r = await confirm(
        {
          ledger: await L.open(),
          now: L.clock.now,
          iam_region: "us-east-1",
          lookup: () => Promise.resolve({ outcome: "read", events: [] }),
          lookupFence: (q) => {
            fenceLookups.push(q.principal_arn);
            return Promise.resolve({ outcome: "read", events: evs.map((e) => ({ ...e })) });
          },
          revert: (h) => {
            reverts.push(h);
            return Promise.resolve();
          },
        },
        L.entries() as never,
      );
      expect(fenceLookups).toEqual([ROLE_ARN]);
      expect(r.fence_outside).toBe(1);
      expect(r).toMatchObject({ confirmed: want === "confirmed" ? 1 : 0, deviation: 0 });
      // The hold tag's own write is nowhere in this trail, so the fence call is told apart by its operation.
      const missing = L.entries().filter(
        (e) => e.kind === "unconfirmed" && (e.call as { op?: unknown } | undefined)?.op === "write_role_fence",
      );
      expect(missing).toHaveLength(want === "unconfirmed" ? 1 : 0);
      expect(new Set(r.findings.map((f) => f.code))).toEqual(new Set(["DEFEND_UNCONFIRMED"]));
      expect(reverts).toEqual([]);
      expect(L.kinds()).not.toContain("deviation");
      expect(L.kinds()).not.toContain("paused");
    }
    expect(ACT_START).toBe(Date.parse(AT));
  });
});
