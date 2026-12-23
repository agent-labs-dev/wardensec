import { describe, expect, it } from "vitest";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import {
  attachmentRecord,
  CLOCK_SKEW_SECONDS,
  closeWindow,
  DEPLOY_POLICY_NAMES,
  ECS_DEPLOY_POLICY_COUNT,
  FUSE_GRACE_SECONDS,
  FUSE_POLICY_NAMES,
  fuseDocumentText,
  GRANT_PROPAGATION_MS,
  hostingPolicyArns,
  IDLE_STALE_SECONDS,
  inProgress,
  judgeAndExtendHeldWindowFuse,
  LEASE_TTL_SECONDS,
  MAX_LIVE_LEASES,
  MAX_WINDOW_TAGS,
  markerKey,
  markerValue,
  openWindow,
  operationToken,
  permitsWindowWrite,
  renewIfDue,
  renewLease,
  staleWords,
  verifiedWindowCall,
  WINDOW_ACTIONS,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WINDOW_IDLE_KEY,
  type WindowLease,
  type WindowOpened,
  type WindowPort,
  windowPolicySets,
  windowStale,
} from "./deploy-window.js";
import { dispatchCloudFormation, type WindowGuard, windowContext } from "./window-context.js";
import { withWindowDispatch } from "./window-dispatch.js";

// The deploy window: Wardensec-Deploy holds its policies only while a lease is live or a marked stack is in
// progress (or could not be read), and every closer applies the same rule.

const HUB = { region: "eu-central-1", stack: "wardensec-hub", token: "wardensec-00000000000000a1" };
const DEFEND = {
  region: "ap-southeast-2",
  stack: "wardensec-defend-cluster-prod",
  token: "wardensec-00000000000000d1",
};
const targets = (lease: WindowLease) => lease.key.replace(":window:", ":window:targets:");
const s = (ms: number) => Math.floor(ms / 1000);

function leaseOf(o: WindowOpened): WindowLease {
  if (!o.ok) throw new Error(`${o.code}: ${o.detail}`);
  return o.lease;
}

describe("hosting-scoped callers", () => {
  it.each(["missing", "incomplete"])(
    "pages a sweep that detaches an orphan beside a settled marker (%s record)",
    async (shape) => {
      const w = new WindowWorld();
      w.tags.set(markerKey(HUB), markerValue(HUB));
      if (shape === "incomplete") w.tags.set("wardensec:window:targets:gate:00000000000000aa", "incomplete");
      w.attached.add(w.policyArns[0] as string);

      const report = await closeWindow(w.port(), null);
      expect(report).toMatchObject({ detached: true, unleasedAttachment: true });
      expect(w.attached.size).toBe(0);
      expect((await closeWindow(w.port(), null)).unleasedAttachment).toBeUndefined();
    },
  );

  it.each([
    { hosting: "ecs", legacy: false },
    { hosting: "eks", legacy: false },
    { hosting: "eks", legacy: true },
  ] as const)("requires a role hosting tag unless EKS is proven legacy: %j", (installation) => {
    const arns = new WindowWorld().policyArns;
    const read = () => hostingPolicyArns(arns, {}, installation);
    if (installation.legacy) expect(read()).toEqual(windowPolicySets(arns).eks);
    else expect(read).toThrow(/wardensec:hosting.*Wardensec-Deploy/);
  });

  it("reports a missing live attachment record on an ordinary sweep", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(targets(lease));
    expect(await closeWindow(w.port(), null)).toMatchObject({ unrecorded: 1, liveLeases: 1 });
    expect(w.open()).toBe(true);
  });

  it.each([false, true])(
    "settles an old hosting record only after its grants are absent (attached=%s)",
    async (attached) => {
      const w = new WindowWorld();
      w.tags.set("wardensec:hosting", "ecs");
      const lease = leaseOf(await openWindow(w.port(), "gate"));
      w.nowMs += (LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 1) * 1000;
      if (!attached) w.attached.clear();
      w.calls.length = 0;
      const port = { ...w.port(), policyScope: "eks" as const };
      for (let pass = 0; pass < 2; pass++) {
        const report = await closeWindow(port, null);
        expect(report.outsideScope === true).toBe(attached);
        expect(report.settledOtherHosting === true).toBe(!attached && pass === 0);
        expect(w.tags.has(lease.key)).toBe(attached);
        expect(w.tags.has(targets(lease))).toBe(attached);
      }
      expect(w.calls.filter((c) => /^(Attach|Detach)RolePolicy/.test(c))).toEqual([]);
    },
  );
});

describe("dispatch through a verified window", () => {
  it("repairs a late detach on denial and sends the same operation again", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    const policy = w.policyArns[0] as string;
    let attempts = 0;
    const out = await verifiedWindowCall(
      w.port(),
      lease,
      () => {
        expect(w.attached.size).toBe(7);
        if (++attempts === 1) {
          w.attached.delete(policy);
          throw new Error("denied");
        }
        return Promise.resolve("accepted");
      },
      (e) => e instanceof Error && e.message === "denied",
    );
    expect(out).toBe("accepted");
    expect(attempts).toBe(2);
  });

  it("stops at once, sending nothing, when the guard is reached again from its own check", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    const sent: string[] = [];
    let guard: WindowGuard | undefined;
    let checks = 0;
    const out = withWindowDispatch(
      w.port(),
      lease,
      () => {
        guard = windowContext.getStore();
        return dispatchCloudFormation(
          () => {
            sent.push("operation");
            return Promise.resolve("accepted");
          },
          () => false,
        );
      },
      async () => {
        if (++checks > 50) throw new Error("the guard re-entered itself without end");
        await guard?.(
          () => {
            sent.push("check");
            return Promise.resolve("read");
          },
          () => false,
          true,
        );
      },
    );
    await expect(out).rejects.toThrow(/own check called back into its guard before anything was sent/);
    expect(checks).toBe(1);
    expect(sent).toEqual([]);
    expect(lease.verificationFailure).toContain("marker was retained");
    expect(w.tags.has(markerKey(HUB))).toBe(true);
  });

  it("admits the applier's nesting: a CloudFormation read from an explicit guarded call's own authorization", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    const reads: string[] = [];
    const out = await withWindowDispatch(w.port(), lease, () =>
      verifiedWindowCall(
        w.port(),
        lease,
        () => Promise.resolve("executed"),
        () => false,
        true,
        async () => {
          reads.push(
            await dispatchCloudFormation(
              () => Promise.resolve("still approved"),
              () => false,
            ),
          );
        },
      ),
    );
    expect(out).toBe("executed");
    expect(reads.length).toBeGreaterThan(0);
    expect(new Set(reads)).toEqual(new Set(["still approved"]));
    expect(lease.verificationFailure).toBeUndefined();
  });

  it("still guards a CloudFormation call made by the operation the guard sends", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.calls.length = 0;
    const out = await withWindowDispatch(w.port(), lease, () =>
      dispatchCloudFormation(
        () =>
          dispatchCloudFormation(
            () => Promise.resolve("inner"),
            () => false,
          ),
        () => false,
      ),
    );
    expect(out).toBe("inner");
    // Each guarded call reads the role's tags first: the outer operation's and the one its send made.
    expect(w.calls.filter((c) => c.startsWith("ListRoleTags"))).toHaveLength(2);
    expect(lease.verificationFailure).toBeUndefined();
  });

  it("keeps the marker and stops after three definite denials", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    let attempts = 0;
    await expect(
      verifiedWindowCall(
        w.port(),
        lease,
        () => {
          attempts++;
          w.attached.delete(w.policyArns[0] as string);
          return Promise.reject(new Error("denied"));
        },
        () => true,
      ),
    ).rejects.toThrow("denied");
    expect(lease.verificationFailure).toContain("marker was retained");
    expect(attempts).toBe(3);
    expect(lease.verificationFailure).toBeTruthy();
    expect(w.tags.has(markerKey(HUB))).toBe(true);
  });
});

describe("the first window before its release bucket exists", () => {
  it("names a denied local journal operation before sending the IAM tag", async () => {
    const w = new WindowWorld();
    const out = await openWindow(
      {
        ...w.port(),
        recordWrite() {
          throw Object.assign(new Error("private filesystem path"), { code: "ERR_ACCESS_DENIED" });
        },
      },
      "admin",
    );
    expect(out).toMatchObject({
      ok: false,
      detail: expect.stringContaining("local journal for tag intent (ERR_ACCESS_DENIED)"),
    });
    expect(w.calls.some((call) => call.startsWith("TagRole"))).toBe(false);
  });

  it("records the policy send before each request and waits for two complete empty reads before release", async () => {
    const w = new WindowWorld();
    const log: string[] = [];
    const raw = w.port();
    const port = {
      ...raw,
      recordWrite(key: string, e: { state: string; action: string; target: string }) {
        log.push(`${key} ${e.state} ${e.action} ${e.target}`);
      },
      attachPolicy(arn: string) {
        expect(log.at(-1)).toContain(`intent attach ${arn}`);
        const lease = w.leases()[0] as string;
        expect(w.tags.get(lease)).toMatch(/:attach:intent$/);
        return raw.attachPolicy(arn);
      },
    };
    const lease = leaseOf(await openWindow(port, "admin", HUB));
    const before = w.nowMs;
    await closeWindow(port, lease, { settled: true });
    expect(w.nowMs - before).toBe(WINDOW_CLOSURE_SETTLEMENT_MS);
    expect(w.leases()).toEqual([]);
    expect(w.attached.size).toBe(0);
    expect(log.some((line) => line.includes("confirmed empty"))).toBe(true);
  });
});

describe("opening", () => {
  it("writes a lease, attaches every Wardensec-Deploy policy, reads them back immediately when ready", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    expect(lease.key).toMatch(/^wardensec:window:gate:[0-9a-f]{16}$/);
    expect(w.tags.get(lease.key)).toBe(String(s(lease.openedMs) + LEASE_TTL_SECONDS));
    expect(w.open()).toBe(true);
    expect(w.calls).toEqual([
      "ListRoleTags",
      `TagRole ${lease.key},${targets(lease)}`,
      `GetPolicyVersion ${FUSE_POLICY_NAMES.eks}`,
      `ListPolicyVersions ${FUSE_POLICY_NAMES.eks}`,
      `CreatePolicyVersion ${FUSE_POLICY_NAMES.eks}`,
      `ListPolicyVersions ${FUSE_POLICY_NAMES.eks}`,
      `GetPolicyVersion ${FUSE_POLICY_NAMES.eks}`,
      `GetPolicyVersion ${FUSE_POLICY_NAMES.eks}`,
      "ListRoleTags",
      "ListAttachedRolePolicies",
      "ListRoleTags",
      `AttachRolePolicy ${FUSE_POLICY_NAMES.eks}`,
      "ListAttachedRolePolicies",
      ...DEPLOY_POLICY_NAMES.flatMap((n) => [
        "ListRoleTags",
        "ListAttachedRolePolicies",
        `GetPolicyVersion ${FUSE_POLICY_NAMES.eks}`,
        `AttachRolePolicy ${n}`,
      ]),
      "ListAttachedRolePolicies",
    ]);
    // The read-back needs no settle; the only wait is IAM's propagation of the grants it just attached.
    expect(w.nowMs - lease.openedMs).toBe(GRANT_PROPAGATION_MS);
  });

  // The live defect: the grants read back attached, CloudFormation ran 3 s after the last one and was refused the
  // action only that grant allows. Nothing may run under a newly attached grant before it has propagated.
  it("returns only once IAM propagation has passed after the last newly attached grant, and never waits on held ones", async () => {
    const w = new WindowWorld();
    const base = w.port();
    const slept: number[] = [];
    let lastGrantMs = 0;
    const port: WindowPort = {
      ...base,
      async attachPolicy(arn, owner, prepare) {
        await base.attachPolicy(arn, owner, prepare);
        w.nowMs += 3_000;
        if (!arn.includes("-Fuse")) lastGrantMs = w.nowMs;
      },
      sleep(ms) {
        slept.push(ms);
        return base.sleep(ms);
      },
    };
    leaseOf(await openWindow(port, "gate"));
    expect(w.nowMs - lastGrantMs).toBe(GRANT_PROPAGATION_MS);
    expect(slept).toEqual([GRANT_PROPAGATION_MS]);
    // A second opener finds every grant attached: it attaches nothing and waits for nothing.
    slept.length = 0;
    const before = w.nowMs;
    leaseOf(await openWindow(port, "admin"));
    expect(slept).toEqual([]);
    expect(w.nowMs).toBe(before);
  });

  it("attaches and removes only the Fargate policy set for a role tagged by bootstrap", async () => {
    const w = new WindowWorld();
    w.tags.set("wardensec:hosting", "ecs");
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    const expected = hostingPolicyArns(w.policyArns, { "wardensec:hosting": "ecs" }, { hosting: "ecs" });
    expect(expected).toHaveLength(ECS_DEPLOY_POLICY_COUNT + 1);
    // Attached in open order: the fuse first, then the grants.
    expect([...w.attached]).toEqual([expected.at(-1) as string, ...expected.slice(0, -1)]);
    expect([...w.attached].some((arn) => w.policyArns.includes(arn))).toBe(false);
    await closeWindow(w.port(), lease);
    expect([...w.attached]).toEqual([]);
    expect(w.calls).not.toContain("DetachRolePolicy Wardensec-Deploy-6");
  });

  it("attaches Defend deploy documents only while wardensec:defend is defend on both hostings", async () => {
    for (const [hosting, defendSuffixes] of [
      ["eks", ["Wardensec-Deploy-Defend-1", "Wardensec-Deploy-Defend-2"]],
      ["ecs", ["Wardensec-Deploy-Ecs-Defend-1"]],
    ] as const) {
      const watchOnly = new WindowWorld();
      watchOnly.tags.set("wardensec:hosting", hosting);
      watchOnly.tags.set("wardensec:defend", "watch");
      const watchLease = leaseOf(await openWindow(watchOnly.port(), "gate"));
      expect(
        [...watchOnly.attached].some((a) => a.includes("Defend-")),
        hosting,
      ).toBe(false);
      await closeWindow(watchOnly.port(), watchLease);
      expect([...watchOnly.attached], hosting).toEqual([]);

      const withDefend = new WindowWorld();
      withDefend.tags.set("wardensec:hosting", hosting);
      withDefend.tags.set("wardensec:defend", "defend");
      const defendLease = leaseOf(await openWindow(withDefend.port(), "gate"));
      for (const name of defendSuffixes)
        expect(
          [...withDefend.attached].some((a) => a.endsWith(`/${name}`)),
          `${hosting} ${name}`,
        ).toBe(true);
      await closeWindow(withDefend.port(), defendLease);
      expect([...withDefend.attached], hosting).toEqual([]);
    }
    expect(() =>
      hostingPolicyArns(
        ["arn:aws:iam::111122223333:policy/Wardensec-Deploy-1"],
        { "wardensec:hosting": "eks", "wardensec:defend": "other" },
        { hosting: "eks" },
      ),
    ).toThrow();
  });

  it("writes a marker in the same TagRole as its lease, keyed by the hash of '<Region> <stack name>'", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "admin", HUB));
    const key = markerKey(HUB);
    expect(key).toMatch(/^wardensec:window:stack:[0-9a-f]{16}$/);
    expect(w.tags.get(key)).toBe("eu-central-1 wardensec-hub wardensec-00000000000000a1");
    expect(w.calls[1]).toBe(`TagRole ${[key, lease.key, targets(lease)].sort().join(",")}`);
    expect(() => markerValue({ region: "eu-central-1", stack: "a b", token: "t" })).toThrow();
    // a token CloudFormation would refuse, or one too long for the tag's value
    for (const token of ["", "-x", "a b", "a".repeat(101)])
      expect(() => markerValue({ ...HUB, token }), token).toThrow();
    expect(operationToken(w.port())).toMatch(/^wardensec-[0-9a-f]{16}$/);
  });

  it("re-attaches a policy a closer took away, at most twice, then refuses GATE_DEPLOY_NOT_SETTLED and lets go", async () => {
    const w = new WindowWorld();
    let droppedOnce = false;
    const grant0 = w.policyArns[0] as string;
    w.readBack = (a) => {
      if (!droppedOnce && a.has(grant0)) {
        droppedOnce = true;
        w.attached.delete(grant0);
        return [...w.attached];
      }
      return [...a];
    };
    leaseOf(await openWindow(w.port(), "gate"));
    expect(droppedOnce).toBe(true);
    expect(w.calls.filter((c) => c === `AttachRolePolicy ${DEPLOY_POLICY_NAMES[0]}`).length).toBe(2);

    const never = new WindowWorld();
    // one policy never reads back
    never.readBack = (a) => [...a].filter((x) => x !== never.policyArns[0]);
    const out = await openWindow(never.port(), "gate");
    expect(out).toMatchObject({ ok: false, code: "GATE_DEPLOY_NOT_SETTLED" });
    expect(never.calls.filter((c) => c === "ListAttachedRolePolicies").length).toBeGreaterThanOrEqual(3);
    // its own lease went with it, and nothing else held the window, so it detached every recorded policy, including the one omitted from the list
    expect(never.leases()).toEqual([]);
    expect(never.calls.filter((c) => c.startsWith("DetachRolePolicy"))).toHaveLength(DEPLOY_POLICY_NAMES.length + 1);
  });

  it("refuses GATE_DEPLOY_WINDOW_REFUSED when IAM refuses a window call, naming the code and never the message", async () => {
    const w = new WindowWorld();
    w.failing.set("AttachRolePolicy", "AccessDenied");
    const out = await openWindow(w.port(), "admin", HUB);
    expect(out).toEqual({
      ok: false,
      code: "GATE_DEPLOY_WINDOW_REFUSED",
      detail: "a deploy-window call on role/Wardensec-Deploy failed: AccessDenied",
    });
    expect(w.leases()).toEqual([]);
    expect(w.markers()).toEqual([]);
  });

  it("leaves no policy attached when a verified open fails beside a lease from a clock ahead of this one", async () => {
    const w = new WindowWorld();
    w.tags.set(
      `wardensec:window:gate:${"7".repeat(16)}`,
      String(s(w.nowMs) + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 600),
    );
    const port = w.port();
    let attaches = 0;
    const failingFirst: WindowPort = {
      ...port,
      attachPolicy: (arn) =>
        ++attaches === 1
          ? Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied", code: "AccessDenied" }))
          : port.attachPolicy(arn),
    };
    expect(await openWindow(failingFirst, "admin", HUB, true)).toMatchObject({ ok: false });
    expect(w.attached.size).toBe(0);
  });

  it("refuses GATE_DEPLOY_WINDOW_BUSY at ten live leases, and at thirty window tags in all", async () => {
    const w = new WindowWorld();
    for (let i = 0; i < MAX_LIVE_LEASES; i++) {
      w.tags.set(`wardensec:window:gate:${String(i).padStart(16, "0")}`, String(s(w.nowMs) + 600));
    }
    expect(await openWindow(w.port(), "gate")).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    w.tags.delete(`wardensec:window:gate:${"0".repeat(16)}`);
    leaseOf(await openWindow(w.port(), "gate"));

    const t = new WindowWorld();
    for (let i = 0; i < MAX_WINDOW_TAGS - 2; i++) {
      t.tags.set(markerKey({ region: "eu-central-1", stack: `wardensec-x${i}` }), `eu-central-1 wardensec-x${i}`);
    }
    // A lease and its record fit, a further marker does not
    expect(await openWindow(t.port(), "gate", HUB)).toMatchObject({ ok: false, code: "GATE_DEPLOY_WINDOW_BUSY" });
    leaseOf(await openWindow(t.port(), "gate"));
  });

  it("prunes expired leases first, and counts a lease dated further ahead than a TTL as no lease", async () => {
    const w = new WindowWorld();
    const old = `wardensec:window:retire:${"1".repeat(16)}`;
    const far = `wardensec:window:gate:${"2".repeat(16)}`;
    w.tags.set(old, String(s(w.nowMs) - 1));
    w.tags.set(far, String(s(w.nowMs) + 86_400));
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    expect(w.tags.has(old)).toBe(false);
    expect(w.tags.has(far)).toBe(true);
    // the far lease holds nothing: the opener's close detaches
    await closeWindow(w.port(), lease);
    expect(w.attached.size).toBe(0);
  });

  it("counts no lease dated a minute past one TTL and the skew ahead, so a closer detaches past it", async () => {
    const w = new WindowWorld();
    for (const a of w.policyArns) w.attached.add(a);
    w.tags.set(
      `wardensec:window:gate:${"6".repeat(16)}`,
      String(s(w.nowMs) + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 60),
    );
    expect(await closeWindow(w.port(), null)).toMatchObject({ liveLeases: 0, detached: true });
  });

  it("admits a lease another opener's clock dated a skew ahead", async () => {
    const w = new WindowWorld();
    const skewed = `wardensec:window:admin:${"3".repeat(16)}`;
    w.tags.set(skewed, String(s(w.nowMs) + LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS));
    const own = leaseOf(await openWindow(w.port(), "gate"));
    const report = await closeWindow(w.port(), own);
    expect(report.liveLeases).toBe(1);
    expect(w.open()).toBe(true);
  });

  it("lists exactly its calls as WINDOW_ACTIONS", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const lease = leaseOf(await openWindow(w.port(), "admin", HUB));
    await closeWindow(w.port(), lease, { settled: true });
    const made = new Set(w.calls.map((c) => c.split(" ")[0]));
    const listed = new Set(WINDOW_ACTIONS.map(([, a]) => a));
    expect([...made].filter((c) => !listed.has(c as never))).toEqual([]);
    expect([...listed].sort()).toEqual(
      [
        "AttachRolePolicy",
        "CreatePolicyVersion",
        "DeletePolicyVersion",
        "DescribeStackEvents",
        "DescribeStacks",
        "DetachRolePolicy",
        "GetPolicy",
        "GetPolicyVersion",
        "ListAttachedRolePolicies",
        "ListPolicyVersions",
        "ListRolePolicies",
        "ListRoleTags",
        "TagRole",
        "UntagRole",
      ].sort(),
    );
  });
});

describe("closing", () => {
  it("detaches when its own lease was the last thing holding the window, and removes its settled marker", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const lease = leaseOf(await openWindow(w.port(), "admin", HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const report = await closeWindow(w.port(), lease, { settled: true });
    expect(report).toMatchObject({ attached: false, detached: true, liveLeases: 0, inProgress: [] });
    expect(w.tags.size).toBe(0);
  });

  it("keeps the window open while another opener's lease is live (an opener in its settle wait)", async () => {
    const w = new WindowWorld();
    const a = leaseOf(await openWindow(w.port(), "gate"));
    const b = leaseOf(await openWindow(w.port(), "admin"));
    const report = await closeWindow(w.port(), a);
    expect(report).toMatchObject({ attached: true, detached: false, liveLeases: 1 });
    expect(w.open()).toBe(true);
    await closeWindow(w.port(), b);
    expect(w.attached.size).toBe(0);
  });

  it("restores when an opener wrote its lease after the closer read the leases, and the opener's read-back holds", async () => {
    const w = new WindowWorld();
    const first = leaseOf(await openWindow(w.port(), "gate"));
    // The second opener's lease lands between the closer's read and its detach.
    w.beforeDetach = () => {
      w.tags.set(`wardensec:window:admin:${"4".repeat(16)}`, String(s(w.nowMs) + LEASE_TTL_SECONDS));
      w.tags.set(
        `wardensec:window:targets:admin:${"4".repeat(16)}`,
        `arn:aws:iam::${w.account}:role/Wardensec-Deploy ${windowPolicySets(w.policyArns)
          .eks.map((a) => a.split("/")[1])
          .join(" ")}`,
      );
    };
    const report = await closeWindow(w.port(), first);
    expect(report).toMatchObject({ detached: true, restored: true, attached: true });
    expect(w.open()).toBe(true);
    // The other side of the race: a closer detached just after the opener attached; its read-back attaches again.
    const v = new WindowWorld();
    let raced = false;
    v.readBack = (a) => {
      if (raced) return [...a];
      raced = true;
      v.attached.clear();
      return [];
    };
    leaseOf(await openWindow(v.port(), "admin"));
    expect(v.open()).toBe(true);
  });

  it("holds an intervening Defend grant outside scope when the product changes during close", async () => {
    const w = new WindowWorld();
    w.tags.set("wardensec:hosting", "eks");
    w.tags.set("wardensec:defend", "defend");
    const first = leaseOf(await openWindow(w.port(), "gate"));
    const key = `wardensec:window:admin:${"4".repeat(16)}`;
    const recordKey = key.replace(":window:", ":window:targets:");
    w.beforeDetach = () => {
      w.tags.set("wardensec:defend", "watch");
      w.tags.set(key, String(s(w.nowMs) + LEASE_TTL_SECONDS));
      w.tags.set(recordKey, attachmentRecord(windowPolicySets(w.policyArns, true).eks));
    };
    expect(await closeWindow(w.port(), first)).toMatchObject({ outsideScope: true });
    expect(w.tags.has(targets(first))).toBe(true);
  });

  it("authorizes a held Defend attachment only while the current role tag admits it", async () => {
    const w = new WindowWorld();
    w.tags.set("wardensec:hosting", "eks");
    w.tags.set("wardensec:defend", "defend");
    const port = w.port();
    const lease = leaseOf(await openWindow(port, "admin"));
    const policy = lease.policies?.find((arn) => arn.includes("-Defend-"));
    if (policy === undefined) throw new Error("missing held Defend policy");
    expect(permitsWindowWrite(port, Object.fromEntries(w.tags), "attach", policy, lease.key)).toBe(true);
    w.tags.set("wardensec:defend", "watch");
    expect(permitsWindowWrite(port, Object.fromEntries(w.tags), "attach", policy, lease.key)).toBe(false);
  });

  it("never removes a marker while a lease is live: an opener between its marker write and its call", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    leaseOf(await openWindow(w.port(), "gate", HUB));
    const report = await closeWindow(w.port(), null);
    expect(report.liveLeases).toBe(1);
    expect(w.markers()).toEqual([markerKey(HUB)]);
    expect(w.open()).toBe(true);
  });

  it("holds the window for a marked stack in progress in a third Region, through a bell ring, and closes at the first after", async () => {
    const w = new WindowWorld();
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_COMPLETE");
    const lease = leaseOf(await openWindow(w.port(), "gate", DEFEND));
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_IN_PROGRESS");
    // the apply ends its lease once the stack moves; its marker holds the window
    await closeWindow(w.port(), lease);
    w.nowMs += 15 * 60_000;
    const ring = await closeWindow(w.port(), null);
    expect(ring).toMatchObject({ attached: true, inProgress: [DEFEND], unread: [] });
    expect(w.calls).toContain(`DescribeStacks ${DEFEND.region} ${DEFEND.stack}`);
    w.stack(DEFEND.region, DEFEND.stack, "UPDATE_COMPLETE");
    w.nowMs += 15 * 60_000;
    expect(await closeWindow(w.port(), null)).toMatchObject({ attached: false, detached: true });
    expect(w.tags.size).toBe(0);
  });

  it("keeps the window and the marker for a marked stack it could not read, refused or throttled", async () => {
    for (const state of ["refused", "throttled"] as const) {
      const w = new WindowWorld();
      w.stack(HUB.region, HUB.stack, state);
      const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
      const report = await closeWindow(w.port(), lease);
      expect(report).toMatchObject({ attached: true, detached: false, unread: [HUB] });
      expect(w.markers()).toEqual([markerKey(HUB)]);
    }
  });

  it("keeps the window open for a marker whose value names no stack or does not hash to its key", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + FUSE_GRACE_SECONDS));
    for (const a of windowPolicySets(w.policyArns).eks) w.attached.add(a);
    // the key of wardensec-hub, the value of another stack: never read as either
    w.tags.set(markerKey(HUB), "eu-central-1 wardensec-edge");
    const report = await closeWindow(w.port(), null);
    expect(report).toMatchObject({ unnamed: 1, attached: true, detached: false });
    expect(w.calls.filter((c) => c.startsWith("DescribeStacks"))).toEqual([]);
    expect(staleWords(report)).toBe("The deploy window stays open: 1 marker naming no stack.");
  });

  it("does not hold for a CREATE change set's new stack waiting in REVIEW_IN_PROGRESS", async () => {
    expect(inProgress("REVIEW_IN_PROGRESS")).toBe(false);
    expect(inProgress("UPDATE_ROLLBACK_IN_PROGRESS")).toBe(true);
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "REVIEW_IN_PROGRESS");
    w.tags.set(markerKey(HUB), markerValue(HUB));
    w.attached.add(w.policyArns[0] as string);
    expect(await closeWindow(w.port(), null)).toMatchObject({ detached: true, attached: false });
    expect(w.markers()).toEqual([]);
  });

  it("removes the marker of a stack that no longer exists", async () => {
    const w = new WindowWorld();
    w.tags.set(markerKey(HUB), markerValue(HUB));
    for (const a of w.policyArns) w.attached.add(a);
    expect(await closeWindow(w.port(), null)).toMatchObject({ detached: true });
    expect(w.tags.size).toBe(0);
  });

  it("does not stay open for a stack operator's update once Warden's own leases and markers are gone", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const lease = leaseOf(await openWindow(w.port(), "admin", HUB));
    // someone else's update of another wardensec- stack runs inside the window; it carries no marker
    w.stack("eu-central-1", "wardensec-edge", "UPDATE_IN_PROGRESS");
    const report = await closeWindow(w.port(), lease, { settled: true });
    expect(report).toMatchObject({ detached: true, attached: false, inProgress: [] });
  });

  it("stays open for two overlapping operations until the last lease is gone and nothing is in progress", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    w.stack("us-east-1", "wardensec-hub-global", "UPDATE_COMPLETE");
    const a = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const b = leaseOf(
      await openWindow(w.port(), "retire", { region: "us-east-1", stack: "wardensec-hub-global", token: "t-1" }),
    );
    w.stack("us-east-1", "wardensec-hub-global", "DELETE_IN_PROGRESS");
    expect((await closeWindow(w.port(), a)).attached).toBe(true);
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    // the retire still holds its lease through its delete wait
    expect((await closeWindow(w.port(), null)).attached).toBe(true);
    w.stack("us-east-1", "wardensec-hub-global", null);
    expect((await closeWindow(w.port(), b, { settled: true })).attached).toBe(false);
    expect(w.tags.size).toBe(0);
  });

  it("lets a crashed opener's lease expire, and the next ring closes the window", async () => {
    const w = new WindowWorld();
    leaseOf(await openWindow(w.port(), "gate"));
    expect((await closeWindow(w.port(), null)).attached).toBe(true);
    w.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
    expect(await closeWindow(w.port(), null)).toMatchObject({ detached: true, attached: false });
  });

  it("holds for its own operation only: another operation on the marked stack after it settled lets the window go", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    await closeWindow(w.port(), lease);
    // its own update, a rollback of it included, holds through the ring
    w.stack(HUB.region, HUB.stack, "UPDATE_ROLLBACK_IN_PROGRESS");
    expect(await closeWindow(w.port(), null)).toMatchObject({ attached: true, inProgress: [HUB] });
    expect(w.calls).toContain(`DescribeStackEvents ${HUB.region} ${HUB.stack}`);
    // it settled; before the next ring a stack operator starts an update of their own, with or without a token
    for (const theirs of ["Console-UpdateStack-7f59c3cf-00d2-40c7-b2ff-e75db0987002", null]) {
      const v = new WindowWorld();
      v.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
      const own = leaseOf(await openWindow(v.port(), "gate", HUB));
      v.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
      await closeWindow(v.port(), own);
      v.op(HUB.region, HUB.stack, theirs);
      const ring = await closeWindow(v.port(), null);
      expect(ring, String(theirs)).toMatchObject({ detached: true, attached: false, inProgress: [] });
      expect(v.markers()).toEqual([]);
    }
  });

  it("keeps the window for a marked stack in progress whose events it could not read", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    w.op(HUB.region, HUB.stack, "throttled");
    expect(await closeWindow(w.port(), lease)).toMatchObject({ attached: true, unread: [HUB] });
    expect(w.markers()).toEqual([markerKey(HUB)]);
  });

  it("holds for any operation on its stack while its marker names no token, as one written before the binding", async () => {
    const w = new WindowWorld();
    for (const a of w.policyArns) w.attached.add(a);
    w.tags.set(markerKey(HUB), `${HUB.region} ${HUB.stack}`);
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    w.op(HUB.region, HUB.stack, "anyone");
    expect(await closeWindow(w.port(), null)).toMatchObject({
      attached: true,
      inProgress: [{ ...HUB, token: null }],
    });
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    expect(await closeWindow(w.port(), null)).toMatchObject({ detached: true });
    expect(w.markers()).toEqual([]);
  });

  it("drops its own marker when its call was refused", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "admin", HUB));
    lease.markerRefused = true;
    await closeWindow(w.port(), lease);
    expect(w.attached.size).toBe(0);
    expect(w.markers()).toEqual([]);
    expect(lease.marker).toBeNull();
  });
});

describe("renewing", () => {
  it("renews a waiting opener's lease every five minutes, and writes a marker in the same call", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "admin"));
    const first = lease.expires;
    w.nowMs += 4 * 60_000;
    await renewIfDue(w.port(), lease);
    expect(lease.expires).toBe(first);
    w.nowMs += 60_000;
    await renewIfDue(w.port(), lease);
    expect(lease.expires).toBe(s(w.nowMs) + LEASE_TTL_SECONDS);
    await renewLease(w.port(), lease, HUB);
    expect(w.calls.at(-1)).toBe(`TagRole ${[lease.key, markerKey(HUB)].sort().join(",")}`);
    expect(lease.marker).toEqual(HUB);
  });
});

describe("the idle record and the stale count", () => {
  it("is written by the first closer that finds the window attached with no live lease, and kept by the next", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const first = await closeWindow(w.port(), lease);
    expect(w.tags.get(WINDOW_IDLE_KEY)).toBe(String(s(w.nowMs)));
    expect(first.idleSince).toBe(s(w.nowMs));
    // a window that just went idle never counts
    expect(windowStale(first, w.nowMs)).toBe(false);
    const since = s(w.nowMs);
    w.nowMs += 30 * 60_000;
    const later = await closeWindow(w.port(), null);
    expect(later.idleSince).toBe(since);
    expect(windowStale(later, w.nowMs)).toBe(false);
    w.nowMs += (IDLE_STALE_SECONDS - 30 * 60 + 1) * 1000;
    const stale = await closeWindow(w.port(), null);
    expect(windowStale(stale, w.nowMs)).toBe(true);
    expect(staleWords(stale)).toBe("The deploy window stays open: still in progress: wardensec-hub in eu-central-1.");
    // and it counts on every ring until it closes
    w.nowMs += 15 * 60_000;
    expect(windowStale(await closeWindow(w.port(), null), w.nowMs)).toBe(true);
    w.stack(HUB.region, HUB.stack, "UPDATE_COMPLETE");
    const closed = await closeWindow(w.port(), null);
    expect(closed).toMatchObject({ detached: true, idleSince: null });
    expect(windowStale(closed, w.nowMs)).toBe(false);
    expect(w.tags.has(WINDOW_IDLE_KEY)).toBe(false);
  });

  it("is kept through a live lease, at the opener and at a closer, and goes only once the policies are off", async () => {
    const w = new WindowWorld();
    const since = s(w.nowMs) - 7200;
    w.tags.set(WINDOW_IDLE_KEY, String(since));
    for (const a of w.policyArns) w.attached.add(a);
    w.tags.set(markerKey(HUB), markerValue(HUB));
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    w.tags.set(`wardensec:window:gate:${"5".repeat(16)}`, String(s(w.nowMs) + 600));
    const report = await closeWindow(w.port(), null);
    expect(report.idleSince).toBe(since);
    expect(windowStale(report, w.nowMs)).toBe(true);
    expect(w.tags.get(WINDOW_IDLE_KEY)).toBe(String(since));
    leaseOf(await openWindow(w.port(), "admin"));
    expect(w.tags.get(WINDOW_IDLE_KEY)).toBe(String(since));
    // policies someone else took off: the window is closed, and the record measures nothing
    w.attached.clear();
    w.tags.delete(`wardensec:window:gate:${"5".repeat(16)}`);
    for (const k of w.leases()) w.tags.delete(k);
    expect(await closeWindow(w.port(), null)).toMatchObject({ attached: false, idleSince: null });
    expect(w.tags.has(WINDOW_IDLE_KEY)).toBe(false);
  });

  it("counts a window held by an unread marker past an hour while a plan opens and closes every 15 minutes", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.stack(HUB.region, HUB.stack, "refused");
    await closeWindow(w.port(), lease);
    const since = s(w.nowMs);
    let stale = false;
    for (let ring = 0; ring < 5; ring++) {
      w.nowMs += 15 * 60_000;
      // a plan's change set in its own lease, then the bell's ring
      const plan = leaseOf(await openWindow(w.port(), "gate"));
      await closeWindow(w.port(), plan);
      const report = await closeWindow(w.port(), null);
      expect(report).toMatchObject({ attached: true, unread: [HUB], idleSince: since });
      stale = windowStale(report, w.nowMs);
    }
    expect(stale).toBe(true);
    expect(w.tags.get(WINDOW_IDLE_KEY)).toBe(String(since));
  });

  it("counts at once a grant on role/Wardensec-Deploy the window never gives, inline or attached, detaches window grants, and retains the fuse", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    const fuse = `arn:aws:iam::${w.account}:policy/${FUSE_POLICY_NAMES.eks}`;
    w.inline.add("Anything");
    const other = `arn:aws:iam::${w.account}:policy/Wardensec-Other`;
    w.attached.add(other);
    const report = await closeWindow(w.port(), lease);
    expect(report).toMatchObject({ detached: false, attached: true, detachFailed: true, foreign: 2 });
    expect(w.attached).toEqual(new Set([other, fuse]));
    expect(windowStale(report, w.nowMs)).toBe(true);
    expect(staleWords(report)).toBe(
      "role/Wardensec-Deploy holds 2 grants the deploy window never gives: an inline policy, or a policy other than Wardensec-Deploy-1..6.",
    );
    expect(w.calls).toContain("ListRolePolicies");
    // the window's own policies alone are no foreign grant
    const clean = new WindowWorld();
    const own = leaseOf(await openWindow(clean.port(), "gate"));
    expect(await closeWindow(clean.port(), own)).toMatchObject({ detached: true, foreign: 0 });
  });

  it("measures a detach that keeps failing, and says so when no stack is in progress", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.failing.set("DetachRolePolicy", "AccessDenied");
    const first = await closeWindow(w.port(), lease);
    expect(first).toMatchObject({ detachFailed: true, attached: true });
    w.nowMs += (IDLE_STALE_SECONDS + 1) * 1000;
    const later = await closeWindow(w.port(), null);
    expect(windowStale(later, w.nowMs)).toBe(true);
    expect(staleWords(later)).toBe(
      "The deploy window stays open with no stack in progress: the detach from role/Wardensec-Deploy is failing.",
    );
  });
});

it("reports legacy inline grants and propagates either unread policy inventory", async () => {
  const w = new WindowWorld();
  w.inline.add("unexpected");
  expect((await judgeAndExtendHeldWindowFuse(w.port())).report.foreign).toBe(1);
  for (const read of ["attachedPolicies", "inlinePolicies"]) {
    const error = new Error("AccessDenied");
    await expect(
      judgeAndExtendHeldWindowFuse({
        ...w.port(),
        [read]: () => Promise.reject(error),
      }),
    ).rejects.toBe(error);
  }
});
