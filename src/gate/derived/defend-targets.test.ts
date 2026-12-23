import { describe, expect, it, onTestFinished, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { DeploymentIntent } from "../../install/deployment-intent.js";
import { deploymentIntentSetSha256, deploymentIntentSha256 } from "../../install/deployment-intent.js";
import { planMembers } from "../../setup/stackset.js";
import { EvidenceEstate } from "../__fixtures__/evidence-estate.js";
import { foldWith, type Signed } from "../__fixtures__/fold.js";
import { MemoryGateStore } from "../__fixtures__/gate-store.js";
import { type Deriver, effectiveState } from "../effective.js";
import { journalKey } from "../lease.js";
import {
  type MemberDefendRead,
  observeMemberInstance,
  type ReconcileDeps,
  type ReconcileJournal,
  reconcile,
} from "../reconcile.js";
import { readVerifiedDeployment } from "../verified-outcome.js";
import { type DefendInstance, defendInstances, defendTargets } from "./defend-targets.js";

// Defend's member StackSet targets are the Defend scope the keepers signed intersected with the effective
// scope.accounts, so widening watch scope never widens Defend; leaving the targets turns an instance off, never removes
// it; and the scheduled reconcile re-applies the targets when a time-boxed scope lapses.

const HUB = "111111111111";
const A = "222222222222";
const B = "333333333333";
const C = "444444444444";
const T0 = Date.parse("2027-04-04T00:00:00Z");
const DAY = 86_400_000;
const R1 = "c".repeat(64);

const all = { mode: "all", accounts: [] };
const only = (...accounts: string[]) => ({ mode: "only", accounts });
const except = (...accounts: string[]) => ({ mode: "except", accounts });

/** A fold with Defend on over this signed scope (the kernel's one Defend reading), or off after being on. */
function withDefend(signed: Signed[], defendScope: string[] | "off", over: Partial<FoldState> = {}): FoldState {
  const defend =
    defendScope === "off"
      ? { on: null, off_by: "f".repeat(64), pending: [] }
      : { on: { signed_scope: { accounts: defendScope, clusters: [] } }, off_by: null, pending: [] };
  return foldWith(signed, { defend, ...over } as never);
}

describe("Defend's member targets", () => {
  it("are the signed Defend scope within the effective watch scope", () => {
    expect(defendTargets([A, B], all)).toEqual([A, B]);
    expect(defendTargets([B, A], only(A, C))).toEqual([A]);
    expect(defendTargets([A, B], except(B))).toEqual([A]);
    expect(defendTargets(null, all)).toEqual([]);
  });

  it("never widen when watch scope widens: an account Defend was not signed for stays out", () => {
    const narrow = defendTargets([A], only(A));
    const wide = defendTargets([A], only(A, B, C));
    expect(wide).toEqual(narrow);
    expect(defendTargets([A], all)).toEqual([A]);
  });

  it("include no account when the watch scope cannot be read", () => {
    expect(defendTargets([A], { mode: "some" })).toEqual([]);
    expect(defendTargets([A], undefined)).toEqual([]);
  });

  it("turn an account that leaves them off, and never remove an instance", () => {
    expect(defendInstances([A], [A, B])).toEqual([
      { account: A, enabled: "yes" },
      { account: B, enabled: "no" },
    ]);
    expect(defendInstances([], [B, A])).toEqual([
      { account: A, enabled: "no" },
      { account: B, enabled: "no" },
    ]);
    expect(defendInstances([C], [])).toEqual([{ account: C, enabled: "yes" }]);
  });
});

describe("Defend's targets in the effective state", () => {
  it("are null while Defend has never been on, empty once it is off", () => {
    expect(effectiveState(foldWith(), T0).defend_targets).toBeNull();
    expect(effectiveState(withDefend([], "off"), T0).defend_targets).toEqual([]);
  });

  it("intersect the signed scope with the scope.accounts row in effect", () => {
    const fold = withDefend([{ key: "scope.accounts", value: only(A, C), by: null }], [A, B]);
    expect(effectiveState(fold, T0).defend_targets).toEqual([A]);
  });
});

describe("Defend's targets, rendered as the member-defend StackSet's instances", () => {
  const ESTATE = {
    hubAccountId: HUB,
    globalRegion: "us-east-1",
    regions: ["us-east-1", "eu-central-1"],
    accounts: [HUB, A, B, C],
    organisation: true,
    watchParameters: {
      InstallId: "abcdefgh",
      HubAccountId: HUB,
      HubRegion: "eu-central-1",
      HubClusterName: "prod",
      TrailLogGroupName: "aws-cloudtrail-logs",
      StateBucketName: `wardensec-state-${HUB}-abcdefgh`,
      VpceIds: ["vpce-0123456789abcdef0"],
      NatEgressCidrs: ["198.51.100.1/32"],
      GlobalRegion: "us-east-1",
    },
    defendParameters: {
      GlobalRegion: "us-east-1",
      HubAccountId: HUB,
      HubRegion: "eu-central-1",
      DefendEip: "203.0.113.7",
      DefendStsVpce: "vpce-0123456789abcdef2",
      DefendS3Vpce: "vpce-00000000000000003",
      ReleaseBucket: "wardensec-releases-abcdefgh",
      Release: "v1.0.0",
      FenceWriterCodeSha256: `${"A".repeat(43)}=`,
      SigningProfileVersionArn:
        "arn:aws:signer:eu-central-1:111111111111:/signing-profiles/wardensec_profile_0/AbCdEf0123",
      SignedCodeBucket: "wardensec-signed-111111111111-abcdefgh",
      FenceWriterSignedKey: `member-code/${"ab".repeat(32)}`,
      FenceWriterSignedVersion: "writer-version",
      EstateEgressCidrs: ["198.51.100.1/32"],
    },
    defendAccountsDeployed: [] as string[],
  };
  const instances = (signed: string[], watch: object, deployed: string[] = []) => {
    const p = planMembers(
      { ...ESTATE, defendAccountsDeployed: deployed },
      { effective: true, accounts: [...defendTargets(signed, watch as never)] },
    );
    if (!p.ok || p.plan.kind !== "stacksets") throw new Error("expected StackSets");
    return p.plan.defend?.instances.map((i) => [i.account, i.overrides[0]?.ParameterValue]) ?? [];
  };

  it("watch all: every signed account on", () => {
    expect(instances([A, B], all)).toEqual([
      [A, "yes"],
      [B, "yes"],
    ]);
  });

  it("watch only: a signed account outside watch scope gets no instance", () => {
    expect(instances([A, B], only(A))).toEqual([[A, "yes"]]);
  });

  it("watch except: an excluded account is off, and keeps its instance", () => {
    expect(instances([A, B], except(B), [A, B])).toEqual([
      [A, "yes"],
      [B, "no"],
    ]);
  });

  it("watch widened past Defend's scope: the same instances as before", () => {
    expect(instances([A], only(A, B, C))).toEqual(instances([A], only(A)));
  });
});

// A reconcile with no stack to drive: only Defend's member targets move.
const QUIET: Deriver = {
  rows: ["scope.accounts", "scope.regions", "scope.clusters", "sensors.flowlogs"],
  derive: () => [],
};

function bell(fold: () => FoldState, live: Map<string, string> | null, over: Partial<ReconcileDeps> = {}) {
  let t = T0;
  const store = new MemoryGateStore(() => t);
  const updates: DefendInstance[][] = [];
  const deps: ReconcileDeps = {
    store,
    now: () => t,
    fold: async () => fold(),
    homeRegion: "eu-central-1",
    stacks: [],
    live: async () => null,
    plan: () => Promise.reject(new Error("no stack to plan")),
    apply: () => Promise.reject(new Error("no stack to apply")),
    derivers: [QUIET],
    memberDefend: {
      live: async () => (live === null ? null : new Map(live)),
      update: (xs) => {
        updates.push([...xs]);
        for (const x of xs) live?.set(x.account, x.enabled);
        return Promise.resolve(true);
      },
    },
    ...over,
  };
  return {
    deps,
    updates,
    journal: (k: number) => store.json(journalKey(k)) as ReconcileJournal,
    at: (ms: number) => (t = ms),
  };
}

describe("the bell drives Defend's member targets", () => {
  it.each(["OUTDATED", "INOPERABLE"] as const)("isolates a %s account during a signed scope change", async (status) => {
    for (const include of [true, false]) {
      const scope = include ? only(A, B) : only(A);
      const b = bell(() => withDefend([{ key: "scope.accounts", value: scope, by: R1 }], [A, B]), new Map());
      const port = b.deps.memberDefend;
      if (!port) throw new Error("missing member reader");
      const members = new Map<string, MemberDefendRead>();
      expect(observeMemberInstance(members, B, "eu-central-1", status, "yes")).toBe(true);
      expect(observeMemberInstance(members, B, "us-east-1", "CURRENT", "yes")).toBe(true);
      expect(observeMemberInstance(members, A, "eu-central-1", "CURRENT", "no")).toBe(true);
      expect(observeMemberInstance(members, C, "eu-central-1", "CURRENT", "yes")).toBe(true);
      const deps = {
        ...b.deps,
        memberDefend: { ...port, live: () => Promise.resolve(members), fenceReady: () => true },
      };
      await reconcile(deps);
      expect(b.updates).toEqual([
        [
          { account: A, enabled: "yes" },
          { account: C, enabled: "no" },
        ],
      ]);
      const j = b.journal(1);
      expect(j.member_fences).toContainEqual({ account: B, policy: "administrator_required" });
      expect(j.refusals).toContainEqual(expect.objectContaining({ detail: expect.stringContaining(status) }));
      expect(j.plans).toContainEqual({ stack: "member-defend", plan_sha256: null, executed: true, refusals: [] });
      expect(j.records).not.toContainEqual({ record_sha256: R1, outcome: "applied" });
      members.set(A, "yes");
      members.set(C, "no");
      members.set(B, include ? "no" : "yes");
      await reconcile(deps);
      expect(b.updates.at(-1)).toContainEqual({ account: B, enabled: include ? "yes" : "no" });
    }
  });
  it.each(["RUNNING", "PENDING", null])("holds member updates on an unsettled status (%s)", async (status) => {
    const b = bell(() => withDefend([{ key: "scope.accounts", value: only(A), by: R1 }], [A]), new Map());
    const port = b.deps.memberDefend;
    if (!port) throw new Error("missing member reader");
    const members = new Map<string, MemberDefendRead>([[A, "no"]]);
    const ready = observeMemberInstance(members, B, "us-east-1", status, "yes");
    await reconcile({ ...b.deps, memberDefend: { ...port, live: async () => (ready ? members : "pending") } });
    expect(b.updates).toEqual([]);
    expect(b.journal(1).plans).toContainEqual({
      stack: "member-defend",
      plan_sha256: null,
      executed: false,
      refusals: ["GATE_DEPLOY_NOT_SETTLED"],
    });
  });
  it("does not republish a cached member success without the current approval's outcome", async () => {
    const fold = withDefend([{ key: "scope.accounts", value: only(A), by: R1 }], [A]);
    const b = bell(() => fold, new Map([[A, "yes"]]));
    await b.deps.store.putIfAbsent(
      `gate/refusals/${R1}.json`,
      Buffer.from(JSON.stringify({ record_sha256: R1, outcome: "applied" })),
    );
    const port = b.deps.memberDefend;
    if (!port) throw new Error("fixture has no member reader");
    const checked: string[] = [];
    await reconcile({
      ...b.deps,
      memberDefend: {
        ...port,
        earlier: (record) => {
          checked.push(record);
          return Promise.resolve("pending");
        },
      },
    });
    expect(checked).toContain(R1);
    expect(b.journal(1).records).not.toContainEqual({ record_sha256: R1, outcome: "applied" });
    expect(b.updates).toEqual([]);
  });

  it("turns on the signed accounts within watch scope without claiming unverified application", async () => {
    const live = new Map([[A, "no"]]);
    const fold = withDefend([{ key: "scope.accounts", value: only(A, B), by: R1 }], [A, B, C]);
    const b = bell(() => fold, live);
    await reconcile(b.deps);
    expect(b.updates).toEqual([
      [
        { account: A, enabled: "yes" },
        { account: B, enabled: "yes" },
      ],
    ]);
    expect(b.journal(1).plans).toEqual([{ stack: "member-defend", plan_sha256: null, executed: true, refusals: [] }]);
    expect(b.journal(1).records).not.toContainEqual({ record_sha256: R1, outcome: "applied" });
  });

  it.each(["yes", "no"] as const)(
    "enables the enrolled member and preserves the legacy member's ordinary Defend setting (%s)",
    async (legacy) => {
      const live = new Map([
        [A, "no"],
        [B, legacy],
      ]);
      const fold = withDefend([{ key: "scope.accounts", value: only(A, B), by: R1 }], [A, B]);
      const b = bell(() => fold, live);
      const port = b.deps.memberDefend;
      if (!port) throw new Error("fixture has no member reader");
      await reconcile({
        ...b.deps,
        memberDefend: { ...port, fenceReady: (account) => account === A },
      });
      expect(b.updates).toEqual([[{ account: A, enabled: "yes" }]]);
      expect(b.journal(1).member_fences).toEqual([
        { account: A, policy: "enrolled" },
        { account: B, policy: "administrator_required" },
      ]);
      expect(b.journal(1).refusals).toContainEqual(
        expect.objectContaining({
          detail: expect.stringContaining(`Account ${B} needs its administrator to run bash enroll-member-defend.sh`),
        }),
      );
      expect(live.get(B)).toBe(legacy);
    },
  );

  it("re-applies the targets when a time-boxed narrowing lapses, at the next scheduled run", async () => {
    // Watch scope all at genesis; a narrowing to A until T0 + 1 day. Defend was signed for A and B.
    const history: Signed[] = [
      { key: "scope.accounts", value: all, by: null },
      { key: "scope.accounts", value: only(A), by: R1, expires_ms: T0 + DAY },
    ];
    // The kernel's fold at each time: the narrowing in effect, then lapsed.
    let fold = withDefend(history, [A, B], { policy: { "scope.accounts": only(A) } } as never);
    const live = new Map([
      [A, "yes"],
      [B, "yes"],
    ]);
    const b = bell(() => fold, live);
    await reconcile(b.deps);
    expect(Object.fromEntries(live)).toEqual({ [A]: "yes", [B]: "no" });
    b.at(T0 + DAY + 1);
    fold = withDefend(history, [A, B], { policy: { "scope.accounts": all } } as never);
    await reconcile(b.deps);
    expect(Object.fromEntries(live)).toEqual({ [A]: "yes", [B]: "yes" });
    expect(b.updates).toHaveLength(2);
  });

  it("keeps the cached Defend disable's member actor and holds matching overrides without its outcome", async () => {
    const disabled = "f".repeat(64);
    const b = bell(() => withDefend([], "off"), new Map([[A, "no"]]));
    await b.deps.store.putIfAbsent(
      `gate/refusals/${disabled}.json`,
      Buffer.from(JSON.stringify({ record_sha256: disabled, outcome: "applied" })),
    );
    const port = b.deps.memberDefend;
    if (!port) throw new Error("fixture has no member reader");
    const checked: string[] = [];
    await reconcile({
      ...b.deps,
      memberDefend: {
        ...port,
        earlier: (record) => {
          checked.push(record);
          return Promise.resolve("pending");
        },
      },
    });
    expect(checked).toEqual([disabled]);
    expect(b.journal(1).records).not.toContainEqual({ record_sha256: disabled, outcome: "applied" });
    expect(b.updates).toEqual([]);
  });

  it("turns every instance off once Defend is off, removing none", async () => {
    const live = new Map([
      [A, "yes"],
      [B, "no"],
    ]);
    const b = bell(() => withDefend([], "off"), live);
    await reconcile(b.deps);
    expect(b.updates).toEqual([
      [
        { account: A, enabled: "no" },
        { account: B, enabled: "no" },
      ],
    ]);
    expect([...live.keys()].sort()).toEqual([A, B]);
  });

  it("does nothing where the StackSet does not exist, and nothing while every instance already holds its value", async () => {
    const none = bell(() => withDefend([], [A]), null);
    await reconcile(none.deps);
    expect(none.updates).toEqual([]);
    const same = bell(() => withDefend([], [A]), new Map([[A, "yes"]]));
    await reconcile(same.deps);
    expect(same.updates).toEqual([]);
    expect(same.journal(1).plans).toEqual([]);
  });

  it("refuses the scope record when the update fails or the StackSet port is not wired", async () => {
    const fold = withDefend([{ key: "scope.accounts", value: all, by: R1 }], [A]);
    const region = "us-east-1",
      install = "abcdefgh";
    const intent: DeploymentIntent = {
      v: 2,
      account: HUB,
      install_id: install,
      region,
      target: {
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
        accounts: [A],
      },
      before_sha256: "1".repeat(64),
      release_sha256: "2".repeat(64),
      template_sha256: "3".repeat(64),
      nonce: "4".repeat(64),
      parameters: { DefendEnabled: "yes" },
      code: {},
    };
    const evidence = new EvidenceEstate(
      HUB,
      region,
      install,
      () => undefined,
      () => Promise.resolve(T0),
      () => Promise.resolve(false),
      () => ({
        member_deployment: {
          release_sha256: intent.release_sha256,
          apply: deploymentIntentSetSha256([deploymentIntentSha256(intent)]),
          expiry: null,
        },
      }),
    );
    evidence.connect();
    onTestFinished(() => {
      vi.restoreAllMocks();
      vi.unstubAllEnvs();
    });
    const failing = bell(() => fold, new Map(), {
      memberDefend: {
        live: async () => new Map(),
        update: () => {
          evidence.failedMember(R1, intent);
          return Promise.resolve(false);
        },
      },
      verifiedFailure: async (sha) => {
        const observed = await readVerifiedDeployment(5000, sha, intent);
        return "negative" in observed ? (observed.negative ?? null) : null;
      },
    });
    await reconcile(failing.deps);
    expect(failing.journal(1).records).toContainEqual({
      record_sha256: R1,
      authority: "applier",
      proving_intent: expect.stringMatching(/^[0-9a-f]{64}$/),
      outcome: "refused",
      refusal: "GATE_CHANGE_SET_FAILED",
    });
    let recoveredCalls = 0;
    await reconcile({
      ...failing.deps,
      memberDefend: {
        live: async () => new Map(),
        update: () => {
          recoveredCalls++;
          return Promise.resolve(true);
        },
      },
    });
    expect(recoveredCalls).toBe(0);
    expect(failing.journal(2).records).toContainEqual({
      record_sha256: R1,
      authority: "applier",
      proving_intent: expect.stringMatching(/^[0-9a-f]{64}$/),
      outcome: "refused",
      refusal: "GATE_CHANGE_SET_FAILED",
    });
    const unwired = bell(() => fold, new Map(), { memberDefend: undefined });
    await reconcile(unwired.deps);
    expect(unwired.journal(1).records).toContainEqual({
      record_sha256: R1,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_OP_UNAVAILABLE",
    });
    // Defend never on: nothing to drive, so an unwired port refuses nothing.
    const never = bell(() => foldWith([{ key: "scope.accounts", value: all, by: R1 }]), null, {
      memberDefend: undefined,
    });
    await reconcile(never.deps);
    expect(never.journal(1).records).not.toContainEqual({ record_sha256: R1, outcome: "applied" });
  });
});
