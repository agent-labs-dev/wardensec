import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { channelFingerprint } from "../../authority/kernel/genesis.js";
import { a17ReadbackRecord, type CarriedDefend } from "../../authority/kernel/genesiscarry.js";
import { type DefendInput, defendStatus } from "../../authority/kernel/kinds/defend.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { foldWith } from "../__fixtures__/fold.js";
import { MemoryGateStore } from "../__fixtures__/gate-store.js";
import type { ApplyResult, GatePlan, StackPlanResult } from "../apply/apply.js";
import { type Deriver, effectiveState } from "../effective.js";
import { journalKey } from "../lease.js";
import {
  type MemberDefendRead,
  observeMemberInstance,
  type ReconcileDeps,
  type ReconcileJournal,
  reconcile,
} from "../reconcile.js";
import { recordDecision } from "../record-refusal.js";
import {
  CONFIRM_TOPIC,
  type ConfirmSubscriptionPlan,
  type DefendDeploy,
  type DefendStackPlan,
  defendDeploy,
  defendWriterProtection,
  MAX_PROTECTED,
  PAGER_TOPIC,
  protectionForReenable,
} from "./defend.js";

// AWS's own outcome evidence has its own tests. Here an outcome proves the approval it names.
vi.mock("../verified-outcome.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../verified-outcome.js")>()),
  verifiesApproval: (outcome: { approval: string } | null, approval: string) => outcome?.approval === approval,
}));

// (-8, 2.4): when the kernel's one Defend reading says an effective defend.enable turned Defend on, the bell deploys
// the Defend stack, the hub's member-defend stack and a cluster stack, with values derived from the effective Defend
// configuration, and subscribes each keeper's confirmation address to the confirm topic with AuthenticateOnUnsubscribe.
// A pending or cancelled defend.enable deploys nothing; a defend.disable deletes nothing and sets DefendEnabled "no".
// Every Defend state below is the kernel's own (kinds/defend.ts `defendStatus`).

const HUB = "111122223333";
const REGION = "eu-central-1";
const OWN = `arn:aws:eks:${REGION}:${HUB}:cluster/prod`;
const SIDE = `arn:aws:eks:${REGION}:${HUB}:cluster/batch`;
const AWAY = `arn:aws:eks:us-east-1:${HUB}:cluster/edge`;
// a cluster of another account; one of the hub account in another Region is now the gate's to deploy.
const FOREIGN = `arn:aws:eks:${REGION}:999988887777:cluster/theirs`;
const ENABLE = "e".repeat(64);
const GENESIS = "9".repeat(64);
const DISABLE = "d".repeat(64);
const T0 = Date.parse("2027-04-04T00:00:00Z");
const NONCE = "0123456789abcdef0123456789abcdef";
const K1 = "k_01HZY0000000000000000000A1";
const K2 = "k_01HZY0000000000000000000B2";
const K3 = "k_01HZY0000000000000000000C3";
const BREAKGLASS = `arn:aws:iam::${HUB}:role/breakglass`;
const OPS = `arn:aws:iam::${HUB}:role/ops`;
const DEPLOYER = `arn:aws:iam::${HUB}:role/prod-deploy`;
const DEPLOYER_ID = "AROANOTANARN00000001";
const ASSUMER = `arn:aws:iam::${HUB}:role/release-operator`;
const PRINCIPALS = new Map([
  [DEPLOYER_ID, DEPLOYER],
  ["AROAEXAMPLE0000000001", BREAKGLASS],
  ["AROAEXAMPLE0000000002", ASSUMER],
]);

const CARRIED: CarriedDefend = {
  classes: ["identity", "contain"],
  scope: { accounts: [HUB], clusters: [OWN, SIDE, AWAY] },
  hold: [{ account_id: HUB, mode: "account" }],
  release_keyset_sha256: "f".repeat(64),
  settings: {
    breakglass: [{ arn: BREAKGLASS, unique_id: "AROAEXAMPLE0000000001" }],
    other: { block_sets: true, protected_add: [OPS, "AROANOTANARN00000001"], cap_per_hour: 3 },
  },
};

const watch: DefendInput["watch"] = { accounts: undefined, clusters: undefined };
const enabled = (d: CarriedDefend = CARRIED) =>
  defendStatus({
    carried: null,
    applied: [{ kind: "defend.enable", body_sha256: ENABLE, at_ms: T0, defend: d }],
    waiting: [],
    watch,
  });
const pending = () =>
  defendStatus({
    carried: null,
    applied: [],
    waiting: [{ body_sha256: ENABLE, seq: 7, apply_at_ms: T0 + 72 * 3_600_000, defend: CARRIED }],
    watch,
  });
// A cancelled defend.enable is neither applied nor waiting: the kernel drops it from both.
const cancelled = () => defendStatus({ carried: null, applied: [], waiting: [], watch });
const disabled = () =>
  defendStatus({
    carried: null,
    applied: [
      { kind: "defend.enable", body_sha256: ENABLE, at_ms: T0, defend: CARRIED },
      { kind: "defend.disable", body_sha256: DISABLE, at_ms: T0 + 1 },
    ],
    waiting: [],
    watch,
  });
const genesisOn = () =>
  defendStatus({ carried: { defend: CARRIED, effective: true }, applied: [], waiting: [], watch });

type Ch = { id: string; keeper: string; address: string; confirm?: true; kind?: "email" | "webhook" };
const CHANNELS: Ch[] = [
  { id: "c-k1-a", keeper: K1, address: "first@example.com" },
  { id: "c-k1-b", keeper: K1, address: "Confirm@Example.com", confirm: true },
  { id: "c-k2", keeper: K2, address: "second@example.com" },
  { id: "c-k3", keeper: K3, address: "third@example.com" },
];
const channelsOf = (chs: Ch[]) =>
  chs.map((c) => ({
    channel_id: c.id,
    role: "notice" as const,
    kind: c.kind ?? ("email" as const),
    fp: channelFingerprint(c.id, NONCE, c.address.toLowerCase()),
    format: null,
    events: null,
    keeper_id: c.keeper,
    ...(c.confirm ? { confirm: true as const } : {}),
  }));
const KEEPERS = [
  { keeper_id: K2, state: "confirmed" as const },
  { keeper_id: K1, state: "confirmed" as const },
  { keeper_id: K3, state: "removed" as never },
];

function input(defend: ReturnType<typeof defendStatus>, proved: Ch[] = CHANNELS) {
  return {
    defend,
    hub_account_id: HUB,
    home_region: REGION,
    own_cluster_arn: OWN,
    keepers: KEEPERS,
    channels: channelsOf(CHANNELS),
    channel_addresses: new Map(proved.map((c) => [c.id, c.address.toLowerCase()])),
    principal_arns: PRINCIPALS as ReadonlyMap<string, string> | null,
  };
}
const deployOf = (x: ReturnType<typeof defendDeploy>): DefendDeploy => {
  if (x === null || "refusal" in x) throw new Error("expected a Defend deploy");
  return x;
};

describe("what an effective defend.enable deploys", () => {
  it("refuses an effective cluster scope on ECS before deriving any stack", () => {
    const scope = { accounts: [HUB], clusters: [SIDE] };
    expect(defendDeploy({ ...input(enabled({ ...CARRIED, scope })), on_ecs: true, own_cluster_arn: null })).toEqual({
      refusal: "GATE_OP_UNAVAILABLE",
      detail: `Defend's signed scope names ${SIDE}, but this install runs on ECS and has no cluster.`,
    });
  });

  it("plans the Defend stack, the hub's member-defend stack and a Defend cluster stack, then the cluster stack on", () => {
    const d = deployOf(defendDeploy(input(enabled())));
    expect(d.enabled).toBe("yes");
    expect(d.record_sha256).toBe(ENABLE);
    expect(d.stacks.map((s) => [s.kind, s.stack_name, s.account, s.region, s.create])).toEqual([
      ["defend", "wardensec-defend", HUB, REGION, true],
      ["member-defend", "wardensec-member-defend", HUB, REGION, true],
      ["defend-cluster", "wardensec-defend-cluster-batch", HUB, REGION, true],
      ["defend-cluster", "wardensec-defend-cluster-edge", HUB, "us-east-1", true],
      ["cluster", "wardensec-cluster", HUB, REGION, false],
    ]);
    // This test's subject changed: a hub-account cluster in another Region gets its stack in that Region.
    expect(d.elsewhere).toEqual([]);
  });

  it.each([false, true])("keeps the hub and enrolled member accounts in Defend scope on ECS=%s", (on_ecs) => {
    const scope = { accounts: ["999988887777", HUB], clusters: [] };
    const plan = deployOf(defendDeploy({ ...input(enabled({ ...CARRIED, scope })), on_ecs }));
    expect(plan.stacks.find((s) => s.kind === "defend")?.params.DefendAccounts).toBe(scope.accounts.sort().join(","));
  });

  it("derives the member-defend values from the effective Defend configuration, explicitly", () => {
    const d = deployOf(defendDeploy(input(enabled())));
    const member = d.stacks.find((s) => s.kind === "member-defend") as DefendStackPlan;
    expect(member.params).toEqual({
      DefendEnabled: "yes",
      FencePolicyArn: "",
      MemberExecutionRoleName: "",
      HubAccountId: HUB,
      HubRegion: REGION,
      BlockSets: "yes",
      // The break-glass identity, the protected ARN and the protected unique id resolved to its ARN.
      ProtectedPrincipals: [BREAKGLASS, OPS, DEPLOYER].sort().join(","),
    });
    const empty = input(enabled({ ...CARRIED, settings: { breakglass: [], other: {} } }));
    expect(defendDeploy(empty)).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining("at least one verified protected IAM principal"),
    });
    const installer = `arn:aws:iam::${HUB}:role/Wardensec-Installer`;
    const fromInstaller = deployOf(
      defendDeploy({
        ...empty,
        principal_arns: new Map([["AROAEXAMPLE0000000003", installer]]),
      }),
    );
    expect(fromInstaller.stacks.find((s) => s.kind === "member-defend")?.params.ProtectedPrincipals).toBe(installer);
    const named = enabled({ ...CARRIED, settings: { breakglass: CARRIED.settings.breakglass, other: {} } });
    expect(
      defendDeploy({
        ...input(named),
        principal_arns: new Map([["AROAEXAMPLE0000000002", BREAKGLASS]]),
      }),
    ).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining("could not verify a protected IAM principal"),
    });
  });

  it("never plans a second access entry for the resident cluster: the cluster stack carries it", () => {
    const d = deployOf(defendDeploy(input(enabled())));
    expect(d.stacks.filter((s) => s.kind === "defend-cluster").map((s) => s.params)).toEqual([
      { ClusterName: "batch", ClusterSecurityGroupId: "", VerifierSecurityGroupId: "" },
      // the hub account's cluster in another Region, at its public endpoint too.
      { ClusterName: "edge", ClusterSecurityGroupId: "", VerifierSecurityGroupId: "" },
    ]);
    expect(d.stacks.find((s) => s.kind === "cluster")?.params).toEqual({ DefendEnabled: "yes" });
    const away = deployOf(defendDeploy(input(enabled({ ...CARRIED, scope: { accounts: [HUB], clusters: [SIDE] } }))));
    expect(away.stacks.find((s) => s.kind === "cluster")?.params).toEqual({ DefendEnabled: "no" });
  });

  it("subscribes each confirmed approver's confirmation address, with authenticated unsubscribe", () => {
    const d = deployOf(defendDeploy(input(enabled())));
    expect(d.subscriptions).toEqual([
      {
        topic: CONFIRM_TOPIC,
        protocol: "email",
        endpoint: "confirm@example.com",
        keeper_id: K1,
        channel_id: "c-k1-b",
        authenticate_on_unsubscribe: true,
      },
      {
        topic: CONFIRM_TOPIC,
        protocol: "email",
        endpoint: "second@example.com",
        keeper_id: K2,
        channel_id: "c-k2",
        authenticate_on_unsubscribe: true,
      },
    ] satisfies ConfirmSubscriptionPlan[]);
    expect(d.unproved).toEqual([]);
  });

  // the first keeper's address is also planned for the pager topic, made only while no alarm channel is proved.
  it("plans the first keeper's confirmation address for the pager too, subscribing only while no alarm is proved", () => {
    const d = deployOf(defendDeploy({ ...input(enabled()), first_keeper: K1 }));
    expect(d.pager).toEqual({
      plan: {
        topic: "wardensec-pager",
        protocol: "email",
        endpoint: "confirm@example.com",
        keeper_id: K1,
        channel_id: "c-k1-b",
        authenticate_on_unsubscribe: true,
      },
      subscribe: true,
    });
    // The confirm topic's plans are unchanged.
    expect(d.subscriptions.every((x) => x.topic === "wardensec-defend-confirm")).toBe(true);
    // A proved alarm e-mail channel: the plan stays (read and kept), but nobody new is subscribed.
    const alarm = {
      channel_id: "c-alarm",
      role: "alarm" as const,
      kind: "email" as const,
      fp: "0".repeat(64),
      format: null,
      events: null,
      keeper_id: null,
    };
    const base = input(enabled());
    const withAlarm = deployOf(
      defendDeploy({
        ...base,
        first_keeper: K1,
        channels: [...base.channels, alarm],
        channel_addresses: new Map([...base.channel_addresses, ["c-alarm", "oncall@example.com"]]),
      }),
    );
    expect(withAlarm.pager?.subscribe).toBe(false);
    // An alarm channel that is not proved pages nobody: the first keeper is still subscribed.
    expect(
      deployOf(defendDeploy({ ...base, first_keeper: K1, channels: [...base.channels, alarm] })).pager?.subscribe,
    ).toBe(true);
    // No first keeper, or one whose address is not proved: no pager plan.
    expect(deployOf(defendDeploy(input(enabled()))).pager).toBeNull();
    expect(deployOf(defendDeploy({ ...input(enabled(), []), first_keeper: K1 })).pager).toBeNull();
  });

  it("subscribes no address it could not prove, and names the channel", () => {
    const d = deployOf(
      defendDeploy(
        input(
          enabled(),
          CHANNELS.filter((c) => c.id !== "c-k2"),
        ),
      ),
    );
    expect(d.subscriptions.map((s) => s.keeper_id)).toEqual([K1]);
    expect(d.unproved).toEqual(["c-k2"]);
  });

  it("resolves a protected list of unique ids only, as the console signs it, to the exact ARNs", () => {
    const ids = { ...CARRIED, settings: { breakglass: [], other: { protected_add: [DEPLOYER_ID] } } };
    const d = deployOf(defendDeploy(input(enabled(ids))));
    expect(d.stacks.find((s) => s.kind === "member-defend")?.params.ProtectedPrincipals).toBe(DEPLOYER);
  });

  it("refuses rather than drop a protected identity it cannot resolve", () => {
    const ids = { ...CARRIED, settings: { breakglass: [], other: { protected_add: [DEPLOYER_ID] } } };
    expect(defendDeploy({ ...input(enabled(ids)), principal_arns: null })).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
    });
    expect(defendDeploy({ ...input(enabled(ids)), principal_arns: new Map() })).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
    });
  });

  it("names every protected identity the account does not hold, and what stands without them", () => {
    const gone = ["AROAEXAMPLEGONE00001", "AROAEXAMPLEGONE00002"];
    const other = { block_sets: true, protected_add: [...gone, DEPLOYER_ID] };
    const plan = (breakglass: typeof CARRIED.settings.breakglass, ids: Record<string, Json> = other) =>
      defendDeploy(input(enabled({ ...CARRIED, settings: { breakglass, other: ids } })));
    const some = plan(CARRIED.settings.breakglass);
    expect(some).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
      detail: expect.stringContaining(gone.join(", ")),
      unresolved: gone,
    });
    const memberOf = (r: typeof some) =>
      r !== null && "refusal" in r ? r.standing?.stacks.find((s) => s.kind === "member-defend")?.params : undefined;
    expect(memberOf(some)).toMatchObject({
      BlockSets: "yes",
      ProtectedPrincipals: [BREAKGLASS, DEPLOYER].sort().join(","),
    });
    // With nobody left to verify, the stack keeps the list it was last given: no shorter list is planned.
    const none = plan([], { protected_add: gone });
    expect(none).toMatchObject({ refusal: "GATE_PARAM_NOT_READ", unresolved: gone });
    expect(memberOf(none)).toMatchObject({ DefendEnabled: "yes" });
    expect(memberOf(none)).not.toHaveProperty("ProtectedPrincipals");
    expect(memberOf(none)).not.toHaveProperty("BlockSets");
    // A failed IAM read proves nobody gone: nothing stands without them.
    const unread = defendDeploy({
      ...input(enabled({ ...CARRIED, settings: { breakglass: [], other } })),
      principal_arns: null,
    });
    expect(unread).toMatchObject({ refusal: "GATE_PARAM_NOT_READ" });
    expect(unread).not.toHaveProperty("standing");
  });

  it("returns what a Turn on after Turn off leaves out beside the values, and still refuses a first enable", () => {
    const gone = "AROAEXAMPLEGONE00001";
    const plan = (...protectedIds: string[]) =>
      defendWriterProtection(
        { breakglass: [...CARRIED.settings.breakglass], protected: protectedIds, settings: {} },
        PRINCIPALS,
        `arn:aws:iam::${HUB}:role/Wardensec-Installer`,
      );
    const values = { BlockSets: "no", ProtectedPrincipals: [BREAKGLASS, DEPLOYER].sort().join(",") };
    expect(protectionForReenable(plan(gone, DEPLOYER_ID), true)).toEqual({ values, omitted: [gone] });
    expect(protectionForReenable(plan(DEPLOYER_ID), true)).toEqual({ values, omitted: [] });
    expect(protectionForReenable(plan(gone, DEPLOYER_ID), false)).toMatchObject({ refusal: "GATE_PARAM_NOT_READ" });
  });

  it("tells an identity that is gone from one that is there with an ARN the writer cannot take", () => {
    const [gone, odd] = ["AROAEXAMPLEGONE00001", "AROAEXAMPLEODDARN001"];
    const plan = (...protected_add: string[]) =>
      defendDeploy({
        ...input(enabled({ ...CARRIED, settings: { ...CARRIED.settings, other: { protected_add } } })),
        principal_arns: new Map([...PRINCIPALS, [odd, `arn:aws:iam::${HUB}:role/team:blue/ops`]]),
      });
    expect(plan(gone)).toMatchObject({ unresolved: [gone], standing: { enabled: "yes" } });
    for (const refused of [plan(odd), plan(gone, odd)]) {
      expect(refused).toEqual({ refusal: "GATE_PARAM_NOT_READ", detail: expect.stringContaining(odd) });
      expect(refused).not.toMatchObject({ detail: expect.stringContaining(gone) });
    }
  });

  it("protects the signed deploy assumers as well", () => {
    const withAssumers = {
      ...CARRIED,
      settings: {
        breakglass: [],
        other: { deploy_assumers: [{ arn: ASSUMER, unique_id: "AROAEXAMPLE0000000002" }] },
      },
    };
    const d = deployOf(defendDeploy(input(enabled(withAssumers))));
    expect(d.stacks.find((s) => s.kind === "member-defend")?.params.ProtectedPrincipals).toBe(ASSUMER);
  });

  it("refuses rather than cut a protected list the template cannot hold", () => {
    const many = Array.from({ length: MAX_PROTECTED + 1 }, (_, n) => `arn:aws:iam::${HUB}:role/p${n}`);
    const d = defendDeploy(
      input(enabled({ ...CARRIED, settings: { breakglass: [], other: { protected_add: many } } })),
    );
    expect(d).toMatchObject({ refusal: "GATE_TEMPLATE_SHAPE" });
  });

  it("rejects 53 protected 75-byte ARNs because the whole fence writer environment exceeds 4,096 bytes", () => {
    const prefix = `arn:aws:iam::${HUB}:role/`;
    const arns = Array.from({ length: 53 }, (_, i) => prefix + String(i).padStart(75 - prefix.length, "a"));
    const plan = (protected_add: string[]) =>
      defendDeploy({
        ...input(enabled({ ...CARRIED, settings: { breakglass: [], other: { protected_add } } })),
        principal_arns: new Map([[DEPLOYER_ID, arns[0] as string]]),
      });
    expect(arns.join(",")).toHaveLength(4027);
    expect(plan(arns)).toMatchObject({
      refusal: "GATE_TEMPLATE_SHAPE",
      detail: expect.stringContaining("4,164 bytes (limit 4,096)"),
    });
    expect(plan(arns.slice(0, 52))).toMatchObject({ enabled: "yes" });
  });

  it("refuses when it cannot read the hub account or the home region", () => {
    expect(defendDeploy({ ...input(enabled()), hub_account_id: null })).toMatchObject({
      refusal: "GATE_PARAM_NOT_READ",
    });
    expect(defendDeploy({ ...input(enabled()), home_region: null })).toMatchObject({ refusal: "GATE_PARAM_NOT_READ" });
  });
});

describe("each stack plan against its template", () => {
  const paramsOf = (file: string): string[] => {
    const text = readFileSync(new URL(`../../../infra/cloudformation/${file}`, import.meta.url), "utf8");
    const block = text.slice(text.indexOf("\nParameters:\n") + 13);
    const end = block.search(/\n[A-Z][A-Za-z]*:\n/);
    return [...(end < 0 ? block : block.slice(0, end)).matchAll(/^ {2}([A-Za-z0-9]+):$/gm)].map((m) => m[1] as string);
  };

  it("derives only parameters its template has; every other one is a fact the deploy port reads", () => {
    for (const d of [deployOf(defendDeploy(input(enabled()))), deployOf(defendDeploy(input(disabled())))]) {
      for (const s of d.stacks) {
        const names = paramsOf(s.file);
        for (const n of Object.keys(s.params)) expect(names, `${s.file} ${n}`).toContain(n);
      }
    }
  });
});

describe("what deploys nothing", () => {
  it("a pending defend.enable, waiting its 1-hour solo lock", () => {
    expect(pending().pending).toHaveLength(1);
    expect(defendDeploy(input(pending()))).toBeNull();
  });

  it("a canceled defend.enable", () => {
    expect(defendDeploy(input(cancelled()))).toBeNull();
  });

  // This test's subject changed: genesis's choice, once read back, is the bell's to deploy; before the readback it is
  // not in effect and deploys nothing.
  it("first signature's own Defend choice before the founder's A17 readback", () => {
    const unread = defendStatus({ carried: { defend: CARRIED, effective: false }, applied: [], waiting: [], watch });
    expect(unread.on).toBeNull();
    expect(defendDeploy({ ...input(unread), genesis_hash: GENESIS })).toBeNull();
  });
});

// genesis's Defend choice made effective by the A17 readback is deployed by the bell like an effective defend.enable.
// Its record is the genesis; the id its Subscribe carries is the readback record bound to that genesis.
describe("first signature's Defend choice, read back at A17", () => {
  it("deploys what a defend.enable with the same choice deploys, under the first-signature hash", () => {
    expect(genesisOn().on?.source).toBe("genesis");
    const g = deployOf(defendDeploy({ ...input(genesisOn()), genesis_hash: GENESIS }));
    const r = deployOf(defendDeploy(input(enabled())));
    expect(g.record_sha256).toBe(GENESIS);
    expect(g.applied_id).toBe(a17ReadbackRecord(GENESIS));
    expect(g.stacks).toEqual(r.stacks);
    expect(g.subscriptions).toEqual(r.subscriptions);
    expect(r.applied_id).toBe(ENABLE);
  });

  it("refuses rather than guess when the first-signature hash was not read", () => {
    expect(defendDeploy(input(genesisOn()))).toEqual({
      refusal: "GATE_PARAM_NOT_READ",
      detail: "not read: the first-signature hash the A17 readback is bound to",
    });
  });
});

describe("what a defend.disable does", () => {
  it("deletes nothing, creates nothing, subscribes nobody, and sets DefendEnabled off", () => {
    const d = deployOf(defendDeploy(input(disabled())));
    expect(d.enabled).toBe("no");
    expect(d.record_sha256).toBe(DISABLE);
    expect(d.stacks.map((s) => [s.kind, s.create, s.params])).toEqual([
      ["member-defend", false, { DefendEnabled: "no", FencePolicyArn: "", MemberExecutionRoleName: "" }],
      ["cluster", false, { DefendEnabled: "no" }],
    ]);
    expect(d.subscriptions).toEqual([]);
  });
});

// ---- the bell (reconcile.ts), over the effective state the gate folds ----------------------------------------------

const QUIET: Deriver = {
  rows: ["scope.accounts", "scope.regions", "scope.clusters", "sensors.flowlogs"],
  derive: () => [],
};

function foldOf(defend: ReturnType<typeof defendStatus>): FoldState {
  return foldWith([], {
    install: { hub_account_id: HUB },
    defend,
    roster: { keepers: KEEPERS },
    witness_records: { channels: channelsOf(CHANNELS) },
    genesis: { hub: { cluster_arn: OWN } },
  } as unknown as Partial<FoldState>);
}

const planOf = (n: number): GatePlan => ({ plan_sha256: n.toString(16).padStart(64, "0"), refusals: [] }) as never;

function bell(fold: FoldState, over: Partial<ReconcileDeps> = {}) {
  const store = new MemoryGateStore(() => T0);
  const live = new Map<string, Record<string, string>>([["wardensec-cluster", { DefendEnabled: "no" }]]);
  const planned: string[] = [];
  const applied: string[] = [];
  const subscribed: ConfirmSubscriptionPlan[] = [];
  const byPlan = new Map<string, DefendStackPlan>();
  const deps: ReconcileDeps = {
    store,
    now: () => T0,
    fold: async () => fold,
    homeRegion: REGION,
    principals: async () => PRINCIPALS,
    channelOpening: (id) => {
      const c = CHANNELS.find((x) => x.id === id);
      return Promise.resolve(c === undefined ? null : { address: c.address, nonce: NONCE });
    },
    stacks: [],
    live: async () => null,
    plan: () => Promise.reject(new Error("no hub stack to plan")),
    apply: (sha): Promise<ApplyResult> => {
      const p = byPlan.get(sha) as DefendStackPlan;
      applied.push(p.stack_name);
      live.set(p.stack_name, { ...live.get(p.stack_name), ...p.params });
      return Promise.resolve({ ok: true, executed: true } as never);
    },
    derivers: [QUIET],
    defendDeploy: {
      live: async (p) => live.get(p.stack_name) ?? null,
      plan: (p): Promise<StackPlanResult> => {
        planned.push(p.stack_name);
        const plan = planOf(planned.length);
        byPlan.set(plan.plan_sha256, p);
        return Promise.resolve({ ok: true, plan });
      },
      subscribed: async () => new Set(subscribed.map((s) => s.endpoint)),
      subscribe: (s) => {
        subscribed.push(s);
        return Promise.resolve(true);
      },
    },
    memberDefend: { live: async () => null, update: async () => true },
    ...over,
  };
  return {
    deps,
    planned,
    applied,
    subscribed,
    live,
    journal: (k: number) => store.json(journalKey(k)) as ReconcileJournal,
  };
}

describe("the reconcile trigger deploys Defend after a signed defend.enable", () => {
  it("is in the effective state the install service computes, from the addresses it proved itself", () => {
    const facts = {
      home_region: REGION,
      channel_openings: new Map(CHANNELS.map((c) => [c.id, { address: c.address, nonce: NONCE }])),
      principal_arns: PRINCIPALS,
    };
    const eff = effectiveState(foldOf(enabled()), T0, facts);
    expect(deployOf(eff.defend_deploy).subscriptions.map((s) => s.endpoint)).toEqual([
      "confirm@example.com",
      "second@example.com",
    ]);
    expect(effectiveState(foldOf(pending()), T0, facts).defend_deploy).toBeNull();
    // An opening that does not match the sealed fingerprint proves nothing.
    const wrong = new Map(CHANNELS.map((c) => [c.id, { address: "attacker@example.net", nonce: NONCE }]));
    const lied = deployOf(effectiveState(foldOf(enabled()), T0, { ...facts, channel_openings: wrong }).defend_deploy);
    expect(lied.subscriptions).toEqual([]);
    expect(lied.unproved).toEqual(["c-k1-b", "c-k2"]);
  });

  it("creates the three Defend stacks in order, turns the cluster stack on, subscribes the approvers, and journals it", async () => {
    const b = bell(foldOf(enabled()));
    await reconcile(b.deps);
    // This test's subject changed: the hub account's cluster in another Region is deployed too.
    expect(b.planned).toEqual([
      "wardensec-defend",
      "wardensec-member-defend",
      "wardensec-defend-cluster-batch",
      "wardensec-defend-cluster-edge",
      "wardensec-cluster",
    ]);
    expect(b.applied).toEqual(b.planned);
    expect(b.subscribed.map((s) => [s.endpoint, s.authenticate_on_unsubscribe])).toEqual([
      ["confirm@example.com", true],
      ["second@example.com", true],
    ]);
    const j = b.journal(1);
    expect(j.plans.map((p) => [p.stack, p.executed])).toEqual([
      ["defend", true],
      ["member-defend", true],
      ["defend-cluster", true],
      ["defend-cluster", true],
      ["cluster", true],
      ["defend-confirm", true],
    ]);
    expect(j.records).not.toContainEqual({ record_sha256: ENABLE, outcome: "applied" });
    // A cluster of another account keeps the record from reading as applied: proof or silence.
    const wide = { ...CARRIED, scope: { accounts: [HUB, "999988887777"], clusters: [OWN, SIDE, FOREIGN] } };
    const far = bell(foldOf(enabled(wide)));
    await reconcile(far.deps);
    expect(far.journal(1).records).toContainEqual({
      record_sha256: ENABLE,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_OP_UNAVAILABLE",
    });
    // The journal names stacks and codes, never an address.
    expect(JSON.stringify(j)).not.toMatch(/@example\.com/);
  });

  it("does not claim application from matching state, and plans nothing again on the next run", async () => {
    const near = { ...CARRIED, scope: { accounts: [HUB], clusters: [OWN, SIDE] } };
    const b = bell(foldOf(enabled(near)));
    await reconcile(b.deps);
    expect(b.journal(1).records).not.toContainEqual({ record_sha256: ENABLE, outcome: "applied" });
    const before = b.planned.length;
    await reconcile(b.deps);
    expect(b.planned.length).toBe(before);
    expect(b.subscribed).toHaveLength(2);
    expect(b.journal(2).records).not.toContainEqual({ record_sha256: ENABLE, outcome: "applied" });
  });

  it("stops at the first stack that fails: a later stack reads its outputs", async () => {
    const b = bell(foldOf(enabled()));
    const deps: ReconcileDeps = {
      ...b.deps,
      defendDeploy: {
        ...(b.deps.defendDeploy as NonNullable<ReconcileDeps["defendDeploy"]>),
        plan: async () => ({ ok: false, refusals: [{ code: "GATE_NEEDS_DEFEND", detail: "x" }] }),
      },
    };
    await reconcile(deps);
    const j = b.journal(1);
    expect(j.plans).toEqual([{ stack: "defend", plan_sha256: null, executed: false, refusals: ["GATE_NEEDS_DEFEND"] }]);
    expect(j.records).toContainEqual({
      record_sha256: ENABLE,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_NEEDS_DEFEND",
    });
  });

  it("deploys nothing for a pending or a canceled defend.enable", async () => {
    for (const d of [pending(), cancelled()]) {
      const b = bell(foldOf(d));
      await reconcile(b.deps);
      expect(b.planned).toEqual([]);
      expect(b.subscribed).toEqual([]);
      expect(b.journal(1).records.map((r) => r.record_sha256)).not.toContain(ENABLE);
    }
  });

  it("after a defend.disable, sets DefendEnabled off on the stacks that exist and creates none", async () => {
    const b = bell(foldOf(disabled()));
    b.live.set("wardensec-cluster", { DefendEnabled: "yes" });
    await reconcile(b.deps);
    expect(b.planned).toEqual(["wardensec-cluster"]);
    expect(b.live.get("wardensec-cluster")).toEqual({ DefendEnabled: "no" });
    expect(b.live.has("wardensec-member-defend")).toBe(false);
    expect(b.subscribed).toEqual([]);
    expect(b.journal(1).records).not.toContainEqual({ record_sha256: DISABLE, outcome: "applied" });
  });

  it("refuses the record and touches nothing while the deploy port is not wired", async () => {
    const b = bell(foldOf(enabled()), { defendDeploy: undefined });
    await reconcile(b.deps);
    expect(b.planned).toEqual([]);
    expect(b.journal(1).records).toContainEqual({
      record_sha256: ENABLE,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_OP_UNAVAILABLE",
    });
  });

  it("waits for a protected identity read and finishes the same record after recovery", async () => {
    const b = bell(foldOf(enabled()));
    await reconcile({ ...b.deps, principals: () => Promise.reject(new Error("AccessDenied")) });
    expect(b.planned).toEqual([]);
    expect(b.journal(1).records.map((r) => r.record_sha256)).not.toContain(ENABLE);
    expect(b.journal(1).refusals.map((r) => r.code)).toContain("GATE_PARAM_NOT_READ");
    await reconcile(b.deps);
    expect(b.journal(2).records).not.toContainEqual({ record_sha256: ENABLE, outcome: "applied" });
  });

  it("reads a missing subscription without sending another confirmation on the same signature", async () => {
    const b = bell(foldOf(enabled()));
    const port = b.deps.defendDeploy as NonNullable<ReconcileDeps["defendDeploy"]>;
    const sent: string[] = [];
    const deps = {
      ...b.deps,
      defendDeploy: {
        ...port,
        subscribe: (sub: ConfirmSubscriptionPlan) => {
          sent.push(sub.endpoint);
          return Promise.resolve("pending" as const);
        },
      },
    };
    await reconcile(deps);
    const first = [...sent];
    expect(first.length).toBeGreaterThan(0);
    await reconcile(deps);
    expect(sent).toEqual(first);
    expect(b.journal(2).pending_attempts).toContainEqual({ record_sha256: ENABLE });
  });

  it("retains a definite subscription decline even if another subscription is waiting", async () => {
    const b = bell(foldOf(enabled()));
    const port = b.deps.defendDeploy as NonNullable<ReconcileDeps["defendDeploy"]>;
    let calls = 0;
    await reconcile({
      ...b.deps,
      defendDeploy: { ...port, subscribe: async () => (++calls === 1 ? "pending" : false) },
    });
    expect(calls).toBe(2);
    const refused = {
      record_sha256: ENABLE,
      authority: "gate",
      outcome: "refused",
      refusal: "GATE_SNS_SUBSCRIPTION_DECLINED",
    };
    expect(b.journal(1).records).toContainEqual(refused);
    await reconcile(b.deps);
    expect(b.subscribed).toEqual([]);
    expect(b.journal(2).records).toContainEqual(refused);
  });
});

// Once a record has turned Defend on, a later change to what it protects or to an approver's subscription is told as a
// notice or as this run's own issue. It is never the deployment's state, which would hold every new plan back.
describe("a Defend that is already on", () => {
  const NEAR = { ...CARRIED, scope: { accounts: [HUB], clusters: [OWN, SIDE] } };
  const MEMBERS = Array.from({ length: 11 }, (_, n) => String(222_200_000_001 + n));
  const GONE = "AROAEXAMPLEGONE00001";
  const REMOVED = { protected_remove: [GONE] };
  const long = (n: number) => `arn:aws:iam::${HUB}:role/${"p".repeat(20)}${String(n).padStart(3, "0")}`;
  const MANY = Array.from({ length: MAX_PROTECTED }, (_, n) => long(n));

  const settledFor = (choice: CarriedDefend, ...changes: Record<string, Json>[]) =>
    foldOf(
      defendStatus({
        carried: null,
        applied: [
          { kind: "defend.enable" as const, body_sha256: ENABLE, at_ms: T0, defend: choice },
          ...changes.map((change, n) => ({
            kind: "defend.settings" as const,
            body_sha256: String(n + 1).repeat(64),
            at_ms: T0 + n + 1,
            change: { breakglass: null, other: change },
          })),
        ],
        waiting: [],
        watch,
      }),
    );
  const settled = (...changes: Record<string, Json>[]) => settledFor(NEAR, ...changes);

  /** `activated` is what the staged activation's own evidence says; undefined leaves only the gate's stored decision. */
  function running(activated?: boolean | "pending") {
    let current = settled();
    const b = bell(current, {
      fold: async () => current,
      observeDefend: async () => ({ stacks: "confirmed", since_ms: T0 }),
      verifiedOutcome: async (approval) => ({ approval }) as never,
      ...(activated === undefined ? {} : { defendActivated: async () => activated }),
    });
    // The staged activation's own approval put this stack in place.
    if (activated === true) {
      b.live.set("wardensec-member-defend", {
        DefendEnabled: "yes",
        BlockSets: "yes",
        ProtectedPrincipals: [BREAKGLASS, OPS, DEPLOYER].sort().join(","),
      });
    }
    let runs = 0;
    return {
      ...b,
      sign: (...changes: Record<string, Json>[]) => {
        current = settled(...changes);
      },
      run: async (over: Partial<ReconcileDeps> = {}) => {
        await reconcile({ ...b.deps, ...over });
        return b.journal(++runs);
      },
      stored: async () => (await recordDecision(b.deps.store, ENABLE))?.outcome,
    };
  }
  const port = (b: { deps: ReconcileDeps }) => b.deps.defendDeploy as NonNullable<ReconcileDeps["defendDeploy"]>;

  it.each([undefined, true])(
    "names a protected identity the account does not hold as a notice, and stays deployed (staged: %s)",
    async (activated) => {
      const b = running(activated);
      await b.run();
      expect(await b.stored()).toBe("applied");
      b.sign({ protected_add: [GONE] });
      const j = await b.run();
      expect(j.defend_deployment).toMatchObject({ stacks: "confirmed", record: ENABLE });
      expect(j.defend_deployment?.issue).toBeUndefined();
      expect(j.defend_deployment?.notices).toEqual([expect.stringContaining(`Protected identity ${GONE} is not in`)]);
      // It stands for as long as the identity is signed, so it takes no place among this run's own causes.
      expect(JSON.stringify(j.refusals)).not.toContain(GONE);
      expect(j.pending_attempts).toBeUndefined();
      expect(await b.stored()).toBe("applied");
      // Taken off the list, it is not told again.
      b.sign({ protected_add: [GONE] }, REMOVED);
      expect((await b.run()).defend_deployment?.notices).toBeUndefined();
    },
  );

  /** Member accounts with Defend on in both Regions, each holding `held`. */
  const membersHolding = (accounts: readonly string[], held: (account: string) => Record<string, string>[]) => ({
    memberDefend: {
      live: async () => new Map(accounts.map((a) => [a, "yes"])),
      protections: held,
      update: () => Promise.reject(new Error("a member account changes only under its own signed review")),
    },
  });

  it("names each member account a later signed change has not reached, and how to deploy it there", async () => {
    const [near, far] = MEMBERS as [string, string];
    const wide = { ...NEAR, scope: { accounts: [HUB, near, far], clusters: [OWN, SIDE] } };
    const signedNow = [BREAKGLASS, OPS, DEPLOYER];
    const set = (ids: string[], BlockSets = "yes") => ({ BlockSets, ProtectedPrincipals: ids.join(",") });
    let state = settledFor(wide);
    const b = bell(state, {
      fold: async () => state,
      observeDefend: async () => ({ stacks: "confirmed", since_ms: T0 }),
      defendActivated: async () => true,
    });
    b.live.set("wardensec-member-defend", { DefendEnabled: "yes", ...set([...signedNow].sort()) });
    let runs = 0;
    const notices = async (held: Record<string, Record<string, string>[]>) => {
      await reconcile({ ...b.deps, ...membersHolding([near, far], (account) => held[account] ?? []) });
      return b.journal(++runs).defend_deployment?.notices;
    };
    // The same identities in another order are the same list.
    const first = [set(signedNow), set([...signedNow].reverse())];
    expect(await notices({ [near]: first, [far]: first })).toBeUndefined();

    state = settledFor(wide, { protected_add: [ASSUMER] });
    const later = [set([...signedNow, ASSUMER]), set([...signedNow, ASSUMER])];
    const told = await notices({ [near]: later, [far]: first });
    expect(told).toEqual([expect.stringMatching(new RegExp(`member account ${far},.*run warden defend on\\.$`))]);
    expect(told?.[0]).not.toContain(near);
    // One Region behind, another block set, or an instance that shows neither is not confirmed.
    expect(await notices({ [near]: [...later.slice(1), ...first.slice(1)], [far]: later })).toEqual([
      expect.stringContaining(`member account ${near},`),
    ]);
    expect(await notices({ [near]: later, [far]: [set([...signedNow, ASSUMER], "no")] })).toHaveLength(1);
    expect(await notices({ [near]: [{ DefendEnabled: "yes" }], [far]: later })).toHaveLength(1);
    expect(await notices({ [near]: later, [far]: later })).toBeUndefined();
  });

  describe("does not take a member account it could not confirm as confirmed", () => {
    const [near, far] = MEMBERS as [string, string];
    const wide = { ...NEAR, scope: { accounts: [HUB, near, far], clusters: [OWN, SIDE] } };
    const signedNow = { BlockSets: "yes", ProtectedPrincipals: [BREAKGLASS, OPS, DEPLOYER].sort().join(",") };
    type Port = NonNullable<ReconcileDeps["memberDefend"]>;
    const told = async (port: Partial<Port>, over: Partial<ReconcileDeps> = {}, fold = settledFor(wide)) => {
      const b = bell(fold, {
        observeDefend: async () => ({ stacks: "confirmed", since_ms: T0 }),
        defendActivated: async () => true,
        ...over,
      });
      b.live.set("wardensec-member-defend", { DefendEnabled: "yes", ...signedNow });
      // Every instance would read as holding the signed values, so only its state can say otherwise.
      const memberDefend: Port = {
        live: async () => new Map([near, far].map((a) => [a, "yes"])),
        protections: () => [signedNow, signedNow],
        update: async () => true,
        ...port,
      };
      if (over.store) Object.assign(b.deps, { store: over.store });
      await reconcile({ ...b.deps, memberDefend });
      return (b.journal(1) ?? (over.store as MemoryGateStore).json(journalKey(1))) as ReconcileJournal;
    };
    const both = expect.stringMatching(new RegExp(`not confirmed in member account ${near}, ${far}: .*next scheduled`));

    it("is clean when both are read and hold the signed values", async () => {
      expect((await told({})).defend_deployment?.notices).toBeUndefined();
    });

    it.each<[string, Partial<Port>]>([
      ["the read fails", { live: () => Promise.reject(new Error("Throttling")) }],
      ["an instance or a scope change is still running", { live: async () => "pending" }],
      ["an earlier change has not settled", { earlier: async () => "pending" }],
      ["an earlier change failed", { earlier: async () => false }],
      ["an earlier change cannot be read", { earlier: () => Promise.reject(new Error("AccessDenied")) }],
    ])("while %s", async (_why, port) => {
      const j = await told(port);
      expect(j.defend_deployment?.notices).toEqual([both]);
      expect(j.defend_deployment?.notices?.[0]).not.toContain(HUB);
    });

    it("while a refused scope change keeps the accounts from being looked at", async () => {
      const refused = "5".repeat(64);
      const store = new MemoryGateStore(() => T0);
      const row = { record_sha256: refused, authority: "gate", outcome: "refused", refusal: "GATE_CHANGE_SET_FAILED" };
      await store.putIfAbsent(`gate/refusals/${refused}.json`, Buffer.from(JSON.stringify(row)));
      const scope = { key: "scope.accounts", value: { mode: "all" }, by: refused };
      const live = vi.fn<Port["live"]>();
      const { policy, policy_changes, policy_by } = foldWith([scope]);
      const fold = { ...settledFor(wide), policy, policy_changes, policy_by };
      const j = await told({ live }, { store }, fold);
      expect(live).not.toHaveBeenCalled();
      expect(j.defend_deployment?.notices).toEqual([both]);
    });

    it.each(["OUTDATED", "INOPERABLE", "no"] as const)(
      "while one Region runs earlier values and the other is %s",
      async (other) => {
        const members = new Map<string, MemberDefendRead>([[far, "yes"]]);
        observeMemberInstance(members, near, "us-east-1", "CURRENT", "yes");
        observeMemberInstance(members, near, REGION, other === "no" ? "CURRENT" : other, other === "no" ? "no" : "yes");
        const stale = { ...signedNow, ProtectedPrincipals: OPS };
        const protections = (account: string) =>
          account === far ? [signedNow, signedNow] : other === "no" ? [stale, stale] : [];
        const j = await told({ live: async () => members, protections });
        expect(j.defend_deployment?.notices).toEqual([expect.stringContaining(`in member account ${near}, so`)]);
      },
    );

    it("but says nothing of an account that is off, has no instance, or when there is no StackSet", async () => {
      const protections = () => [];
      expect(
        (await told({ live: async () => new Map([[near, "no"]]), protections })).defend_deployment?.notices,
      ).toBeUndefined();
      expect((await told({ live: async () => null, protections })).defend_deployment?.notices).toBeUndefined();
    });
  });

  it("names every member account still behind whole, ahead of the identities that do not resolve", async () => {
    const wide = { ...NEAR, scope: { accounts: [HUB, ...MEMBERS], clusters: [OWN, SIDE] } };
    const b = running(true);
    await b.run();
    const j = await b.run({
      fold: async () => settledFor(wide, { protected_add: [GONE] }),
      ...membersHolding(MEMBERS, () => [{ BlockSets: "no", ProtectedPrincipals: OPS }]),
    });
    const told = j.defend_deployment?.notices ?? [];
    expect(told).toHaveLength(3);
    for (const account of MEMBERS) expect(told.slice(0, 2).join("\n")).toContain(account);
    for (const text of told) expect(text).toMatch(/\.$/);
    expect(told[2]).toContain(GONE);
    expect(JSON.stringify(j.refusals)).not.toMatch(/member account|AROAEXAMPLEGONE/);
  });

  it("says a failed identity read kept the next Turn on review from being published", async () => {
    const b = running();
    const unread = { code: "GATE_PARAM_NOT_READ", detail: expect.stringContaining("no new review") };
    expect((await b.run({ reviewIdentities: async () => false })).refusals).toContainEqual(unread);
    expect((await b.run({ reviewIdentities: async () => true })).refusals).not.toContainEqual(unread);
  });

  it("spares the other protected identities while one does not resolve", async () => {
    const b = running();
    await b.run();
    b.sign({ protected_add: [GONE, ASSUMER] });
    await b.run();
    expect(b.live.get("wardensec-member-defend")?.ProtectedPrincipals).toBe(
      [BREAKGLASS, OPS, DEPLOYER, ASSUMER].sort().join(","),
    );
  });

  it("still waits when the account's identities could not be read at all", async () => {
    const b = running();
    await b.run();
    const j = await b.run({ principals: () => Promise.reject(new Error("AccessDenied")) });
    expect(j.defend_deployment?.stacks).toBe("unread");
    expect(j.defend_deployment?.notices).toBeUndefined();
  });

  it("does not first turn on with a protected identity it cannot resolve, and names it", async () => {
    const b = running();
    b.sign({ protected_add: [GONE] });
    const j = await b.run();
    expect(b.planned).toEqual([]);
    expect(j.defend_deployment?.issue?.detail).toContain(GONE);
    expect(await b.stored()).toBeUndefined();
  });

  it.each([undefined, true])(
    "says a protected list is too long for as long as it is, and recovers with a shorter one (staged: %s)",
    async (activated) => {
      const b = running(activated);
      await b.run();
      const planned = b.planned.length;
      b.sign({ protected_add: MANY });
      for (let i = 0; i < 2; i++) {
        const j = await b.run();
        // Nothing permanent is stored against the record that turned Defend on.
        expect(await b.stored()).toBe("applied");
        expect(j.records).not.toContainEqual(expect.objectContaining({ record_sha256: ENABLE, outcome: "refused" }));
        expect(j.defend_deployment?.issue).toEqual({
          code: "GATE_TEMPLATE_SHAPE",
          detail: expect.stringMatching(/room for 64 protected principals.*Settings, Defend, Limits/),
        });
      }
      expect(b.planned).toHaveLength(planned);
      b.sign({ protected_add: MANY }, { protected_remove: MANY.slice(1) });
      const j = await b.run();
      expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
      expect(j.defend_deployment?.issue).toBeUndefined();
      expect(b.live.get("wardensec-member-defend")?.ProtectedPrincipals).toContain(MANY[0]);
    },
  );

  it("carries later signed protections to the writer's stack after a staged activation, and drives no other", async () => {
    const b = running(true);
    const writer = "wardensec-member-defend";
    b.live.set(writer, { DefendEnabled: "yes", BlockSets: "yes", ProtectedPrincipals: BREAKGLASS });
    await b.run();
    expect(b.live.get(writer)?.ProtectedPrincipals).toBe([BREAKGLASS, OPS, DEPLOYER].sort().join(","));
    b.sign({ protected_add: [ASSUMER], block_sets: false });
    const j = await b.run();
    expect(b.live.get(writer)).toMatchObject({
      BlockSets: "no",
      ProtectedPrincipals: [BREAKGLASS, OPS, DEPLOYER, ASSUMER].sort().join(","),
    });
    expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
    expect(j.defend_deployment?.notices).toBeUndefined();
    expect([...new Set(b.applied)]).toEqual([writer]);
    const applied = b.applied.length;
    await b.run();
    expect(b.applied).toHaveLength(applied);
  });

  it("says a signed protection change is not on the stack while the writer does not take it", async () => {
    const b = running(true);
    await b.run();
    b.sign({ protected_add: [ASSUMER] });
    const refused = async () => ({
      ok: false as const,
      refusals: [{ code: "GATE_EXECUTE_PENDING" as const, detail: "x" }],
    });
    const j = await b.run({ defendDeploy: { ...port(b), plan: refused } });
    expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
    expect(j.defend_deployment?.issue).toBeUndefined();
    expect(j.defend_deployment?.notices).toEqual([
      expect.stringMatching(/not on the wardensec-member-defend stack yet \(GATE_EXECUTE_PENDING\)/),
    ]);
    expect(await b.stored()).toBe("applied");
    const unread = await b.run({ defendDeploy: { ...port(b), live: () => Promise.reject(new Error("AccessDenied")) } });
    expect(unread.defend_deployment?.notices).toEqual([expect.stringMatching(/stack could not be read/)]);
    // The next run tries again.
    expect((await b.run()).defend_deployment?.notices).toBeUndefined();
    expect(b.live.get("wardensec-member-defend")?.ProtectedPrincipals).toContain(ASSUMER);
  });

  it.each([undefined, true])(
    "keeps one approver's declined subscription from the others once Defend is on (staged: %s)",
    async (activated) => {
      const b = running(activated);
      await b.run({
        defendDeploy: { ...port(b), subscribed: async () => new Set(CHANNELS.map((c) => c.address.toLowerCase())) },
      });
      expect(await b.stored()).toBe("applied");
      expect(b.subscribed).toEqual([]);
      const tried: string[] = [];
      const subscribe = async (s: ConfirmSubscriptionPlan) => {
        tried.push(s.keeper_id);
        return s.keeper_id !== K1 && (await port(b).subscribe(s, ENABLE));
      };
      const j = await b.run({ defendDeploy: { ...port(b), subscribe } });
      expect(tried).toEqual([K1, K2]);
      expect(b.subscribed.map((s) => s.keeper_id)).toEqual([K2]);
      expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
      expect(j.defend_deployment?.issue).toBeUndefined();
      expect(j.defend_deployment?.notices).toEqual([
        expect.stringContaining(`AWS declined the e-mail subscription for approver ${K1} on the ${CONFIRM_TOPIC}`),
      ]);
      expect(j.plans).toContainEqual(
        expect.objectContaining({ stack: "defend-confirm", refusals: ["GATE_SNS_SUBSCRIPTION_DECLINED"] }),
      );
      expect(await b.stored()).toBe("applied");
      expect(JSON.stringify(j)).not.toMatch(/@example\.com/);
    },
  );

  it.each([undefined, true])(
    "refuses a first enable whose subscription AWS declines (staged: %s)",
    async (activated) => {
      const b = running(activated);
      let calls = 0;
      const j = await b.run({ defendDeploy: { ...port(b), subscribe: async () => ++calls > 1 } });
      expect(calls).toBe(1);
      expect(await b.stored()).toBe("refused");
      expect(j.defend_deployment?.issue?.code).toBe("GATE_SNS_SUBSCRIPTION_DECLINED");
    },
  );

  it("tells a lost approver subscription as a notice, by approver and topic, never by address", async () => {
    const b = running();
    await b.run();
    const left = new Set(["second@example.com"]);
    const j = await b.run({ defendDeploy: { ...port(b), subscribed: async () => left } });
    expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
    expect(j.defend_deployment?.issue).toBeUndefined();
    expect(j.defend_deployment?.notices).toEqual([
      expect.stringContaining(`approver ${K1} is not on the ${CONFIRM_TOPIC}`),
    ]);
    expect(j.pending_attempts).toBeUndefined();
    expect(j.plans).toContainEqual(
      expect.objectContaining({ stack: "defend-confirm", executed: false, refusals: ["GATE_ATTEMPT_UNKNOWN"] }),
    );
    expect(JSON.stringify(j)).not.toMatch(/@example\.com/);
    expect(b.subscribed).toHaveLength(2);
    // Subscribed again, it is not told again.
    expect((await b.run()).defend_deployment?.notices).toBeUndefined();
  });

  it("tells a lost pager subscription the same way", async () => {
    const b = running();
    const pager = async (topic?: string) =>
      topic === PAGER_TOPIC ? new Set<string>() : new Set(CHANNELS.map((c) => c.address.toLowerCase()));
    const base = await b.deps.fold();
    const withFirst = async () =>
      ({ ...base, genesis: { ...base.genesis, owner_channel: { keeper_id: K1 } } }) as never;
    const over = { fold: withFirst, defendDeploy: { ...port(b), subscribed: pager } };
    await b.run(over);
    expect(b.subscribed.map((s) => s.topic)).toEqual([PAGER_TOPIC]);
    const j = await b.run(over);
    expect(j.defend_deployment).toMatchObject({ stacks: "confirmed" });
    expect(j.defend_deployment?.notices).toEqual([
      expect.stringContaining(`approver ${K1} is not on the ${PAGER_TOPIC}`),
    ]);
    expect(j.pending_attempts).toBeUndefined();
  });
});
