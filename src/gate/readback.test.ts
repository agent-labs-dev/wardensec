import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { deploymentSha256, type GenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import { a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { foldWith } from "./__fixtures__/fold.js";
import { GateResponse } from "./api.js";
import type { ApplyResult, StackPlanResult } from "./apply/apply.js";
import { effectiveState } from "./effective.js";
import { createGate, type GateConfig } from "./main.js";
import { explicitDeny, type ReadbackDeps, recordReadback, YES_SHA256 } from "./readback.js";

const G = "a".repeat(64);
const RECORD = a17ReadbackRecord(G) as string;
const yes = { genesis_hash: G, answer_sha256: YES_SHA256 };
const DENY =
  "API: iam:TagRole User: arn:aws:sts::111122223333:assumed-role/Wardensec-Deploy/AWSCloudFormation is not authorized to perform: iam:TagRole on resource: role Wardensec-Hub-ReadOnly with an explicit deny in a service control policy: arn:aws:organizations::999999999999:policy/o-abc123/service_control_policy/p-guard1";

const state = (over: Partial<FoldState> = {}): FoldState =>
  foldWith([], {
    install: { genesis_hash: G, hub_account_id: "111122223333" },
    genesis: { defend: { classes: ["identity"] } },
    a17_readback: false,
    ...over,
  } as unknown as Partial<FoldState>);

function world(o: { state?: FoldState; live?: Record<string, string> | null; apply?: ApplyResult; deny?: string }) {
  const plans: { keeper_params: Record<string, string>; signed: Record<string, string> }[] = [];
  const applied: string[] = [];
  const deps: ReadbackDeps = {
    fold: () => Promise.resolve(o.state ?? state()),
    hubLive: () => Promise.resolve(o.live === undefined ? { A17Readback: "", ProxiedRegions: "eu-west-1" } : o.live),
    hubDerived: (s) =>
      Promise.resolve([
        { stack: "hub", name: "ProxiedRegions", value: "eu-west-1", rows: [] },
        ...(s.a17_readback ? [{ stack: "hub" as const, name: "A17Readback", value: RECORD, rows: [] }] : []),
        { stack: "gate", name: "GenesisHash", value: G, rows: [] },
      ]),
    plan: (r) => {
      plans.push({ keeper_params: { ...r.keeper_params }, signed: { ...r.signed } });
      return Promise.resolve({
        ok: true,
        plan: { plan_sha256: "b".repeat(64), refusals: [] },
      } as unknown as StackPlanResult);
    },
    apply: (sha) => {
      applied.push(sha);
      return Promise.resolve(o.apply ?? ({ ok: true, executed: true } as unknown as ApplyResult));
    },
    denied: () => Promise.resolve(o.deny === undefined ? null : explicitDeny(o.deny)),
  };
  return { deps, plans, applied };
}

const codeOf = (a: GateResponse) => (a.ok ? "ok" : a.refusals[0]?.code);

describe("the A17 readback through the install service", () => {
  it("plans the hub with the readback and every value the bell derives for it, then applies that plan", async () => {
    const w = world({});
    const out = await recordReadback(w.deps, yes);
    expect(out).toEqual({ ok: true, op: "readback", readback_sha256: RECORD });
    expect(GateResponse.safeParse(out).success).toBe(true);
    expect(w.plans).toEqual([
      {
        keeper_params: { ProxiedRegions: "eu-west-1", A17Readback: RECORD },
        signed: {
          ProxiedRegions: createHash("sha256").update("eu-west-1").digest("hex"),
          A17Readback: createHash("sha256").update(RECORD).digest("hex"),
        },
      },
    ]);
    expect(w.applied).toEqual(["b".repeat(64)]);
  });

  it("is write-once: refused when the fold or the hub already holds a readback", async () => {
    const folded = world({ state: state({ a17_readback: true }) });
    expect(codeOf(await recordReadback(folded.deps, yes))).toBe("GATE_READBACK_EXISTS");
    const live = world({ live: { A17Readback: "c".repeat(64) } });
    expect(codeOf(await recordReadback(live.deps, yes))).toBe("GATE_READBACK_EXISTS");
    expect([...folded.plans, ...live.plans]).toEqual([]);
  });

  it("is refused without a first signature, for another one, for an answer but yes, or a genesis with no Defend", async () => {
    const none = world({ state: state({ install: null, genesis: null }) });
    expect(codeOf(await recordReadback(none.deps, yes))).toBe("GATE_READBACK_NO_GENESIS");
    const w = world({});
    expect(codeOf(await recordReadback(w.deps, { ...yes, genesis_hash: "d".repeat(64) }))).toBe(
      "GATE_READBACK_MISMATCH",
    );
    const no = createHash("sha256").update("no").digest("hex");
    expect(codeOf(await recordReadback(w.deps, { ...yes, answer_sha256: no }))).toBe("GATE_READBACK_MISMATCH");
    const plain = world({ state: state({ genesis: { defend: null } } as unknown as Partial<FoldState>) });
    expect(codeOf(await recordReadback(plain.deps, yes))).toBe("GATE_READBACK_MISMATCH");
    expect(w.plans).toEqual([]);
  });

  it("refuses a hub that predates the readback parameter, naming the refresh", async () => {
    const w = world({ live: { ProxiedRegions: "eu-west-1" } });
    const out = await recordReadback(w.deps, yes);
    expect(out.ok ? "" : out.refusals[0]?.detail).toMatch(/warden refresh/);
  });

  it("names the policy and its account when an explicit deny refused the tag", async () => {
    const w = world({
      apply: { ok: false, refusals: [{ code: "GATE_CHANGE_SET_FAILED", detail: "x" }] } as unknown as ApplyResult,
      deny: DENY,
    });
    const out = await recordReadback(w.deps, yes);
    expect(codeOf(out)).toBe("GATE_READBACK_DENIED");
    const detail = out.ok ? "" : (out.refusals[0]?.detail ?? "");
    expect(detail).toContain("arn:aws:organizations::999999999999:policy/o-abc123/service_control_policy/p-guard1");
    expect(detail).toContain("(account 999999999999)");
    expect(detail.length).toBeLessThanOrEqual(1024);
    // A failure that is no explicit deny keeps CloudFormation's own refusal.
    const plain = world({
      apply: { ok: false, refusals: [{ code: "GATE_CHANGE_SET_FAILED", detail: "x" }] } as unknown as ApplyResult,
    });
    expect(codeOf(await recordReadback(plain.deps, yes))).toBe("GATE_CHANGE_SET_FAILED");
    expect(explicitDeny("Resource handler returned message: Rate exceeded")).toBeNull();
    // No policy ARN: no account guessed. Not an organization policy: the guard is not named.
    const caller =
      "User: arn:aws:sts::123456789012:assumed-role/Wardensec-Deploy/x is not authorized to perform: iam:TagRole";
    const unnamed = explicitDeny(`${caller} with an explicit deny in a service control policy`) ?? "";
    expect(unnamed).toContain("a service control policy AWS did not name, so");
    expect(unnamed).not.toContain("123456789012");
    const boundary = explicitDeny(`${caller} with an explicit deny in a permissions boundary`) ?? "";
    expect(boundary).toMatch(/permissions boundary AWS did not name, so the readback was not recorded\.$/);
  });

  it("refuses the legacy answer and rechecks the signed provider facts before applying", async () => {
    const facts = {
      deploy_assumers: [],
      path_access: [],
      path_targets: ["arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend"],
      alarm_targets: ["owner@example.test"],
      concurrency: "shared",
      network: ["vpc-1234567890"],
    } as const satisfies GenesisDeployment["facts"];
    const genesis = {
      defend: { classes: ["identity"], release_keyset_sha256: BUILT_IN_ROOT_SHA256 },
      defend_deployment: { facts, sha256: deploymentSha256(facts) },
    };
    const folded = state({
      genesis,
      license: { state: "valid", features: ["defend"] },
    } as unknown as Partial<FoldState>);
    const w = world({ state: folded });
    const signed = { genesis_hash: G, signed: true } as const;
    expect(codeOf(await recordReadback(w.deps, yes))).toBe("GATE_READBACK_MISMATCH");
    expect(codeOf(await recordReadback(w.deps, signed))).toBe("GATE_PARAM_NOT_READ");
    expect(w.plans).toEqual([]);
    const denied = { ...w.deps, deploymentFacts: () => Promise.reject(new Error("ListUsers denied")) };
    expect(codeOf(await recordReadback(denied, signed))).toBe("GATE_PARAM_NOT_READ");
    expect(w.plans).toEqual([]);
    const withFacts = { ...w.deps, deploymentFacts: async () => facts };
    if (!folded.genesis?.defend) throw new Error("missing Defend fixture");
    const guard = (over: Partial<FoldState>) =>
      recordReadback({ ...withFacts, fold: async () => ({ ...folded, ...over }) }, signed);
    expect(codeOf(await guard({ license: { state: "expired" } }))).toBe("GATE_NEEDS_DEFEND_LICENSE");
    expect(
      codeOf(
        await guard({
          genesis: {
            ...folded.genesis,
            defend: { ...folded.genesis.defend, release_keyset_sha256: "0".repeat(64) },
          },
        }),
      ),
    ).toBe("GATE_READBACK_MISMATCH");
    const principal = "arn:aws:iam::111122223333:user/ops/Lee";
    const resource = "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend";
    const withUser = {
      ...facts,
      path_access: [`${principal} AIDA0000000000000002 ${resource} lambda:UpdateFunctionCode`],
    };
    for (const [before, after] of [
      [facts, withUser],
      [withUser, facts],
    ] as const) {
      const original = { ...genesis, defend_deployment: { facts: before, sha256: deploymentSha256(before) } };
      const inventory = world({
        state: state({ genesis: original, license: folded.license } as unknown as Partial<FoldState>),
      });
      const refusal = await recordReadback({ ...inventory.deps, deploymentFacts: async () => after }, signed);
      expect(codeOf(refusal)).toBe("GATE_READBACK_MISMATCH");
      expect(refusal.ok ? "" : refusal.refusals[0]?.detail).toBe(
        `Access changed for ${principal} on ${resource}; run warden defend readback for the current inventory.`,
      );
      expect(inventory.plans).toEqual([]);
      expect(inventory.applied).toEqual([]);
    }
    const changed = { ...facts, network: ["vpc-0987654321"] };
    let reads = 0;
    expect(
      codeOf(
        await recordReadback(
          {
            ...withFacts,
            deploymentFacts: async () => (++reads === 1 ? facts : changed),
          },
          signed,
        ),
      ),
    ).toBe("GATE_READBACK_MISMATCH");
    expect(reads).toBe(2);
    expect(w.applied).toEqual([]);
    expect(codeOf(await recordReadback(withFacts, signed))).toBe("ok");
    expect(w.applied).toHaveLength(1);
  });

  it("keeps the readback on every later reconcile once the fold holds it", () => {
    const at = Date.parse("2027-04-04T00:00:00Z");
    const held = effectiveState(state({ a17_readback: true }), at).params;
    expect(held).toContainEqual({ stack: "hub", name: "A17Readback", value: RECORD, rows: [] });
    expect(effectiveState(state(), at).params.some((p) => p.name === "A17Readback")).toBe(false);
  });
});

describe("the readback op at the gate's door", () => {
  const config: GateConfig = {
    genesisHash: "",
    authorityBucket: "wardensec-authority-111122223333-abcdefgh-g01",
    releaseBucket: "wardensec-release-111122223333-abcdefgh",
    ownerEmail: "",
    clusterArn: "",
    installedHosting: { hosting: "ecs", hasCluster: false },
    installId: "abcdefgh",
    homeRegion: "eu-west-1",
  };
  const ask = { op: "readback", install_id: "abcdefgh", genesis_hash: G, answer_sha256: YES_SHA256 };

  it("refuses before a first signature, and a request for another install, without calling the port", async () => {
    let called = 0;
    const readback = () => {
      called += 1;
      return Promise.resolve({ ok: true, op: "readback", readback_sha256: RECORD } as GateResponse);
    };
    const empty = { listKeys: () => Promise.resolve([]), get: () => Promise.resolve(null) };
    const pre = createGate({ config, authority: empty, readback });
    expect(codeOf(await pre(ask))).toBe("GATE_READBACK_NO_GENESIS");
    expect(codeOf(await pre({ ...ask, install_id: "nope" }))).toBe("GATE_REQUEST_INVALID");
    expect(codeOf(await pre({ ...ask, extra: 1 }))).toBe("GATE_REQUEST_INVALID");
    expect(called).toBe(0);
  });
});
