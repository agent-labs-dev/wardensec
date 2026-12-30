import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { UNREAD_RETURNS } from "../applier/__fixtures__/returns.js";
import { deploymentApproval } from "../applier/approval.js";
import { applyDeploymentRequest } from "../applier/request.js";
import { policySettingMatches, settingMatches } from "../applier/starting-state.js";
import { canon } from "../authority/kernel/canon.js";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import {
  type ParamsManifest,
  readInstallParams,
  readParamsManifest,
} from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import {
  planGlobalRecon,
  reviewFlowLogPolicy,
  reviewRegionPolicy,
  reviewStackSetting,
} from "../console/authority/deployment-setting.js";
import { computePolicyEffect } from "../console/authority/effect-draft.js";
import { paramsForm } from "../console/authority/params-form.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  HUB_DEPLOYMENT_ARCHIVES,
} from "../install/deployment-intent.js";
import { read } from "../install/values-sources.js";
import { SIGNED_MODEL_FIELDS } from "../model/scanner-route.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import { DAY, iso, keeperId, Ledger, MIN, newKey, ORIGIN, RP_ID } from "../testing/authority-ledger.js";
import { testLicense } from "../testing/authority-run.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import type { GatePlan } from "./apply/apply.js";
import { keeperRestores, signedState } from "./apply/carry.js";
import { deriveParam, FIXED_AFTER_GENESIS, type ParamsInput, planParams, valueSha256 } from "./apply/params.js";
import { type SweepDeps, sweepExpiry } from "./apply/sweep.js";
import { deploymentRecordKey, deploymentStatusFor, keeperDeploymentRequests } from "./keeper-deployments.js";
import { signedRecordWriterParams } from "./writer-params.js";

it("keeps an approval pending while a same-name member operation is unconfirmed", () => {
  const approval = sha("approved");
  const name = "wardensec-member-defend";
  const member = (instance_region: string): DeploymentIntent => ({
    v: 2,
    account: "111122223333",
    region: "eu-west-1",
    install_id: "abcd2345",
    target: {
      kind: "member-instances",
      name,
      accounts: ["222222222222"],
      instance_region,
      stackset_id: "wardensec-member-defend:01234567-0000-4000-8000-000000000abc",
    },
    release_sha256: sha("release"),
    template_sha256: sha("template"),
    before_sha256: sha("before"),
    nonce: sha("nonce"),
    parameters: { DefendEnabled: "yes" },
    code: {},
  });
  const first = deploymentRecordKey(approval, member("us-east-1"));
  const second = deploymentRecordKey(approval, member("eu-west-1"));
  const progress = new Map<string, "pending" | "applied">([
    [first, "pending"],
    [second, "applied"],
  ]);
  expect(deploymentStatusFor(progress, approval, name)).toBe("pending");
  expect(deploymentStatusFor(progress, approval, "wardensec-hub")).toBeUndefined();
  progress.set(deploymentRecordKey(sha("other"), member("eu-west-1")), "pending");
  progress.set(first, "applied");
  expect(deploymentStatusFor(progress, approval, name)).toBe("applied");
  const hub = deploymentRecordKey(approval, {
    ...member("eu-west-1"),
    target: { kind: "stack", name: "wardensec-hub" },
  });
  progress.set(hub, "pending");
  expect(deploymentStatusFor(progress, approval, name)).toBe("pending");
});

// Parameters. The gate classes every template parameter by the ADOPTED release's signed params.json, so a release
// cannot reclass its own widening parameter; a parameter new in the target is keeper and widens until the target is
// effectively adopted (GATE_PARAM_NEW); one the target's params.json does not class is GATE_PARAM_UNCLASSED. A derived
// value comes from the gate's own reads and ignores the caller; a read that fails refuses the plan with no default. A
// keeper value must equal the newest effective signed value; otherwise it is `proposed`, the plan needs install.params
// and is not executable. Before genesis the target's own file is used and a keeper value is `pre_genesis`.

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

type Entry = { class: "derived" | "keeper"; effect: string; public?: boolean };
function manifest(params: Record<string, Entry>, file = "wardensec-hub.yaml"): ParamsManifest {
  const templates: Record<string, Record<string, Json>> = {
    [file]: Object.fromEntries(
      Object.entries(params).map(([n, e]) => [
        n,
        { class: e.class, effect: e.effect, because: "a reason", public: e.public ?? true },
      ]),
    ),
  };
  const m = readParamsManifest({
    v: 1,
    widening: [],
    time_boxed: ["GateBootstrap"],
    never_replace: {},
    templates,
  } as unknown as Parameters<typeof readParamsManifest>[0]);
  if (m === null) throw new Error("fixture params.json does not read");
  return m;
}

function template(params: Record<string, { Default?: string }>): Json {
  return {
    Parameters: Object.fromEntries(Object.entries(params).map(([n, p]) => [n, { Type: "String", ...p }])),
    Resources: { Topic: { Type: "AWS::SNS::Topic" } },
  } as Json;
}

const ADOPTED = manifest({
  AlertEmail: { class: "keeper", effect: "widens" },
  StateBucketName: { class: "derived", effect: "neutral" },
  PagerEndpoint: { class: "keeper", effect: "quiets", public: false },
});

function input(over: Partial<ParamsInput> = {}): ParamsInput {
  return {
    stack: "hub",
    template: template({ AlertEmail: {}, StateBucketName: {}, PagerEndpoint: { Default: "" } }),
    target: ADOPTED,
    adopted: ADOPTED,
    targetAdopted: false,
    mode: "signed",
    requested: { AlertEmail: "ops@example.com" },
    live: null,
    derive: (name) => (name === "StateBucketName" ? read("state-bucket") : { ok: false, notRead: `not read: ${name}` }),
    signed: (name) => (name === "AlertEmail" ? sha("ops@example.com") : name === "PagerEndpoint" ? sha("") : null),
    ...over,
  };
}

describe("D-G4 parameters", () => {
  it.each(["pre_genesis", "signed"] as const)("keeps both model lists empty in a %s hub plan", (mode) => {
    const names = ["AgentModelArns", "AgentRoutedModelArns"];
    const target = manifest(Object.fromEntries(names.map((name) => [name, { class: "derived", effect: "widens" }])));
    const i = input({
      mode,
      target,
      adopted: target,
      targetAdopted: true,
      derivedFromRequest: true,
      template: template(Object.fromEntries(names.map((name) => [name, { Default: "" }]))),
      live: Object.fromEntries(names.map((name) => [name, "old"])),
      requested: {},
      derive: () => read("old"),
    });
    const planned = planParams(i);
    expect(planned.ok && planned.values).toEqual(names.map((name) => ({ name, value: "" })));
    for (const name of names) expect(planParams({ ...i, requested: { [name]: "old" } }).ok).toBe(false);
  });

  it("keeps every installed lane parameter empty until the adopted gate derives it", () => {
    const names = ["Lead", "Triage", "Hunt", "Refuter"]
      .flatMap((lane) => SIGNED_MODEL_FIELDS.map((field) => `ModelLane${lane}${field}`))
      .sort();
    const target = manifest(Object.fromEntries(names.map((name) => [name, { class: "derived", effect: "widens" }])));
    const i = input({
      mode: "signed",
      target,
      adopted: target,
      targetAdopted: true,
      derivedFromRequest: true,
      template: template(Object.fromEntries(names.map((name) => [name, { Default: "" }]))),
      requested: {},
      derive: (name) => read(`verified ${name}`),
    });
    const pre = planParams({ ...i, mode: "pre_genesis" });
    expect(pre.ok && pre.values).toEqual(names.map((name) => ({ name, value: "" })));
    const founded = planParams(i);
    expect(founded.ok && founded.values).toEqual(names.map((name) => ({ name, value: `verified ${name}` })));
    for (const name of names) {
      for (const mode of ["signed", "pre_genesis"] as const) {
        expect(planParams({ ...i, mode, requested: { [name]: "unsigned" } }).ok).toBe(false);
      }
    }
  });

  it("passes signed approver values and derived values the install service read itself", () => {
    const r = planParams(input());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.values).toEqual([
      { name: "AlertEmail", value: "ops@example.com" },
      { name: "PagerEndpoint", value: "" },
      { name: "StateBucketName", value: "state-bucket" },
    ]);
    expect(r.lines.map((l) => [l.name, l.status])).toEqual([
      ["AlertEmail", "signed"],
      ["PagerEndpoint", "signed"],
      ["StateBucketName", "derived"],
    ]);
    expect(r.needs).toEqual([]);
    expect(r.blockers).toEqual([]);
    expect(r.new_params).toEqual([]);
  });

  it("ignores a caller's value for a derived parameter", () => {
    const r = planParams(input({ requested: { AlertEmail: "ops@example.com", StateBucketName: "attacker-bucket" } }));
    expect(r.ok && r.values.find((v) => v.name === "StateBucketName")?.value).toBe("state-bucket");
  });

  it("refuses a derived read that fails, with no default", () => {
    const r = planParams(input({ derive: () => ({ ok: false, notRead: "not read: output hub StateBucket" }) }));
    expect(r).toEqual({
      ok: false,
      refusals: [{ code: "GATE_PARAM_NOT_READ", detail: "StateBucketName: not read: output hub StateBucket" }],
    });
  });

  it("marks an approver value that differs from the signed one proposed and not executable", () => {
    const r = planParams(input({ requested: { AlertEmail: "new@example.com" } }));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const line = r.lines.find((l) => l.name === "AlertEmail");
    expect(line).toMatchObject({ status: "proposed", value_sha256: sha("new@example.com"), shown: "new@example.com" });
    expect(r.needs).toEqual(["install.params"]);
    expect(r.blockers.map((b) => b.code)).toEqual(["GATE_PARAM_UNSIGNED"]);
    // The detail names the parameter and both hashes, never the caller's value.
    expect(r.blockers[0]?.detail).not.toContain("new@example.com");
  });

  it("shows a non-public approver value only by its hash", () => {
    const r = planParams(input({ requested: { AlertEmail: "ops@example.com", PagerEndpoint: "https://x.test/p" } }));
    expect(r.ok && r.lines.find((l) => l.name === "PagerEndpoint")).toMatchObject({ status: "proposed", shown: null });
  });

  it("takes an unrequested approver value from the live stack before the template default", () => {
    const r = planParams(input({ requested: {}, live: { AlertEmail: "ops@example.com", PagerEndpoint: "" } }));
    expect(r.ok && r.lines.every((l) => l.status !== "proposed")).toBe(true);
    const none = planParams(input({ requested: {}, live: null }));
    expect(none).toEqual({
      ok: false,
      refusals: [
        { code: "GATE_PARAM_NOT_READ", detail: "AlertEmail: not read: no value requested, live or defaulted" },
      ],
    });
  });

  it("classes by the adopted params.json: a release cannot reclass its own widening parameter", () => {
    const target = manifest({
      AlertEmail: { class: "derived", effect: "neutral" },
      StateBucketName: { class: "derived", effect: "neutral" },
      PagerEndpoint: { class: "keeper", effect: "quiets", public: false },
    });
    const r = planParams(input({ target, requested: { AlertEmail: "evil@example.com" } }));
    expect(r.ok && r.lines.find((l) => l.name === "AlertEmail")).toMatchObject({
      class: "keeper",
      effect: "widens",
      status: "proposed",
    });
  });

  it("classes a parameter new in the target approver and widening until the target is effectively adopted", () => {
    const tpl = template({ AlertEmail: {}, StateBucketName: {}, PagerEndpoint: { Default: "" }, NewKnob: {} });
    const target = manifest({
      AlertEmail: { class: "keeper", effect: "widens" },
      StateBucketName: { class: "derived", effect: "neutral" },
      PagerEndpoint: { class: "keeper", effect: "quiets", public: false },
      NewKnob: { class: "derived", effect: "neutral" },
    });
    const r = planParams(
      input({
        template: tpl,
        target,
        requested: { AlertEmail: "ops@example.com", NewKnob: "on" },
        derive: (n) => (n === "NewKnob" ? read("derived-on") : read("state-bucket")),
      }),
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.new_params).toEqual(["NewKnob"]);
    expect(r.lines.find((l) => l.name === "NewKnob")).toMatchObject({
      class: "keeper",
      effect: "widens",
      new: true,
      status: "proposed",
      value_sha256: sha("on"),
    });
    // Once the target is effectively adopted, its own class holds.
    const adopted = planParams(
      input({
        template: tpl,
        target,
        targetAdopted: true,
        adopted: target,
        requested: { AlertEmail: "ops@example.com" },
        derive: (n) => (n === "NewKnob" ? read("derived-on") : read("state-bucket")),
      }),
    );
    expect(adopted.ok && adopted.new_params).toEqual([]);
    expect(adopted.ok && adopted.lines.find((l) => l.name === "NewKnob")?.status).toBe("derived");
  });

  it("refuses a template parameter the target's params.json does not class", () => {
    const r = planParams(input({ template: template({ AlertEmail: {}, StateBucketName: {}, Ghost: {} }) }));
    expect(r.ok).toBe(false);
    expect(!r.ok && r.refusals).toContainEqual({
      code: "GATE_PARAM_UNCLASSED",
      detail: "Ghost is not classed by the target's params.json for wardensec-hub.yaml",
    });
  });

  it("refuses a request naming a parameter the template does not declare, without echoing it", () => {
    const r = planParams(input({ requested: { AlertEmail: "ops@example.com", Injected: "x" } }));
    expect(r).toEqual({
      ok: false,
      refusals: [
        { code: "GATE_REQUEST_INVALID", detail: "the request names a parameter the template does not declare" },
      ],
    });
  });

  it("refuses after the first signature when the adopted params.json is not held", () => {
    const r = planParams(input({ adopted: null }));
    expect(r).toEqual({
      ok: false,
      refusals: [{ code: "GATE_PARAM_NOT_READ", detail: "not read: the adopted release's params.json" }],
    });
    expect(planParams(input({ target: null })).ok).toBe(false);
  });

  it("before the first signature uses the target's own file and takes approver values as pre_genesis", () => {
    const target = manifest({
      AlertEmail: { class: "keeper", effect: "widens" },
      StateBucketName: { class: "derived", effect: "neutral" },
      PagerEndpoint: { class: "keeper", effect: "quiets", public: false },
    });
    const r = planParams(input({ mode: "pre_genesis", adopted: null, target, signed: () => null }));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.lines.filter((l) => l.class === "keeper").map((l) => l.status)).toEqual(["pre_genesis", "pre_genesis"]);
    expect(r.needs).toEqual([]);
    expect(r.new_params).toEqual([]);
  });

  it("GenesisCommitment: 64 hex before the first signature, never a default, and never changed after the first signature", () => {
    const target = manifest({ GenesisCommitment: { class: "keeper", effect: "widens" } });
    const tpl = template({ GenesisCommitment: { Default: "" } });
    const pre = (requested: Record<string, string>) =>
      planParams(input({ mode: "pre_genesis", adopted: null, target, template: tpl, requested, signed: () => null }));
    expect(pre({})).toEqual({
      ok: false,
      refusals: [
        { code: "GATE_PARAM_NOT_READ", detail: "GenesisCommitment: not read: the operator's setup code commitment" },
      ],
    });
    expect(pre({ GenesisCommitment: "zz" }).ok).toBe(false);
    expect(pre({ GenesisCommitment: "a".repeat(64) }).ok).toBe(true);
    const post = planParams(
      input({ target, adopted: target, template: tpl, requested: { GenesisCommitment: "b".repeat(64) } }),
    );
    expect(post).toEqual({
      ok: false,
      refusals: [
        { code: "GATE_PARAM_UNSIGNED", detail: "GenesisCommitment does not change after the first signature" },
      ],
    });
  });

  it("D-G11: refuses a planned SSM-typed parameter value outside /aws/service/", () => {
    const tpl = {
      Parameters: { Ami: { Type: "AWS::SSM::Parameter::Value<String>", Default: "/aws/service/x" } },
      Resources: { Topic: { Type: "AWS::SNS::Topic" } },
    } as Json;
    const target = manifest({ Ami: { class: "keeper", effect: "widens" } });
    const plan = (Ami: string) =>
      planParams(input({ mode: "pre_genesis", adopted: null, target, template: tpl, requested: { Ami } }));
    expect(plan("/aws/service/eks/ami").ok).toBe(true);
    expect(plan("/team/secret")).toEqual({
      ok: false,
      refusals: [
        { code: "GATE_TEMPLATE_SHAPE", detail: "Ami is an SSM-typed parameter given a value outside /aws/service/" },
      ],
    });
  });

  it("hashes values as the kernel's install.params does", () => {
    expect(valueSha256("ops@example.com")).toBe(sha("ops@example.com"));
  });
});

describe("D-G4 derived values from the install service's own reads", () => {
  const env = (n: unknown) => ({
    context: { region: "eu-west-1", accountId: "111122223333" },
    outputs: {},
    estate: n === undefined ? {} : { "lambda.unreservedConcurrency": read(n) },
    release: {},
    keeper: {},
    docs: {},
  });

  it("ReserveConcurrency is yes only when 101 or more stay unreserved, as Lambda requires", () => {
    expect(deriveParam(env(100))("ReserveConcurrency")).toEqual({ ok: true, value: "no" });
    expect(deriveParam(env(101))("ReserveConcurrency")).toEqual({ ok: true, value: "yes" });
    expect(deriveParam(env(11))("ReserveConcurrency")).toEqual({ ok: true, value: "no" });
    expect(deriveParam(env(undefined))("ReserveConcurrency").ok).toBe(false);
  });

  it("a parameter with no source is not read", () => {
    expect(deriveParam(env(5))("NoSuchParameter")).toMatchObject({ ok: false });
  });
});

// the sweep reverts an expired time-boxed value. The fold already holds the narrower signed value; the live stack still
// runs the wider one. The revert plan goes through planParams like any other, and reads `signed`.
describe("D-G5 scheduled check: expired time-boxed values", () => {
  const BOOT = manifest({
    GateBootstrap: { class: "keeper", effect: "widens" },
    AlertEmail: { class: "keeper", effect: "widens" },
  });
  const TPL = template({ GateBootstrap: { Default: "no" }, AlertEmail: {} });
  const LIVE = { GateBootstrap: "yes", AlertEmail: "ops@example.com" };

  function world(signedBoot: string) {
    const applied: string[] = [];
    const planned: { requested: Record<string, string>; lines: [string, string][]; needs: readonly string[] }[] = [];
    const deps: SweepDeps = {
      stacks: async () => [{ stack: "hub", live: LIVE, template: TPL }],
      adopted_release_sha256: "a".repeat(64),
      timeBoxed: ["GateBootstrap"],
      signed: (_s, name) =>
        name === "GateBootstrap" ? sha(signedBoot) : name === "AlertEmail" ? sha("ops@example.com") : null,
      plan: async (r) => {
        await Promise.resolve();
        const p = planParams(
          input({
            template: TPL,
            target: BOOT,
            adopted: BOOT,
            requested: { ...r.keeper_params },
            live: LIVE,
            signed: (name) => deps.signed("hub", name),
          }),
        );
        if (!p.ok) return { ok: false, refusals: p.refusals };
        planned.push({
          requested: { ...r.keeper_params },
          lines: p.lines.map((l) => [l.name, l.status]),
          needs: p.needs,
        });
        const refusals = [...p.blockers];
        return { ok: true, plan: { plan_sha256: "f".repeat(64), refusals } as unknown as GatePlan };
      },
      apply: async (h) => {
        await Promise.resolve();
        applied.push(h);
        return { ok: true, plan_sha256: h, executed: true, change_set_arn: "arn" };
      },
    };
    return { deps, applied, planned };
  }

  it("plans an expired value back to its signed, narrower default and applies it with no record", async () => {
    const w = world("no");
    const r = await sweepExpiry(w.deps);
    expect(w.planned).toEqual([
      {
        requested: { GateBootstrap: "no" },
        lines: [
          ["AlertEmail", "signed"],
          ["GateBootstrap", "signed"],
        ],
        needs: [],
      },
    ]);
    expect(w.applied).toEqual(["f".repeat(64)]);
    expect(r).toEqual({
      reverts: [{ stack: "hub", params: ["GateBootstrap"], plan_sha256: "f".repeat(64), applied: true }],
      issues: [],
    });
  });

  it("leaves a value still in force alone", async () => {
    const w = world("yes");
    expect(await sweepExpiry(w.deps)).toEqual({ reverts: [], issues: [] });
    expect(w.applied).toEqual([]);
  });

  it("never invents a value: a signed value that is not the template default is reported, not planned", async () => {
    const w = world("maybe");
    const r = await sweepExpiry(w.deps);
    expect(w.planned).toEqual([]);
    expect(w.applied).toEqual([]);
    expect(r.issues.map((i) => i.code)).toEqual(["GATE_PARAM_NOT_READ"]);
  });
});

// End to end: Install › Parameters drafts the change, a keeper signs it, the ledger makes it effective, and the next
// plan carries the new value as signed with no GATE_PARAM_UNSIGNED blocker. Until it is effective the same value is
// proposed and blocks.
describe("install.params from Install › Parameters to the install service's plan", () => {
  const RELEASE = "a".repeat(64);
  const PARAMS = new Uint8Array(
    Buffer.from(
      `${JSON.stringify({
        v: 1,
        widening: ["NoticeEmail", "SessionHours"],
        time_boxed: ["GateBootstrap"],
        never_replace: {},
        templates: {
          "wardensec-base.yaml": {
            InstallerPrincipals: { class: "keeper", effect: "widens", because: "a reason", public: true },
          },
          "wardensec-hub.yaml": {
            NoticeEmail: { class: "keeper", effect: "widens", because: "a reason", public: true },
            ReconEnabled: { class: "keeper", effect: "neutral", because: "a reason", public: true },
            StateBucketName: { class: "derived", effect: "neutral", because: "a reason", public: true },
            PagerEndpoint: { class: "keeper", effect: "quiets", because: "a reason", public: false },
            // GenesisCommitment is the hub template's (the seals are keyed by stack).
            GenesisCommitment: { class: "keeper", effect: "widens", because: "a reason", public: true },
          },
          "wardensec-gate.yaml": {
            OwnerEmail: { class: "keeper", effect: "neutral", because: "a reason", public: true },
          },
          "wardensec-edge.yaml": {
            SessionHours: { class: "keeper", effect: "widens", because: "a reason", public: true },
          },
        },
      })}\n`,
    ),
  );
  const PARAMS_SHA = sha(Buffer.from(PARAMS).toString("utf8"));
  const K1 = keeperId(1);
  function ledger(licensed = false, recon = false, homeRegion?: string, generation = 1) {
    const L = new Ledger();
    L.generation = generation;
    const key = newKey(K1);
    L.genesis([key], undefined, {
      ...(licensed
        ? { license: testLicense({ hub: L.account, issued: L.t - DAY, expires: L.t + 90 * DAY, features: ["watch"] }) }
        : {}),
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        ...(homeRegion
          ? { hub: { account_id: L.account, home_region: homeRegion, cluster_arn: null, install_id: L.instance } }
          : {}),
        release: { version: "1.0.0", release_sha256: RELEASE, kernel_sha256: "b".repeat(64), seq: 1 },
        params: [
          { stack: "edge", name: "SessionHours", value_sha256: sha("8"), shown: "8" },
          { stack: "gate", name: "OwnerEmail", value_sha256: sha("ops@example.com"), shown: "ops@example.com" },
          { stack: "hub", name: "NoticeEmail", value_sha256: sha("ops@example.com"), shown: "ops@example.com" },
          { stack: "hub", name: "PagerEndpoint", value_sha256: sha(""), shown: "" },
          ...(recon ? [{ stack: "hub", name: "ReconEnabled", value_sha256: sha("yes"), shown: "yes" }] : []),
        ],
        accepted_gaps: [],
      },
    });
    const trust = {
      models: [],
      release: { release_sha256: RELEASE, kernel_sha256: "b".repeat(64), params_sha256: PARAMS_SHA },
      manifests: new Map([[PARAMS_SHA, PARAMS]]),
    };
    return { L, key, trust, run: () => fold(L.input({ trust }), L.now()) };
  }
  const manifestOf = () => readParamsManifest(manifestJson(PARAMS)) as ParamsManifest;

  it.each(["keeper", "missing", "derived", "private", "time-boxed"] as const)(
    "projects only signed administrator values permitted by the adopted base manifest (%s)",
    async (kind) => {
      const { L, key, trust, run } = ledger();
      const name = "InstallerPrincipals";
      const shown = "arn:aws:iam::111122223333:role/Ops";
      const change = { stack: "base", name, before_sha256: sha(""), after_sha256: sha(shown), shown, effect: "widens" };
      const record = L.put(
        "install.params",
        K1,
        { release_sha256: RELEASE, changes: [change], expires: null },
        { key },
      );
      L.wait(4 * DAY);
      const state = run();
      expect(state.decisions.find((d) => d.body_sha256 === record.body_sha256)).toMatchObject({ status: "applied" });
      const manifest = manifestOf();
      const entry = {
        class: kind === "derived" ? ("derived" as const) : ("keeper" as const),
        public: kind !== "private",
        effect: "widens" as const,
      };
      const templates = new Map(manifest.templates);
      templates.set("wardensec-base.yaml", new Map(kind === "missing" ? [] : [[name, entry]]));
      const store = new MemoryGateStore(() => L.t);
      const live = vi.fn(async () => null);
      const result = await signedRecordWriterParams(
        state,
        L.input({ trust }),
        false,
        store,
        async () => ({ ...manifest, templates, time_boxed: kind === "time-boxed" ? [name] : [] }),
        live,
      );
      const values = result.state.install_records.params.filter((row) => row.stack === "base");
      expect(live).not.toHaveBeenCalled();
      expect(keeperDeploymentRequests(result.state, L.input({ trust }))).toEqual([]);
      if (kind === "keeper") {
        expect(result.refusals).toEqual([]);
        expect(values).toEqual([
          { stack: "base", name, value_sha256: sha(shown), shown, by: record.body_sha256, until_ms: null },
        ]);
        expect(store.keys("gate/refusals/")).toEqual([]);
      } else {
        expect(values).toEqual([]);
        expect(result.refusals).toMatchObject([{ refusal: "GATE_PARAM_UNSUPPORTED" }]);
      }
    },
  );

  it("retirement revokes an unused signed deployment after removal starts and after its window ends", () => {
    const { L, key, run, trust } = ledger();
    const form = paramsForm(
      run(),
      RELEASE,
      manifestOf(),
      {
        stack: "hub",
        name: "NoticeEmail",
        value: "pager@example.com",
        before: sha("ops@example.com"),
        hours: null,
      },
      new Set(["hub"]),
    );
    if (!form.ok) throw new Error(form.refusal);
    const intents = ["a".repeat(64)];
    const approval = L.put(
      "install.params",
      K1,
      {
        ...JSON.parse(form.fields),
        deployment_intents_sha256: deploymentIntentSetSha256(intents),
      },
      { key },
    );
    const start = L.t + 4 * DAY;
    const end = start + 2 * DAY;
    L.put(
      "install.decommission",
      K1,
      {
        release_sha256: RELEASE,
        reason: "retire",
        not_before: iso(start),
        expires: iso(end),
      },
      { key },
    );
    const check = (at: number) =>
      deploymentApproval(L.input({ trust }), { early: at, late: at }, approval.body_sha256, intents);
    expect(check(start - MIN)?.intents).toEqual(new Set(intents));
    expect(check(start + MIN)).toBeNull();
    expect(check(end + MIN)).toBeNull();
  });

  it.each([
    ["hub", 1, "01"],
    ["hub", 2, "02"],
    ["hub", 2, "01"],
    ["hub", 2, "03"],
    ["edge", 1, null],
    ["gate", 1, null],
  ] as const)(
    "routes a console-signed %s setting on ledger generation %i with stack generation %s",
    async (stack, generation, requested) => {
      const isEdge = stack === "edge";
      const isGate = stack === "gate";
      const parameter = isEdge ? "SessionHours" : isGate ? "OwnerEmail" : "NoticeEmail";
      const before = isEdge ? "8" : "ops@example.com";
      const after = isEdge ? "12" : "pager@example.com";
      const { L, key, run, trust } = ledger(false, false, undefined, generation);
      const form = paramsForm(
        run(),
        RELEASE,
        manifestOf(),
        {
          stack,
          name: parameter,
          value: after,
          before: sha(before),
          hours: null,
        },
        new Set([stack]),
      );
      if (!form.ok) throw new Error(form.refusal);
      const fields = JSON.parse(form.fields);
      const settings = readInstallParams(fields);
      if (settings === null) throw new Error("invalid settings form");
      const scope = { account: L.account, installId: L.instance, region: "us-east-1" };
      const parameters = {
        InstallId: scope.installId,
        ...(requested === null ? {} : { AuthorityGeneration: requested }),
        ...(isGate
          ? {
              GateBootstrap: "no",
              GateZipKey: "stock",
              GateZipSha256: sha("wardensec-gate.zip"),
              GateZipVersion: "pinned-gate",
            }
          : { Release: "1.0.0" }),
        [parameter]: before,
        ...(isEdge ? {} : { OptionalChecks: "no" }),
        ...(isEdge ? { SignerSignedKey: `code/${"a".repeat(64)}`, SignerCodeVersion: "pinned-code" } : {}),
      };
      const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-${stack}/id`;
      const bytes = Buffer.from(
        JSON.stringify({
          Parameters: Object.fromEntries(Object.keys(parameters).map((key) => [key, { Type: "String" }])),
          ...(isEdge || isGate
            ? {}
            : {
                Mappings: { Options: { "us-east-1": { Checks: "yes" } } },
                Conditions: {
                  HasChecks: {
                    "Fn::Equals": [
                      { Ref: "OptionalChecks" },
                      { "Fn::FindInMap": ["Options", { Ref: "AWS::Region" }, "Checks"] },
                    ],
                  },
                },
              }),
          Resources: isEdge
            ? { SignerFunction: { Type: "AWS::Lambda::Function" } }
            : isGate
              ? { GateFunction: { Type: "AWS::Lambda::Function" } }
              : {
                  NotaryFunction: { Type: "AWS::Lambda::Function" },
                  ChecksFunction: { Type: "AWS::Lambda::Function", Condition: "HasChecks" },
                },
        }),
      );
      const name = `wardensec-${stack}.yaml`;
      const canonSha = sha(canonicalJson(parseTemplateStrict(bytes)));
      const release = {
        release_sha256: RELEASE,
        text: {
          release: "1.0.0",
          canon: [{ name, sha256: canonSha }],
          files: [
            { name, sha256: sha(bytes.toString()), bytes: bytes.length },
            ...(isEdge
              ? ["wardensec-signer.zip"]
              : isGate
                ? ["wardensec-gate.zip"]
                : Object.values(HUB_DEPLOYMENT_ARCHIVES)
            ).map((name) => ({
              name,
              sha256: sha(name),
            })),
          ],
        },
      } as unknown as VerifiedRelease;
      const cfn = {
        describeStacks: vi.fn().mockResolvedValue({
          next: null,
          items: [
            {
              stackId,
              stackStatus: "UPDATE_COMPLETE",
              parameters: Object.entries(parameters).map(([key, value]) => ({ key, value })),
            },
          ],
        }),
      };
      const intent = await reviewStackSetting(cfn, scope, release, settings, bytes);
      if (intent === null) throw new Error("deployment review refused");
      expect(intent.code).toEqual(
        isEdge
          ? { SignerFunction: sha("wardensec-signer.zip") }
          : isGate
            ? { GateFunction: sha("wardensec-gate.zip") }
            : { NotaryFunction: sha("wardensec-notary.zip") },
      );
      const intentHash = deploymentIntentSha256(intent);
      const warrant = {
        ...fields,
        deployment_intent: intent,
        deployment_intents_sha256: deploymentIntentSetSha256([intentHash]),
      };
      L.put("install.params", K1, warrant, { key });
      expect(keeperDeploymentRequests(run(), L.input({ trust }))).toEqual([]);
      L.wait(4 * DAY);
      const [request] = keeperDeploymentRequests(run(), L.input({ trust }));
      if (!request) throw new Error("no current signed deployment request");
      const apply = vi.fn().mockResolvedValue("applied");
      const ports = {
        ...scope,
        readLedger: () => Promise.resolve({ input: L.input({ trust }), now: L.now() }),
        returns: UNREAD_RETURNS,
        verifiedRelease: () => Promise.resolve(release),
        template: () => Promise.resolve({ bytes, version: "pinned" }),
        verifiedCode: () => Promise.resolve(intent.code),
        pagerRefusal: async () => null,
        settingsMatch: (
          review: typeof intent,
          _template: unknown,
          changes: NonNullable<ReturnType<typeof readInstallParams>>["changes"],
        ) =>
          Promise.resolve(
            settingMatches({ parameters, stack_id: stackId, template_sha256: canonSha }, review, canonSha, changes),
          ),
        claim: async (_intent: typeof intent, _hash: string, commit: () => Promise<void>) => {
          await commit();
          return "applied" as const;
        },
        apply,
      };
      if (requested !== null && Number(requested) !== generation) {
        await expect(applyDeploymentRequest(ports, request)).resolves.toEqual({
          ok: false,
          code: "APPLIER_GENERATION_UNAVAILABLE",
        });
        expect(apply).not.toHaveBeenCalled();
        return;
      }
      await expect(applyDeploymentRequest(ports, request)).resolves.toEqual({ ok: true });
      await expect(
        applyDeploymentRequest(ports, {
          ...request,
          intent: canon({ ...intent, parameters: { ...intent.parameters, [parameter]: "unexpected" } }),
        }),
      ).resolves.toMatchObject({ ok: false, code: "APPLIER_INTENT_MISMATCH" });
      const outsider = ledger(false, false, undefined, generation);
      const invalid = outsider.L.put("install.params", K1, warrant, { key: newKey(K1) });
      outsider.L.wait(4 * DAY);
      await expect(
        applyDeploymentRequest(
          {
            ...ports,
            readLedger: () =>
              Promise.resolve({ input: outsider.L.input({ trust: outsider.trust }), now: outsider.L.now() }),
          },
          {
            ...request,
            approval_sha256: invalid.body_sha256,
          },
        ),
      ).resolves.toMatchObject({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
      expect(apply).toHaveBeenCalledTimes(1);
    },
  );
  it("applies the flow-log sensor only against its signed tuple and retains the existing bucket", async () => {
    const { L, key, run, trust } = ledger(true);
    const scope = { account: L.account, installId: L.instance, region: "us-east-1" };
    const name = "wardensec-hub.yaml";
    const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`;
    const parameters = { InstallId: scope.installId, Release: "1.0.0", FlowLogsSensor: "off", FlowLogBucket: "kept" };
    const bytes = Buffer.from(
      canonicalJson(template(Object.fromEntries(Object.keys(parameters).map((name) => [name, {}])))),
    );
    const canonHash = sha(canonicalJson(parseTemplateStrict(bytes)));
    const release = {
      release_sha256: RELEASE,
      text: {
        release: parameters.Release,
        canon: [{ name, sha256: canonHash }],
        files: [{ name, sha256: sha(bytes.toString()), bytes: bytes.length }],
      },
    } as unknown as VerifiedRelease;
    const cfn = {
      describeStacks: vi.fn().mockResolvedValue({
        next: null,
        items: [
          {
            stackId,
            stackStatus: "UPDATE_COMPLETE",
            parameters: Object.entries(parameters).map(([key, value]) => ({ key, value })),
          },
        ],
      }),
    };
    const verdict = computePolicyEffect(
      run(),
      {
        change: { key: "sensors.flowlogs", op: "set", value: { on: true, regions: [], max_gb_per_run: 20 } },
        expires: null,
        ceiling: null,
        basis: null,
      },
      new Date(L.t),
    );
    if (!verdict.ok) throw new Error(verdict.refusal);
    const deployment = await reviewFlowLogPolicy(cfn, scope, release, bytes, verdict.effect);
    if (deployment === null) throw new Error("no network sensor review");
    const fields = { ...verdict.effect.fields, reason: "Turn on the network sensor." };
    const ordinary = L.put("policy.change", K1, fields, { key });
    const tuple = (deployment as unknown as { apply: [DeploymentIntent] }).apply[0];
    L.wait(4 * DAY);
    expect(keeperDeploymentRequests(run(), L.input({ trust }), L.t)).toEqual([]);
    expect(
      deploymentApproval(L.input({ trust }), L.now(), ordinary.body_sha256, [deploymentIntentSha256(tuple)], tuple),
    ).toBeNull();
    const signed = ledger(true);
    expect(keeperDeploymentRequests(signed.run(), signed.L.input({ trust }), signed.L.t)).toEqual([]);
    const record = signed.L.put("policy.change", K1, { ...fields, stack_deployment: deployment }, { key: signed.key });
    signed.L.wait(4 * DAY);
    const [request] = keeperDeploymentRequests(signed.run(), signed.L.input({ trust }), signed.L.t);
    if (!request) {
      const { status, degraded, degraded_cause, decisions, refused } = signed.run();
      throw new Error(JSON.stringify({ status, degraded, degraded_cause, decisions, refused }));
    }
    expect(request.approval_sha256).toBe(record.body_sha256);
    let live = { ...parameters };
    const apply = vi.fn().mockImplementation((intent: DeploymentIntent) => {
      live = { ...intent.parameters } as typeof live;
      return Promise.resolve("applied");
    });
    const ports = {
      ...scope,
      readLedger: async () => ({ input: signed.L.input({ trust }), now: signed.L.now() }),
      returns: UNREAD_RETURNS,
      verifiedRelease: async () => release,
      template: async () => ({ bytes, version: "pinned" }),
      verifiedCode: async () => ({}),
      pagerRefusal: async () => null,
      closeApproval: (_intent: DeploymentIntent, code: import("../applier/closure.js").ClosingCode) =>
        Promise.resolve({ ok: false as const, code }),
      policySettingsMatch: async (
        intent: DeploymentIntent,
        _template: Json,
        expected: Readonly<Record<string, string>>,
      ) =>
        policySettingMatches(
          { stack_id: stackId, template_sha256: canonHash, parameters: live },
          intent,
          canonHash,
          expected,
        ),
      claim: async (_intent: DeploymentIntent, _hash: string, commit: () => Promise<void>) => {
        await commit();
        return "applied" as const;
      },
      apply,
    };
    const altered = { ...tuple, parameters: { ...tuple.parameters, FlowLogBucket: "different" } };
    await expect(applyDeploymentRequest(ports, { ...request, intent: canon(altered) })).resolves.toEqual({
      ok: false,
      code: "APPLIER_INTENT_MISMATCH",
    });
    const wrong = ledger(true);
    const wrongRecord = wrong.L.put(
      "policy.change",
      K1,
      { ...fields, stack_deployment: { v: 1, apply: [altered as unknown as Json], expiry: null } },
      { key: wrong.key },
    );
    wrong.L.wait(4 * DAY);
    await expect(
      applyDeploymentRequest(
        { ...ports, readLedger: async () => ({ input: wrong.L.input({ trust }), now: wrong.L.now() }) },
        {
          ...request,
          approval_sha256: wrongRecord.body_sha256,
          intent: canon(altered),
          intent_hashes: [deploymentIntentSha256(altered)],
        },
      ),
    ).resolves.toEqual({ ok: false, code: "APPLIER_SETTING_SCOPE_MISMATCH" });
    expect(apply).not.toHaveBeenCalled();
    await expect(applyDeploymentRequest(ports, request)).resolves.toEqual({ ok: true });
    expect(live).toEqual({ ...parameters, FlowLogsSensor: "on" });
    expect(apply).toHaveBeenCalledOnce();
  });

  it("binds the Region scope and its scheduled return to exact signed Hub parameters", async () => {
    const region = "eu-central-1";
    const { L, key, run, trust } = ledger(true, true, region);
    const scope = { account: L.account, installId: L.instance, region };
    const name = "wardensec-hub.yaml";
    const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/id`;
    const parameters = {
      InstallId: scope.installId,
      Release: "1.0.0",
      ProxiedRegions: "af-south-1,eu-central-1,eu-west-1,us-east-1",
      ReconEnabled: "yes",
    };
    const bytes = Buffer.from(
      canonicalJson(template(Object.fromEntries(Object.keys(parameters).map((name) => [name, {}])))),
    );
    const canonHash = sha(canonicalJson(parseTemplateStrict(bytes)));
    const globalFile = "wardensec-hub-global.yaml";
    const globalParams = { GlobalRegion: "us-east-1", HubRegion: scope.region, ReconHubRegion: scope.region };
    const globalTemplate = Buffer.from(
      canonicalJson(template(Object.fromEntries(Object.keys(globalParams).map((name) => [name, {}])))),
    );
    const global = {
      stack: {
        id: `arn:aws:cloudformation:us-east-1:${scope.account}:stack/wardensec-hub-global/id`,
        status: "UPDATE_COMPLETE",
        role: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`,
        install: scope.installId,
        params: globalParams,
      },
      template: globalTemplate,
    };
    const release = {
      release_sha256: RELEASE,
      text: {
        release: parameters.Release,
        canon: [
          { name, sha256: canonHash },
          { name: globalFile, sha256: sha(canonicalJson(parseTemplateStrict(globalTemplate))) },
        ],
        files: [
          { name, sha256: sha(bytes.toString()), bytes: bytes.length },
          { name: globalFile, sha256: sha(globalTemplate.toString()), bytes: globalTemplate.length },
        ],
      },
    } as unknown as VerifiedRelease;
    const cfn = {
      describeStacks: vi.fn().mockResolvedValue({
        next: null,
        items: [
          {
            stackId,
            stackStatus: "UPDATE_COMPLETE",
            parameters: Object.entries(parameters).map(([key, value]) => ({ key, value })),
          },
        ],
      }),
    };
    const until = L.t + 10 * DAY;
    const verdict = computePolicyEffect(
      run(),
      {
        change: {
          key: "scope.regions",
          op: "set",
          value: { mode: "only", regions: [region, "eu-west-1", "eu-west-2"] },
        },
        expires: iso(until),
        ceiling: null,
        basis: { run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 },
      },
      new Date(L.t),
    );
    if (!verdict.ok) throw new Error(verdict.refusal);
    const deployment = await reviewRegionPolicy(
      cfn,
      scope,
      release,
      bytes,
      verdict.effect,
      parameters.ProxiedRegions.split(","),
      global,
    );
    if (deployment === null) throw new Error("no Region scope review");
    const {
      apply: [narrow, globalOff],
      expiry: [restore, globalOn],
    } = deployment as unknown as {
      apply: [DeploymentIntent, DeploymentIntent];
      expiry: [DeploymentIntent, DeploymentIntent];
    };
    expect(narrow.parameters.ProxiedRegions).toBe("eu-central-1,eu-west-1");
    expect(globalOff.parameters).toEqual({ ...globalParams, ReconHubRegion: "" });
    expect(globalOn.parameters).toEqual(globalParams);
    expect(
      await reviewRegionPolicy(cfn, scope, release, bytes, verdict.effect, parameters.ProxiedRegions.split(","), {
        ...global,
        stack: { ...global.stack, install: "other234" },
      }),
    ).toBeNull();
    expect(
      await reviewRegionPolicy(cfn, scope, release, bytes, verdict.effect, parameters.ProxiedRegions.split(",")),
    ).toBeNull();
    expect(restore.parameters.ProxiedRegions).toBe(parameters.ProxiedRegions);
    const record = L.put(
      "policy.change",
      K1,
      { ...verdict.effect.fields, reason: "Limit Regions.", stack_deployment: deployment },
      { key },
    );
    L.wait(4 * DAY);
    const [request] = keeperDeploymentRequests(run(), L.input({ trust }), L.t);
    if (!request) throw new Error("signed Region scope unavailable");
    const approval = (intent: DeploymentIntent, at: { early: number; late: number }) =>
      deploymentApproval(
        L.input({ trust }),
        at,
        record.body_sha256,
        (intent === narrow || intent === globalOff ? [narrow, globalOff] : [restore, globalOn]).map(
          deploymentIntentSha256,
        ),
        intent,
      );
    expect(approval(globalOff, L.now())?.policySettings).toEqual({ ReconHubRegion: "" });
    expect(approval(globalOn, L.now())).toBeNull();
    expect(approval(globalOn, { early: until, late: until })?.policySettings).toEqual({ ReconHubRegion: scope.region });
    expect(approval(narrow, L.now())?.policySettings).toEqual({ ProxiedRegions: narrow.parameters.ProxiedRegions });
    expect(approval(restore, L.now())).toBeNull();
    expect(approval(narrow, { early: until - MIN, late: until + MIN })).toBeNull();
    expect(approval(narrow, { early: until, late: until })).toBeNull();
    expect(approval(restore, { early: until, late: until })?.policySettings).toEqual({
      ProxiedRegions: parameters.ProxiedRegions,
    });

    const fields = {
      release_sha256: RELEASE,
      expires: null,
      changes: [
        {
          stack: "hub",
          name: "ReconEnabled",
          before_sha256: sha("yes"),
          after_sha256: sha("no"),
          shown: "no",
          effect: "neutral",
        },
      ],
    };
    const parsed = readInstallParams(fields);
    if (!parsed) throw new Error("invalid management read setting");
    const hubOff = await reviewStackSetting(cfn, scope, release, parsed, bytes);
    const routeOff = planGlobalRecon(scope, release, globalTemplate, global.stack, "");
    if (!hubOff || !routeOff) throw new Error("no paired settings review");
    const unsignedPair = ledger(true, true);
    const one = [deploymentIntentSha256(hubOff)];
    const missingRoute = unsignedPair.L.put(
      "install.params",
      K1,
      {
        ...fields,
        deployment_intent: hubOff as unknown as Json,
        deployment_intents_sha256: deploymentIntentSetSha256(one),
      },
      { key: unsignedPair.key },
    );
    unsignedPair.L.wait(4 * DAY);
    expect(
      deploymentApproval(unsignedPair.L.input({ trust }), unsignedPair.L.now(), missingRoute.body_sha256, one, hubOff),
    ).toBeNull();
    L.wait(until - L.t + MIN);
    const both = [hubOff, routeOff].map(deploymentIntentSha256);
    const paired = L.put(
      "install.params",
      K1,
      {
        ...fields,
        deployment_intents: [hubOff, routeOff] as unknown as Json,
        deployment_intents_sha256: deploymentIntentSetSha256(both),
      },
      { key },
    );
    L.wait(4 * DAY);
    expect(deploymentApproval(L.input({ trust }), L.now(), paired.body_sha256, both, routeOff)?.policySettings).toEqual(
      { ReconHubRegion: "" },
    );
    expect(deploymentApproval(L.input({ trust }), L.now(), paired.body_sha256, both, hubOff)?.settings).toEqual(
      fields.changes,
    );
    const requests = keeperDeploymentRequests(run(), L.input({ trust }), L.t).filter(
      (request) => request.approval_sha256 === paired.body_sha256,
    );
    expect(requests.map((request) => JSON.parse(request.intent).target.name)).toEqual([
      "wardensec-hub-global",
      "wardensec-hub",
    ]);
  });

  // NoticeEmail's template default is not empty, so an empty signed value is carried only from its own hash.
  const DEFAULTS = new Map([["NoticeEmail", "alarms@example.com"]]);
  // `proposed` is a value the plan is asked to set; without one the plan carries only what the signed state restores,
  // so a value the plan holds after the record is effective is the carry's own.
  const planned = (state: FoldState, proposed?: string) => {
    const signedNow = signedState(state.install_records.params, "hub");
    const live = { NoticeEmail: "ops@example.com", StateBucketName: "state-bucket", PagerEndpoint: "" };
    const requested = keeperRestores(signedNow, live, "hub", (n) => n !== "StateBucketName", {}, DEFAULTS);
    return planParams(
      input({
        template: template({ NoticeEmail: { Default: "alarms@example.com" }, StateBucketName: {}, PagerEndpoint: {} }),
        target: manifestOf(),
        adopted: manifestOf(),
        requested: proposed === undefined ? requested : { ...requested, NoticeEmail: proposed },
        live,
        signed: (name) => signedNow.get(name)?.value_sha256 ?? null,
      }),
    );
  };

  it("carries the new value as signed once the record is effective, and blocks it as proposed before", () => {
    const { L, key, run } = ledger();
    const form = paramsForm(
      run(),
      RELEASE,
      manifestOf(),
      { stack: "hub", name: "NoticeEmail", value: "pager@example.com", before: sha("ops@example.com"), hours: null },
      new Set(["hub"]),
    );
    if (!form.ok) throw new Error(form.refusal);
    L.put("install.params", K1, JSON.parse(form.fields) as Record<string, Json>, { key });
    // Waiting its 24 hours: the ledger still signs the old value, so the new one is proposed and blocks.
    let plan = planned(run(), "pager@example.com");
    if (!plan.ok) throw new Error(JSON.stringify(plan.refusals));
    expect(plan.lines.find((l) => l.name === "NoticeEmail")?.status).toBe("proposed");
    expect(plan.blockers.map((b) => b.code)).toEqual(["GATE_PARAM_UNSIGNED"]);
    L.wait(DAY + 10 * MIN);
    plan = planned(run());
    if (!plan.ok) throw new Error(JSON.stringify(plan.refusals));
    // The carry restores the signed value from the record's clear value, and the plan takes it as signed.
    expect(plan.values.find((v) => v.name === "NoticeEmail")?.value).toBe("pager@example.com");
    expect(plan.lines.find((l) => l.name === "NoticeEmail")).toMatchObject({
      status: "signed",
      shown: "pager@example.com",
    });
    expect(plan.blockers).toEqual([]);
    expect(plan.needs).toEqual([]);
  });

  // A value set to empty has no clear form on the record, only the empty hash: the carry still sets it, since the
  // empty string is that hash's only preimage, and the plan takes it as signed.
  it("carries a value set to empty as signed once effective, though its template default is not empty", () => {
    const { L, key, run } = ledger();
    const form = paramsForm(
      run(),
      RELEASE,
      manifestOf(),
      { stack: "hub", name: "NoticeEmail", value: "", before: sha("ops@example.com"), hours: null },
      new Set(["hub"]),
    );
    if (!form.ok) throw new Error(form.refusal);
    expect((JSON.parse(form.fields) as { changes: { shown: unknown }[] }).changes[0]?.shown).toBeNull();
    L.put("install.params", K1, JSON.parse(form.fields) as Record<string, Json>, { key });
    let plan = planned(run(), "");
    if (!plan.ok) throw new Error(JSON.stringify(plan.refusals));
    expect(plan.blockers.map((b) => b.code)).toEqual(["GATE_PARAM_UNSIGNED"]);
    L.wait(DAY + 10 * MIN);
    plan = planned(run());
    if (!plan.ok) throw new Error(JSON.stringify(plan.refusals));
    expect(plan.values.find((v) => v.name === "NoticeEmail")?.value).toBe("");
    expect(plan.lines.find((l) => l.name === "NoticeEmail")?.status).toBe("signed");
    expect(plan.blockers).toEqual([]);
    expect(plan.needs).toEqual([]);
  });

  it("offers no change to a parameter fixed after the first signature, and the install service refuses one", () => {
    const { run } = ledger();
    const out = paramsForm(
      run(),
      RELEASE,
      manifestOf(),
      // The seals are keyed by stack: GenesisCommitment is the hub's.
      { stack: "hub", name: "GenesisCommitment", value: "f".repeat(64), before: sha(""), hours: null },
      new Set(["hub"]),
    );
    expect(out).toEqual({ ok: false, refusal: "param_fixed" });
    expect(FIXED_AFTER_GENESIS).toContainEqual({ stack: "hub", name: "GenesisCommitment" });
    // The gate's own plan refuses a value that is not the one genesis signed.
    const plan = planParams(
      input({
        template: template({
          NoticeEmail: {},
          StateBucketName: {},
          PagerEndpoint: { Default: "" },
          GenesisCommitment: {},
        }),
        target: manifestOf(),
        adopted: manifestOf(),
        targetAdopted: true,
        requested: { NoticeEmail: "ops@example.com", GenesisCommitment: "f".repeat(64) },
        signed: (name) =>
          name === "GenesisCommitment" ? "0".repeat(64) : name === "NoticeEmail" ? sha("ops@example.com") : null,
      }),
    );
    expect(plan.ok).toBe(false);
    if (plan.ok) return;
    expect(plan.refusals).toContainEqual({
      code: "GATE_PARAM_UNSIGNED",
      detail: "GenesisCommitment does not change after the first signature",
    });
  });
});
