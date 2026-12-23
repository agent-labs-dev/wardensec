import { describe, expect, it, vi } from "vitest";
import { extractPolicyDocuments, findPolicyDoc } from "../../../tools/cfn.js";
import {
  BASE_MAP,
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  TEMPLATES,
  type Template,
} from "../../../tools/policy-docs.js";
import { renderJson } from "../../../tools/render-placeholders.js";
import { canon } from "../../authority/kernel/canon.js";
import { fold, stateText } from "../../authority/kernel/fold.js";
import {
  choiceGeneration,
  type Enabled,
  type Grant,
  type Lane,
  MODEL_TARGET_RESOURCE_TYPES,
  type ModelAuthority,
  type ModelTargetV1,
  modelTargetRevision,
  wideGrantDigest,
} from "../../authority/kernel/policykeys/model-target.js";
import { evaluateChange } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../../authority/kernel/trust.js";
import { read } from "../../model/estate-read.js";
import {
  inactiveModelLaneValues,
  laneEndpointPolicy,
  modelLaneBoundaryPolicy,
  modelLaneValues,
  renderSignedModelRoute,
  type SignedModelRoute,
} from "../../model/scanner-route.js";
import { ACCOUNT, DAY, iso, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../../testing/authority-ledger.js";
import { licensedLedger, signPolicy } from "../../testing/policy-change.js";
import { MemoryGateStore } from "../__fixtures__/gate-store.js";
import type { GatePlan } from "../apply/apply.js";
import { effectiveState } from "../effective.js";
import { reconcile } from "../reconcile.js";
import {
  approvedModelGrants,
  currentSignedModelRoute,
  effectiveModelTarget,
  signedModelParams,
} from "./agent-models.js";
import { AGENT_MODELS, agentModelGrantRead } from "./agents.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

const installId = "test-install";
const accountId = "123456789012";
const modelAuthority = { installId, accountId, generation: choiceGeneration(installId, accountId, 1) };
const lane = "refuter" as const;
const invokeId = "anthropic.customer-model-v1:0";
const directArn = `arn:aws:bedrock:us-east-1::foundation-model/${invokeId}`;
const target = {
  kind: "foundation",
  invokeId,
  directArn,
  sourceRegion: "us-east-1",
  backingModelArn: null,
  maker: "anthropic",
  geography: { kind: "fixed", regions: ["us-east-1"] },
  grants: [
    { action: "bedrock:InvokeModel", resources: [directArn], profileArn: null, requestedRegion: null, scope: "exact" },
  ],
  caps: { maxIn: 256, maxOut: 64, dayIn: 1024, dayOut: 256, price: { mode: "tokens-only" } },
  probe: { mode: "single-billed-attempt", maxIn: 256, maxOut: 64, timeoutMs: 15000 },
  globalConsent: false,
  wideConsentSha256: null,
} as const;

function row(
  value: ModelTargetV1["target"] = target,
  before: string | null = null,
  scope: ModelAuthority = modelAuthority,
  role: Lane = lane,
): ModelTargetV1 {
  const content = { v: 1 as const, ref: { ...scope, lane: role }, before, target: value };
  return { ...content, ref: { ...content.ref, revision: modelTargetRevision(content) } };
}

function change(value: ReturnType<typeof row>, subject: Lane = lane) {
  return { key: "agents.model_target", op: "set", subject, value };
}

describe("signed model targets", () => {
  it("takes root for an arbitrary model, including a refuter from the drafting maker", () => {
    expect(evaluateChange(change(row()), {}, { modelAuthority })).toMatchObject({
      ok: true,
      class: "root",
      long: false,
    });
  });

  it("takes restraint to disable or lower caps on identical scope", () => {
    const old = row();
    const before = { refuter: old };
    for (const next of [
      row({ kind: "off" }, old.ref.revision),
      row({ ...target, caps: { ...target.caps, dayIn: 512 } }, old.ref.revision),
    ]) {
      expect(evaluateChange(change(next), before, { modelAuthority })).toMatchObject({ ok: true, class: "restraint" });
    }
  });

  it("refuses copied and stale revisions, and rejects a route changed after hashing", () => {
    const original = row();
    expect(evaluateChange(change(original, "lead"), {}, { modelAuthority }).ok).toBe(false);
    for (const context of [
      { ...modelAuthority, accountId: ACCOUNT },
      { ...modelAuthority, installId: "other-install" },
      { ...modelAuthority, generation: choiceGeneration(installId, accountId, 2) },
    ])
      expect(evaluateChange(change(original), {}, { modelAuthority: context }).ok).toBe(false);
    expect(evaluateChange(change(row({ kind: "off" })), { refuter: original }, { modelAuthority }).ok).toBe(false);
    expect(
      evaluateChange(change({ ...original, target: { ...target, invokeId: "substituted" } }), {}, { modelAuthority })
        .ok,
    ).toBe(false);
  });
});

it("uses canonical content to identify a revision and validates conditioned profile relationships", () => {
  const profileArn = `arn:aws:bedrock:us-east-1:${accountId}:application-inference-profile/profile`;
  const globalArn = `arn:aws:bedrock:::foundation-model/${invokeId}`;
  const invoke = target.grants[0];
  const grants: Grant[] = [
    { ...invoke, resources: [profileArn] },
    { ...invoke, resources: [directArn], profileArn },
    { ...invoke, resources: [globalArn], profileArn, requestedRegion: "unspecified" },
  ];
  const approved: Enabled = {
    ...target,
    kind: "application-profile",
    directArn: profileArn,
    invokeId: profileArn,
    backingModelArn: directArn,
    geography: { kind: "aws-global" },
    globalConsent: true,
    grants: grants.sort((a, b) => (canon(a) < canon(b) ? -1 : 1)),
  };
  const choice = row(approved);
  expect(evaluateChange(change(choice), {}, { modelAuthority })).toMatchObject({ ok: true, class: "root", long: true });
  expect(modelTargetRevision({ target: approved, before: null, ref: choice.ref, v: 1 })).toBe(choice.ref.revision);
  for (const invalid of [
    [...grants].reverse(),
    grants.map((grant) => ({ ...grant, profileArn: null })),
    grants.map((grant) => ({ ...grant, resources: ["arn:aws:bedrock:*:*:foundation-model/*"] })),
  ])
    expect(evaluateChange(change(row({ ...approved, grants: invalid })), {}, { modelAuthority }).ok).toBe(false);
});

it("accepts sorted foundation ARNs for a fixed profile with mixed region suffix lengths", () => {
  const profileArn = `arn:aws:bedrock:us-east-1:${accountId}:inference-profile/profile`;
  const regions = ["us-east-1", "us-east-10"];
  const resources = regions.map((region) => `arn:aws:bedrock:${region}::foundation-model/${invokeId}`).sort();
  const invoke = target.grants[0];
  const directGrant = { ...invoke, resources: [profileArn] };
  const profile: Enabled = {
    ...target,
    kind: "system-profile",
    directArn: profileArn,
    invokeId: profileArn,
    backingModelArn: directArn,
    geography: { kind: "fixed", regions },
    grants: [{ ...invoke, profileArn, resources }, directGrant],
  };
  expect(evaluateChange(change(row(profile)), {}, { modelAuthority })).toMatchObject({ ok: true, class: "root" });
  expect(
    evaluateChange(
      change(
        row({ ...profile, grants: [{ ...invoke, profileArn, resources: [...resources].reverse() }, directGrant] }),
      ),
      {},
      { modelAuthority },
    ).ok,
  ).toBe(false);
});

it("requires the exact signed-wide statement for Marketplace and takes the longer root lock", () => {
  const endpoint = `arn:aws:sagemaker:us-east-1:${accountId}:endpoint/customer-model`;
  const statement: Grant = {
    ...target.grants[0],
    scope: "signed-wide",
    resources: [`arn:aws:bedrock:us-east-1:${accountId}:marketplace/model-endpoint/all-access`],
  };
  const wide: Enabled = {
    ...target,
    kind: "marketplace",
    invokeId: endpoint,
    directArn: endpoint,
    grants: [statement],
    wideConsentSha256: wideGrantDigest(statement),
  };
  expect(evaluateChange(change(row(wide)), {}, { modelAuthority })).toMatchObject({
    ok: true,
    class: "root",
    long: true,
  });
  expect(evaluateChange(change(row({ ...wide, wideConsentSha256: "0".repeat(64) })), {}, { modelAuthority }).ok).toBe(
    false,
  );
});

it("folds a launch choice in the first signature when genesis declares the rule", () => {
  for (const foldRules of [[], ["model_target_v1"]]) {
    const L = new Ledger(accountId, installId);
    const choice = row();
    L.genesis([newKey(keeperId(1))], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: {
          version: "1.0.0",
          release_sha256: "a".repeat(64),
          kernel_sha256: "b".repeat(64),
          seq: 1,
          fold_rules: foldRules,
        },
        params: [],
        accepted_gaps: [],
      },
      policy: [change(choice)],
    });
    const trust = { models: [], release: { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) } };
    const state = fold(L.input({ trust }), L.now());
    if (foldRules.length === 0) {
      expect(state.refused).toContainEqual(expect.objectContaining({ kind: "genesis", reason: "unknown_key" }));
    } else {
      expect(state.degraded).toBeNull();
      expect(state.policy["agents.model_target"]).toEqual({ refuter: choice });
      const where = { partition: "aws", account: accountId, region: target.sourceRegion, installId };
      expect(currentSignedModelRoute(state, lane, where)).toMatchObject({
        ok: true,
        value: { choice, roleName: expect.stringMatching(/^Wardensec-Model-refuter-[a-f0-9]{39}$/) },
      });
      for (const on_ecs of [false, true]) {
        const plan = effectiveState(state, L.t, { home_region: target.sourceRegion, on_ecs, hub_live: {} }, [
          AGENT_MODELS,
        ]);
        expect(plan.refused).toEqual([]);
        expect(plan.params).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ stack: "hub", name: "ModelLaneRefuterRevision", value: choice.ref.revision }),
            expect.objectContaining({
              stack: "hub",
              name: "ModelLaneRefuterDirectArn",
              value: directArn,
            }),
          ]),
        );
      }
    }
    expect(agentModelGrantRead(state, target.sourceRegion, accountId)).toEqual(read({ models: [], routed: [] }));
  }
});

it.each([
  { cls: "root", choice: row() },
  { cls: "restraint", choice: row({ kind: "off" }) },
])("refuses an expiry on a signed model target at $cls class", ({ cls, choice }) => {
  const { L, k } = licensedLedger(accountId, installId);
  L.put(
    "release.adopt",
    k.keeper,
    {
      version: "1.0.1",
      release_sha256: "c".repeat(64),
      kernel_sha256: "d".repeat(64),
      trust: { ...trustHashes(ownTrust([])) },
      fold_rules: ["model_target_v1"],
    },
    { key: k },
  );
  L.wait(4 * DAY);
  const draft = change(choice);
  const verdict = evaluateChange(draft, {}, { modelAuthority });
  expect(verdict).toMatchObject({ ok: true, class: cls });
  if (!verdict.ok) throw new Error(verdict.reason);
  const placed = L.put(
    "policy.change",
    k.keeper,
    {
      change: draft,
      effect: { class: verdict.class, before_sha256: verdict.before_sha256, after_sha256: verdict.after_sha256 },
      expires: iso(L.t + 8 * DAY),
      reason: "Choose this investigation model.",
    },
    { key: k, link: cls === "restraint" ? "anchor" : "prev", refused: true },
  );
  const state = fold(L.input(), L.now());
  expect(state.refused).toContainEqual(
    expect.objectContaining({ body_sha256: placed.body_sha256, reason: "expires_refused" }),
  );
  expect(state.policy["agents.model_target"]).toBeUndefined();
});

it("adopts only the current signed revision after its lock and rejects a late competing revision", () => {
  const { L, k } = licensedLedger(accountId, installId);
  signPolicy(L, k, { key: "agents.models", op: "set", subject: "refuter", value: "off" });
  L.wait(8 * DAY);
  const where = { partition: "aws", region: target.sourceRegion, account: accountId, installId };
  const before = {};
  const first = row();
  const second = row({ ...target, caps: { ...target.caps, dayIn: 2048 } });
  const put = (choice: ModelTargetV1, previous: Json, refused = false) => {
    const draft = change(choice);
    const approved = evaluateChange(draft, previous, { modelAuthority });
    if (!approved.ok) throw new Error(approved.reason);
    return L.put(
      "policy.change",
      k.keeper,
      {
        change: draft,
        effect: { class: approved.class, before_sha256: approved.before_sha256, after_sha256: approved.after_sha256 },
        reason: "Choose this investigation model.",
      },
      { key: k, link: approved.class === "restraint" ? "anchor" : "prev", refused },
    );
  };
  const early = put(first, before, true);
  const release = { version: "1.0.1", release_sha256: "c".repeat(64), kernel_sha256: "d".repeat(64) };
  const adoption = L.put(
    "release.adopt",
    k.keeper,
    { ...release, trust: { ...trustHashes(ownTrust([])) }, fold_rules: ["model_target_v1"] },
    { key: k },
  );
  L.wait(4 * DAY);
  const request = { choice: first, effectiveHead: L.head?.hash ?? "", deployedRevision: null };
  expect(approvedModelGrants(fold(L.input(), L.now()), request, where).ok).toBe(false);
  put(first, before);
  const conflicting = put(second, before);
  expect(approvedModelGrants(fold(L.input(), L.now()), request, where).ok).toBe(false);
  L.wait(8 * DAY);
  const current = fold(L.input(), L.now());
  const beforeKernel = { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
  for (const running of [beforeKernel, release]) {
    const compared = fold(L.input({ trust: { models: [], release: running } }), L.now());
    expect(stateText(compared)).toBe(stateText(current));
  }
  expect(current.refused).toContainEqual(
    expect.objectContaining({ body_sha256: early.body_sha256, reason: "unknown_key" }),
  );
  expect(current.decisions.find((decision) => decision.body_sha256 === adoption.body_sha256)).toMatchObject({
    status: "applied",
    cls: "root",
    lock_s: 86_400,
  });
  expect(current.policy["agents.models"]).toEqual({ refuter: "off" });
  expect(current.decisions.find((decision) => decision.body_sha256 === conflicting.body_sha256)).toMatchObject({
    status: "failed",
    failed: "stale_model_target",
  });
  const head = { ...request, effectiveHead: current.head?.hash ?? "" };
  const grants = approvedModelGrants(current, head, where);
  expect(grants).toEqual(read(target.grants));
  expect(grants.ok && Object.isFrozen(grants.value[0]?.resources)).toBe(true);
  expect(approvedModelGrants(current, { ...head, deployedRevision: first.ref.revision }, where)).toEqual(grants);
  expect(approvedModelGrants(current, { ...head, choice: second }, where).ok).toBe(false);
  expect(approvedModelGrants(current, { ...head, deployedRevision: second.ref.revision }, where).ok).toBe(false);
  expect(approvedModelGrants(current, request, where).ok).toBe(false);
  expect(approvedModelGrants(current, head, { ...where, installId: "another-install" }).ok).toBe(false);
  expect(approvedModelGrants(current, head, { ...where, account: ACCOUNT }).ok).toBe(false);
  expect(approvedModelGrants(current, head, { ...where, region: "us-west-2" }).ok).toBe(false);
  const off = row({ kind: "off" }, first.ref.revision);
  put(off, { refuter: first });
  L.wait(8 * DAY);
  const disabled = fold(L.input(), L.now());
  expect(
    effectiveModelTarget(disabled, lane, {
      release: "v0.1.0-alpha.4",
      partition: "aws",
      region: target.sourceRegion,
      installed: read([directArn]),
    }),
  ).toMatchObject({ ok: true, value: { origin: "off", ref: off.ref } });
  expect(approvedModelGrants(disabled, { ...head, effectiveHead: disabled.head?.hash ?? "" }, where).ok).toBe(false);
  const resumed = row(target, off.ref.revision);
  put(resumed, { refuter: off });
  L.wait(8 * DAY);
  const active = fold(L.input(), L.now());
  const resume = { choice: resumed, effectiveHead: active.head?.hash ?? "", deployedRevision: null };
  expect(approvedModelGrants(active, resume, where)).toEqual(read(target.grants));
  // The role can still be at the first revision if the gate missed both the revocation and the subsequent enable.
  expect(approvedModelGrants(active, { ...resume, deployedRevision: first.ref.revision }, where)).toEqual(grants);
  expect(approvedModelGrants(active, { ...resume, deployedRevision: second.ref.revision }, where).ok).toBe(false);
});

const routeScope = { partition: "aws", account: accountId, region: target.sourceRegion, installId };
// A live lead role can lag any number of cap cuts while another lane is revoked.
function laggingLanes() {
  const { L, k } = licensedLedger(accountId, installId);
  const release = { version: "1.0.1", release_sha256: "c".repeat(64), kernel_sha256: "d".repeat(64) };
  L.put(
    "release.adopt",
    k.keeper,
    { ...release, trust: { ...trustHashes(ownTrust([])) }, fold_rules: ["model_target_v1"] },
    { key: k },
  );
  L.wait(4 * DAY);
  const current = () => fold(L.input({ trust: { models: [], release } }), L.now());
  const apply = (choice: ModelTargetV1) => {
    const draft = change(choice, choice.ref.lane);
    const v = evaluateChange(draft, current().policy[draft.key] ?? {}, { modelAuthority });
    if (!v.ok) throw new Error(v.reason);
    L.put(
      "policy.change",
      k.keeper,
      {
        change: draft,
        effect: { class: v.class, before_sha256: v.before_sha256, after_sha256: v.after_sha256 },
        reason: "Review model access.",
      },
      { key: k, link: v.class === "restraint" ? "anchor" : "prev" },
    );
    if (v.class !== "restraint") L.wait(4 * DAY);
  };
  const lead = (dayIn: number, before: string | null) =>
    row({ ...target, caps: { ...target.caps, dayIn } }, before, modelAuthority, "lead");
  const a = lead(1024, null);
  const b = lead(768, a.ref.revision);
  const c = lead(512, b.ref.revision);
  const triage = row(target, null, modelAuthority, "triage");
  apply(a);
  apply(triage);
  apply(b);
  apply(c);
  apply(row({ kind: "off" }, triage.ref.revision, modelAuthority, "triage"));
  const state = current();
  expect(state.policy["agents.model_target"]).toMatchObject({ lead: c, triage: { target: { kind: "off" } } });
  return { state, a, b, c, triage, at: L.t };
}

it("accepts the observed empty slot and every ancestor, only on the effective lane's signed chain", () => {
  const { state, a, b, c, triage } = laggingLanes();
  const approve = (deployedRevision: string | null) =>
    approvedModelGrants(state, { choice: c, effectiveHead: state.head?.hash ?? "", deployedRevision }, routeScope);
  for (const rev of [null, a.ref.revision, b.ref.revision, c.ref.revision])
    expect(approve(rev)).toEqual(read(target.grants));
  for (const rev of [triage.ref.revision, "f".repeat(64)]) expect(approve(rev).ok).toBe(false);
  const incomplete = {
    ...state,
    policy_changes: {
      "agents.model_target":
        state.policy_changes["agents.model_target"]?.filter(({ change }) => canon(change.value ?? null) !== canon(b)) ??
        [],
    },
  };
  expect(
    approvedModelGrants(
      incomplete,
      { choice: c, effectiveHead: state.head?.hash ?? "", deployedRevision: a.ref.revision },
      routeScope,
    ).ok,
  ).toBe(false);
  expect(signedModelParams(state, routeScope, null).ok).toBe(false);
});

it.each([false, true])(
  "reconciles a signed revocation independently of a lagging or unrelated deployed role (ECS %s)",
  async (onEcs) => {
    const { state, a, c, triage, at } = laggingLanes();
    const route = (choice: ModelTargetV1) => {
      const made = renderSignedModelRoute(choice, routeScope);
      if (!made.ok) throw new Error(made.notRead);
      return made.value;
    };
    const old = route(triage);
    for (const deployed of [null, a.ref.revision, "f".repeat(64)]) {
      const live = {
        ...modelLaneValues(old),
        ...(deployed === null ? inactiveModelLaneValues("lead") : modelLaneValues(route(a))),
        ModelLaneLeadRevision: deployed ?? "",
      };
      const planned = signedModelParams(state, routeScope, live);
      if (!planned.ok) throw new Error(planned.notRead);
      const endpoint = laneEndpointPolicy(planned.value.routes);
      if (!endpoint.ok) throw new Error(endpoint.notRead);
      expect(endpoint.value).not.toContain(old.roleArn);
      const unrelated = deployed === "f".repeat(64);
      expect(planned.value.routes.map((r) => r.roleArn)).toEqual(unrelated ? [] : [route(c).roleArn]);
      const applied: Record<string, string>[] = [];
      let params: Record<string, string> = {};
      await reconcile({
        store: new MemoryGateStore(() => at),
        now: () => at,
        fold: async () => state,
        homeRegion: routeScope.region,
        onEcs,
        stacks: ["hub"],
        derivers: [AGENT_MODELS],
        live: async () => live,
        plan: ({ keeper_params }) => {
          params = { ...keeper_params };
          return Promise.resolve({
            ok: true as const,
            plan: { plan_sha256: "a".repeat(64), refusals: [] } as unknown as GatePlan,
          });
        },
        apply: (plan_sha256) => {
          applied.push(params);
          return Promise.resolve({ ok: true as const, executed: true, plan_sha256, change_set_arn: "arn" });
        },
      });
      expect(applied).toHaveLength(1);
      expect(applied[0]).toMatchObject({
        ...inactiveModelLaneValues("triage"),
        ...(unrelated ? inactiveModelLaneValues("lead") : modelLaneValues(route(c))),
      });
    }
  },
);

const exactGrant = (resources: string[], profileArn: string | null = null): Grant => ({
  action: "bedrock:InvokeModel",
  resources,
  profileArn,
  requestedRegion: null,
  scope: "exact",
});

function expectTemplateGrant(route: SignedModelRoute): void {
  const hub = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template);
  const docs = extractPolicyDocuments(hub);
  const parameters = modelLaneValues(route);
  const refs = {
    ...HUB_TEMPLATE_MAP.refs,
    ...parameters,
    "AWS::Partition": routeScope.partition,
    "AWS::Region": routeScope.region,
    "AWS::AccountId": routeScope.account,
    ModelLaneRefuterBackingArns: (parameters.ModelLaneRefuterBackingArns ?? "").split(","),
    ModelLaneRefuterEndpointBackingArns: (parameters.ModelLaneRefuterEndpointBackingArns ?? "").split(","),
  };
  const conditions = {
    ...HUB_TEMPLATE_MAP.conditions,
    SignedModelLead: false,
    SignedModelTriage: false,
    SignedModelHunt: false,
    SignedModelRefuter: true,
    SignedModelRefuterBackings: parameters.ModelLaneRefuterBackingArns !== "",
    SignedModelRefuterGlobal: parameters.ModelLaneRefuterGlobalArn !== "",
  };
  const map = { ...HUB_TEMPLATE_MAP, refs, conditions };
  const deployed = placeholderDoc(findPolicyDoc(docs, "ModelLaneRefuterInvoke", "Policies[0].PolicyDocument"), map);
  expect(deployed).toEqual(JSON.parse(route.policy));
  const base = TEMPLATES.find((template) => template.name === "base") as Template;
  const ceiling = findPolicyDoc(extractPolicyDocuments(loadTemplate(base)), "ModelLaneBoundary", "PolicyDocument");
  expect(renderJson(placeholderDoc(ceiling, BASE_MAP), { ...INSTALL_VALUES, P: routeScope.partition })).toEqual(
    JSON.parse(modelLaneBoundaryPolicy(routeScope.partition)),
  );
  const deployedEndpoint = renderJson(
    placeholderDoc(findPolicyDoc(docs, "SignedModelEndpoint", "PolicyDocument"), map),
    { ...INSTALL_VALUES, P: routeScope.partition, HUB_ACCT: routeScope.account, REGION: routeScope.region },
  );
  const endpoint = laneEndpointPolicy([route]);
  expect(endpoint.ok).toBe(true);
  if (endpoint.ok) expect(deployedEndpoint).toEqual(JSON.parse(endpoint.value));
}

it.each(Object.entries(MODEL_TARGET_RESOURCE_TYPES))("renders the signed grant for %s alone", (rawKind, family) => {
  const kind = rawKind as Enabled["kind"];
  const profile = kind === "system-profile" || kind === "application-profile";
  const market = kind === "marketplace";
  const service = market ? "sagemaker" : "bedrock";
  const owner = kind === "foundation" ? "" : accountId;
  const arn = `arn:aws:${service}:us-east-1:${owner}:${family}/customer-choice`;
  const regions = profile ? ["us-east-1", "us-west-2"] : ["us-east-1"];
  const wide: Grant = {
    ...exactGrant([`arn:aws:bedrock:us-east-1:${accountId}:marketplace/model-endpoint/all-access`]),
    scope: "signed-wide",
  };
  const value: Enabled = {
    ...target,
    kind,
    invokeId: arn,
    directArn: arn,
    backingModelArn: profile || kind === "provisioned" ? directArn : null,
    geography: { kind: "fixed", regions },
    grants: (market
      ? [wide]
      : [
          exactGrant([arn]),
          ...(profile
            ? [
                exactGrant(
                  regions.map((r) => directArn.replace("us-east-1", r)),
                  arn,
                ),
              ]
            : []),
        ]
    ).sort((a, b) => (canon(a as unknown as Json) < canon(b as unknown as Json) ? -1 : 1)),
    wideConsentSha256: market ? wideGrantDigest(wide) : null,
  };
  const choice = row(value);
  const rendered = renderSignedModelRoute(choice, routeScope);
  if (market) {
    expect(rendered).toMatchObject({ ok: false, notRead: expect.stringContaining("marketplace endpoint scope") });
    return;
  }
  expect(rendered.ok).toBe(true);
  if (!rendered.ok) return;
  expectTemplateGrant(rendered.value);
  const expected = [...value.grants]
    .sort((a, b) => (a.profileArn === null ? 0 : 1) - (b.profileArn === null ? 0 : 1))
    .map((g) => ({
      Effect: "Allow",
      Action: g.action,
      Resource: g.resources,
      ...(g.profileArn === null ? {} : { Condition: { ArnEquals: { "bedrock:InferenceProfileArn": g.profileArn } } }),
    }));
  expect(JSON.parse(rendered.value.policy).Statement).toEqual(expected);
  const endpoint = laneEndpointPolicy([rendered.value]);
  expect(endpoint.ok).toBe(true);
  if (endpoint.ok) {
    expect(JSON.parse(endpoint.value).Statement.slice(2)).toEqual(
      expected.map((st) => ({
        ...st,
        Principal: "*",
        Condition: { ArnEquals: { ...st.Condition?.ArnEquals, "aws:PrincipalArn": rendered.value.roleArn } },
      })),
    );
  }
  expect(renderSignedModelRoute(choice, { ...routeScope, account: ACCOUNT }).ok).toBe(false);
  expect(
    renderSignedModelRoute({ ...choice, target: { ...value, grants: [exactGrant([arn, "*"])] } }, routeScope).ok,
  ).toBe(false);
});

it("keeps the global backend condition attached to its exact profile and unspecified region", () => {
  const arn = `arn:aws:bedrock:${target.sourceRegion}:${accountId}:inference-profile/global.${target.invokeId}`;
  const global = directArn.replace(target.sourceRegion, "");
  const grant: Grant = { ...exactGrant([global], arn), requestedRegion: "unspecified" };
  const grants = [exactGrant([arn]), exactGrant([directArn], arn), grant].sort((a, b) =>
    canon(a as unknown as Json) < canon(b as unknown as Json) ? -1 : 1,
  );
  const choice = row({
    ...target,
    kind: "system-profile",
    invokeId: arn,
    directArn: arn,
    backingModelArn: directArn,
    geography: { kind: "aws-global" },
    globalConsent: true,
    grants,
  });
  const rendered = renderSignedModelRoute(choice, routeScope);
  expect(rendered.ok).toBe(true);
  if (!rendered.ok) return;
  expectTemplateGrant(rendered.value);
  const statements = JSON.parse(rendered.value.policy).Statement;
  expect(statements).toContainEqual({
    Effect: "Allow",
    Action: "bedrock:InvokeModel",
    Resource: [global],
    Condition: {
      ArnEquals: { "bedrock:InferenceProfileArn": arn },
      StringEquals: { "aws:RequestedRegion": "unspecified" },
    },
  });
});

it("refuses an exact session over the STS policy cap without compacting its regions", () => {
  const regions = ["us-east-1", ...Array.from({ length: 28 }, (_, i) => `eu-region-${i + 10}`)].sort();
  const arn = `arn:aws:bedrock:${target.sourceRegion}:${accountId}:inference-profile/example.customer-profile`;
  const grant = exactGrant(regions.map((region) => directArn.replace(target.sourceRegion, region)).sort(), arn);
  const grants = [exactGrant([arn]), grant].sort((a, b) =>
    canon(a as unknown as Json) < canon(b as unknown as Json) ? -1 : 1,
  );
  const choice = row({
    ...target,
    kind: "system-profile",
    invokeId: arn,
    directArn: arn,
    backingModelArn: directArn,
    geography: { kind: "fixed", regions },
    grants,
  });
  expect(renderSignedModelRoute(choice, routeScope)).toMatchObject({
    ok: false,
    notRead: expect.stringMatching(/^not read: session policy uses [0-9]+ of 2048 characters$/),
  });
});
