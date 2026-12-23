import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW } from "../../authority/kernel/policykeys/intel.js";
import { isModelTarget, LANES, modelAuthorityOf } from "../../authority/kernel/policykeys/model-target.js";
import { evaluateChange } from "../../authority/kernel/policykeys.js";
import { OWN_FOLD_RULES } from "../../authority/kernel/trust.js";
import { checkModelId } from "../../awslite/svc/bedrock-runtime.js";
import { whereItLives } from "../../footprint/where.js";
import { InvestigationModel } from "../../model/ledger.js";
import { MODEL_DEFAULTS, MODEL_SERVING, modelApprovalLines, modelLabel } from "../../model/model-choice.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../../testing/authority-ledger.js";
import type { LiveSnapshot } from "../model/cases.js";
import { installedAiLine } from "../scanner-ai.js";
import { readTargetFields, targetFields } from "./model-target-form.js";
import { readPolicyForm } from "./policy-form.js";

const region = "us-east-1";
const owner = `arn:aws:bedrock:${region}:${ACCOUNT}`;
const fm = (r: string) => `arn:aws:bedrock:${r}::foundation-model/example.model-v1:0`;
const L = new Ledger(ACCOUNT, INSTANCE);
const release = {
  version: "0.1.0",
  release_sha256: "a".repeat(64),
  kernel_sha256: "b".repeat(64),
  seq: 1,
  fold_rules: [...OWN_FOLD_RULES],
};
L.genesis([newKey(keeperId(1))], undefined, {
  install: {
    signing_rp_id: RP_ID,
    signing_origin: ORIGIN,
    console_origin: "https://console.wd.example.test",
    authority_bucket: L.bucket,
    release,
    params: [],
    accepted_gaps: [],
    hub: {
      account_id: ACCOUNT,
      home_region: region,
      cluster_arn: `arn:aws:eks:${region}:${ACCOUNT}:cluster/platform`,
      install_id: INSTANCE,
    },
  },
});
const state = fold(L.input({ trust: { models: [], release } }), L.now());
const key = "agents.model_target";
function form(fields: Record<string, string> = {}) {
  return new URLSearchParams({
    key,
    subject: "lead",
    op: "set",
    before: "",
    "v.choice": "custom",
    "v.id": "example.model-v1:0",
    "v.maxIn": "2000",
    "v.maxOut": "100",
    "v.dayIn": "32000",
    "v.dayOut": "3200",
    ...fields,
  });
}
function choice(fields: Record<string, string>) {
  const read = readTargetFields(form(fields), state);
  if ("error" in read) throw new Error(read.error);
  const row = read.value;
  if (!isModelTarget(row) || row.target.kind === "off" || !state.install) throw new Error("expected an enabled lane");
  const change = readPolicyForm(form(fields), state)?.change;
  expect(evaluateChange(change, {}, { modelAuthority: modelAuthorityOf(state.install) })).toMatchObject({
    ok: true,
    class: "root",
  });
  expect(change?.value).toEqual(row);
  expect(checkModelId(row.target.invokeId)).toBe(row.target.invokeId);
  expect(InvestigationModel.safeParse(row.target.invokeId).success).toBe(true);
  return { ...row, target: row.target };
}

describe("installed model choices", () => {
  it("requires the full probe and one call at the signed token and dollar limits", () => {
    const fields = {
      "v.dayIn": "3024",
      "v.dayOut": "164",
      "v.input": "1",
      "v.output": "1",
      "v.cacheRead": "1",
      "v.cacheWrite": "2",
      "v.day": "0.006212",
    };
    expect(choice(fields).target.probe.maxIn).toBe(1024);
    expect(readTargetFields(form({ ...fields, "v.dayIn": "3023" }), state)).toHaveProperty("error");
    expect(readTargetFields(form({ ...fields, "v.day": "0.006211" }), state)).toHaveProperty("error");
    expect(choice({ "v.maxOut": "32000", "v.dayOut": "64000" }).target.caps.maxOut).toBe(32_000);
    expect(readTargetFields(form({ "v.maxOut": "32001", "v.dayOut": "64000" }), state)).toHaveProperty("error");
  });
  it("accepts explicit zero cache prices at the minimum disclosed signed ceiling, without admitting invalid amounts", () => {
    const prices = { "v.day": "5", "v.input": "1", "v.output": "2", "v.cacheRead": "0", "v.cacheWrite": "0.000000" };
    expect(choice(prices).target.caps.price).toMatchObject({
      mode: "strict",
      dayMicrousd: 5000000,
      rateMicrousdPerMillion: { cacheRead: 1, cacheWrite: 1 },
    });
    expect(targetFields("lead", "f", {}, region)).toContain("$0.000001 per million");
    for (const key of ["v.day", "v.input", "v.output"])
      expect(readTargetFields(form({ ...prices, [key]: "0" }), state)).toHaveProperty("error");
    for (const bad of ["", "oops", "-1", "0.0000001", "1e3"])
      expect(readTargetFields(form({ ...prices, "v.cacheRead": bad }), state)).toHaveProperty("error");
  });
  it.each(["us", "eu", "apac", "au", "jp", "global"])(
    "detects an uncatalogued %s profile and still requires its scope",
    (prefix) => {
      const id = prefix + ".example.new-v1:0";
      const base = { "v.id": id, "v.kind": "auto", "v.backing": "example.new-v1:0" };
      expect(readTargetFields(form(base), state)).toHaveProperty("error");
      const target = choice({
        ...base,
        ...(prefix === "global" ? { "v.global": "yes" } : { "v.regions": region }),
      }).target;
      expect(target.directArn).toBe(`${owner}:inference-profile/${id}`);
      expect(target.kind).toBe("system-profile");
    },
  );
  it("offers the lock's measured regional routes and per-call defaults for each lane", () => {
    const lock = JSON.parse(readFileSync("models.lock", "utf8"));
    expect(MODEL_SERVING).toEqual(lock.serving);
    for (const lane of LANES) {
      expect(AGENT_MODEL_ALLOW[lane]).toEqual(lock.roles[lane].allow);
      expect(MODEL_DEFAULTS[lane]).toEqual({ maxIn: lock.roles[lane].max_in, maxOut: lock.roles[lane].max_out });
      for (const base of AGENT_MODEL_ALLOW[lane]) {
        const { target } = choice({ subject: lane, "v.choice": base });
        expect(modelLabel(lane, target)).toBe("Measured by Warden");
        expect(target.directArn).toContain(base);
      }
    }
  });
  it.each(LANES)("accepts an unlisted model on %s without a dollar rate", (subject) => {
    const row = choice({ subject });
    expect(modelLabel(subject, row.target)).toBe("Customer choice");
    expect(row.target.directArn).toBe(fm(region));
    expect(row.target.caps.price).toEqual({ mode: "tokens-only" });
    expect(row.target.grants).toHaveLength(1);
  });
  it.each([
    ["foundation", fm(region), ""],
    ["imported", `${owner}:imported-model/abc123456789`, ""],
    ["custom", `${owner}:custom-model-deployment/abc123456789`, ""],
    ["provisioned", `${owner}:provisioned-model/abc123456789`, fm(region)],
  ])("checks exact %s ARNs", (kind, arn, backing) => {
    const { target } = choice({ "v.id": arn, "v.backing": backing });
    expect(target).toMatchObject({
      kind,
      invokeId: arn,
      directArn: arn,
      grants: [{ resources: [arn], profileArn: null }],
    });
  });
  it.each(["inference-profile", "application-inference-profile"])(
    "binds every %s destination to that profile",
    (resource) => {
      const arn = `${owner}:${resource}/customer1`;
      const row = choice({ "v.id": arn, "v.backing": fm(region), "v.regions": "us-west-2, us-east-1" });
      expect(row.target.grants).toContainEqual({
        action: "bedrock:InvokeModel",
        resources: [fm(region), fm("us-west-2")],
        profileArn: arn,
        scope: "exact",
        requestedRegion: null,
      });
      expect(modelApprovalLines(row).join(" ")).toContain(`only through ${arn}`);
      expect(modelLabel("lead", row.target)).toBe("Customer choice");
    },
  );
  it("requires explicit global processing consent and signs the regionless condition", () => {
    const [preferred] = AGENT_MODEL_ALLOW.lead;
    if (!preferred) throw new Error("The lead lane needs a preferred model");
    const fields = { "v.id": `global.${preferred}` };
    expect(readPolicyForm(form(fields), state)).toBeNull();
    const row = choice({ ...fields, "v.global": "yes" });
    expect(row.target.grants.some((g) => g.requestedRegion === "unspecified")).toBe(true);
    expect(modelApprovalLines(row).join(" ")).toContain("aws:RequestedRegion = unspecified");
  });
  it.each([
    { "v.id": "arn:aws:sagemaker:us-east-1:111122223333:endpoint/test" },
    { "v.id": fm("us-west-2") },
    { "v.id": "example.*" },
    { "v.id": `${owner}:custom-model/test` },
    { "v.id": `arn:aws:bedrock:us-east-1:${"2".repeat(12)}:imported-model/x` },
    { "v.kind": "application-profile" },
    { "v.kind": "provisioned" },
    { "v.day": "10.20" },
    { "v.input": "1e-8" },
    { "v.dayIn": "256" },
    { subject: "attacker" },
    { before: "e".repeat(64) },
    { op: "unset" },
    { expires: "2026-12-20" },
  ] as Record<string, string>[])("rejects an unscoped, stale or incomplete choice %j", (fields) => {
    expect(readPolicyForm(form(fields), state)).toBeNull();
  });
  it("uses only a verified source Region, including on a hub without a resident cluster", () => {
    expect(readTargetFields(form(), state, "eu-west-1")).toHaveProperty("error");
    expect(readTargetFields(form({ "v.regions": "us-east-1" }), state)).toHaveProperty("error");
  });
  it("displays current probe results only for the signed revision", () => {
    const row = choice({});
    const active = { ...state, policy: { ...state.policy, [key]: { lead: row } } };
    const view = (revision: string, status: string) =>
      installedAiLine(
        active,
        {
          agent: { lanes: [{ role: "lead", revision, model: row.target.invokeId, status }] },
        } as LiveSnapshot,
        "agents",
      );
    expect(view("0".repeat(64), "ready")).toContain("Waiting for the scanner");
    expect(view(row.ref.revision, "denied")).toContain("Bedrock denied access");
    expect(view(row.ref.revision, "ready")).toContain("Probe passed");
    const reach = whereItLives(true, "ecs", active)
      .answer.map((a) => a.text)
      .join(" ");
    expect(reach).toContain(`bedrock:InvokeModel on ${row.target.directArn}`);
    expect(reach).toContain(`Wardensec-Model-lead-${row.ref.revision.slice(0, 39)}`);
    expect(view(row.ref.revision, "denied")).not.toContain("open Agents");
    expect(installedAiLine(active)).not.toContain("Investigation lane</th>");
    const paused = installedAiLine({ ...active, policy: { ...active.policy, "llm.enabled": false } }, null, "agents");
    expect(paused).toContain("/settings/change/llm.enabled");
    expect(paused).not.toContain("Settings → Agents");
  });
});
