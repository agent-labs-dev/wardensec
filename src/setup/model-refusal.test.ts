import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { FoundationModel, InferenceProfile } from "../awslite/svc/bedrock.js";
import { CHECKS } from "../checks/catalogue.js";
import { RELEASE_MODELS_LOCK } from "../checks/models.js";
import { preferredRoute, profileFor } from "../model/bedrock-serving.js";
import { type ModelRole, ModelsLock } from "../model/config.js";
import { type BedrockReadPorts, checkModelAccess, type ProbeOutcome } from "./agents.js";
import { modelAccessPage } from "./model-refusal.js";
import { SETUP_REFUSAL_STAGES, SETUP_REFUSALS } from "./refusal.js";

// A lane whose model is not callable is refused through the setup refusal helper, naming the access step of the checks
// catalogue; no lane ever takes another model of its allow list in its place.

const LOCK = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8")));
// Every lane the model-access check answers for, as the release's lock names them.
const LANES = (Object.keys(LOCK.roles) as (keyof typeof LOCK.roles)[]).filter((r): r is ModelRole => r !== "attacker");
const HUB = "us-east-1";
const call = (role: ModelRole): string => {
  const r = preferredRoute(LOCK.serving, LOCK.roles[role].allow[0] as string, HUB, false);
  if (!r.ok) throw new Error(r.sentence);
  return r.route.invoke;
};

const every = [...new Set(LANES.flatMap((r) => LOCK.roles[r].allow))];
const fm = (modelId: string): FoundationModel =>
  ({ modelId, outputModalities: ["TEXT"], inputModalities: ["TEXT"] }) as unknown as FoundationModel;
const profiles = every.flatMap((base) => {
  const id = profileFor(LOCK.serving, base, HUB);
  return id === null ? [] : [{ id, status: "ACTIVE", modelArns: [] } as unknown as InferenceProfile];
});

function ports(listed: (id: string) => boolean, outcome: (id: string) => ProbeOutcome, region = HUB) {
  const probed: string[] = [];
  const p: BedrockReadPorts = {
    region,
    listFoundationModels: async () => every.filter(listed).map(fm),
    listInferenceProfiles: async () => profiles.filter((x) => listed(x.id)),
    probe: (_who, id) => {
      probed.push(id);
      return Promise.resolve(outcome(id));
    },
    quotas: async () => new Map(),
  };
  return { p, probed };
}

describe("a lane whose model cannot be called", () => {
  it("is a setup refusal code of the preflight stage", () => {
    expect(SETUP_REFUSALS.MODEL_NOT_CALLABLE.map((s) => SETUP_REFUSAL_STAGES[s])).toEqual(["stage 2"]);
    const row = readFileSync(new URL("../../data/setup-refusals.tsv", import.meta.url), "utf8")
      .split("\n")
      .find((l) => l.startsWith("MODEL_NOT_CALLABLE\t"));
    expect(row?.split("\t")[1]).toBe("stage 2");
  });

  it("checks the release's own lock, which the checks function carries", () => {
    expect(RELEASE_MODELS_LOCK.roles).toEqual(LOCK.roles);
  });

  // Each lane, refused by the account two ways, and its model not listed at all.
  const cases = LANES.flatMap((lane) =>
    (["no_access", "not_in_region", "not_listed"] as const).map((how) => ({ lane, how })),
  );
  it.each(cases)(
    "$lane, $how: refused with the access step, and nothing else probed or chosen",
    async ({ lane, how }) => {
      const model = call(lane);
      const { p, probed } = ports(
        (id) => how !== "not_listed" || id !== model,
        (id) => (id === model && how !== "not_listed" ? how : "ok"),
      );
      const report = await checkModelAccess(LOCK, p, { adminProbe: false });
      const r = report.roles[lane];
      expect(r.chosen).toBeNull();
      expect(r.explanation).toMatch(
        new RegExp(`^MODEL_NOT_CALLABLE: ${lane} cannot call ${model.replaceAll(".", "\\.")} `),
      );
      expect(r.explanation).toContain("no other model is called in its place");
      expect(r.explanation).toContain(`Next: ${CHECKS.bedrock_access.step.toLowerCase()} at ${modelAccessPage(HUB)}.`);
      // The lane's other allowed models (and their routes) are never tried or offered in its place.
      expect(r.attempts.map((a) => a.model)).toEqual(how === "not_listed" ? [] : [model]);
      expect([...r.candidates, ...r.missing]).toEqual([model]);
      expect(probed.filter((id) => id === model)).toHaveLength(how === "not_listed" ? 0 : 1);
      expect(report.mode).toBe("rules_only");
      // Every other lane is unaffected.
      for (const other of LANES.filter((l) => l !== lane)) expect(report.roles[other].chosen, other).toBe(call(other));
    },
  );

  it.each(LANES)(
    "%s with no route from the hub region is refused from the release's table, with no call",
    async (lane) => {
      const region = "ap-south-1";
      const { p, probed } = ports(
        () => true,
        () => "ok",
        region,
      );
      const r = (await checkModelAccess(LOCK, p)).roles[lane];
      const route = preferredRoute(LOCK.serving, LOCK.roles[lane].allow[0] as string, region, false);
      if (route.ok) {
        expect(r.chosen).toBe(route.route.invoke);
        return;
      }
      expect(r.chosen).toBeNull();
      expect(r.explanation).toBe(
        `MODEL_NOT_CALLABLE: ${lane} has no model it can call from ${region}, and no other model is called in its place. ${route.sentence} Next: ${CHECKS.bedrock_access.step.toLowerCase()} at ${modelAccessPage(region)}.`,
      );
      expect(probed.some((id) => LOCK.roles[lane].allow.some((b) => id.endsWith(b)))).toBe(false);
    },
  );
});

describe("a lane's installed signed target", () => {
  it("is checked in place of the release's default, and the default is never tried for that lane", async () => {
    const signed = "us.anthropic.claude-opus-5-5";
    const { p } = ports(
      () => true,
      () => "ok",
    );
    const report = await checkModelAccess(LOCK, p, { adminProbe: false, signed: { hunt: signed } });
    expect(report.roles.hunt.attempts.map((a) => a.model)).toEqual([signed]);
    expect(report.roles.hunt.chosen).toBe(signed);
  });

  it("is refused with the access step when the hub's Region cannot call it", async () => {
    const { p } = ports(
      () => true,
      () => "ok",
    );
    const report = await checkModelAccess(LOCK, p, {
      adminProbe: false,
      signed: { lead: "eu.anthropic.claude-opus-5-5" },
    });
    expect(report.roles.lead.chosen).toBeNull();
    expect(report.roles.lead.attempts).toEqual([]);
    expect(report.roles.lead.explanation).toMatch(
      /^MODEL_NOT_CALLABLE: lead cannot call eu\.anthropic\.claude-opus-5-5 from us-east-1, /,
    );
    expect(report.roles.lead.explanation).toContain(
      `Next: ${CHECKS.bedrock_access.step.toLowerCase()} at ${modelAccessPage(HUB)}.`,
    );
  });
});

describe("a signed target as Bedrock lists and calls it", () => {
  const ACCT = "111122223333";
  const profileRow = (id: string, region: string, to: readonly string[]): InferenceProfile =>
    ({
      id,
      arn: `arn:aws:bedrock:${region}:${ACCT}:inference-profile/${id}`,
      name: id,
      description: null,
      type: "SYSTEM_DEFINED",
      status: "ACTIVE",
      modelArns: to.map((r) => `arn:aws:bedrock:${r}::foundation-model/${id.split(".").slice(1).join(".")}`),
      createdAt: null,
      updatedAt: null,
    }) as InferenceProfile;
  const listing = (region: string, rows: readonly InferenceProfile[]) => {
    const probed: string[] = [];
    const p: BedrockReadPorts = {
      region,
      listFoundationModels: async () => every.map(fm),
      listInferenceProfiles: async () => [...profiles, ...rows],
      probe: (_who, id) => {
        probed.push(id);
        return Promise.resolve("ok");
      },
      quotas: async () => new Map(),
    };
    return { p, probed };
  };

  it("matches a signed profile ARN to its active listing, and probes and chooses the ARN itself", async () => {
    const us = ["us-east-1", "us-east-2", "us-west-2"];
    const row = profileRow("us.anthropic.claude-opus-5-5", HUB, us);
    const { p, probed } = listing(HUB, [row]);
    const report = await checkModelAccess(LOCK, p, { adminProbe: false, signed: { lead: row.arn } });
    expect(report.roles.lead.chosen).toBe(row.arn);
    expect(report.roles.lead.missing).toEqual([]);
    expect(report.roles.lead.routes_to).toEqual(us);
    expect(probed.filter((id) => id === row.arn)).toHaveLength(1);
  });

  it.each([
    ["a signed target", HUB, { lead: "eu.anthropic.claude-opus-5-5" }, "lead", "eu.anthropic.claude-opus-5-5"],
    ["a default", "ap-northeast-1", {}, "hunt", "jp.anthropic.claude-sonnet-5-5"],
  ] as const)(
    "never probes or chooses %s the release's table refuses from the Region, though the account lists it as active",
    async (_name, region, signed, lane, listed) => {
      const { p, probed } = listing(region, [profileRow(listed, region, [region])]);
      const report = await checkModelAccess(LOCK, p, { adminProbe: false, signed });
      const r = report.roles[lane];
      expect(r.chosen).toBeNull();
      expect(r.attempts).toEqual([]);
      expect(r.candidates).toEqual([]);
      expect(r.explanation).toMatch(new RegExp(`^MODEL_NOT_CALLABLE: ${lane} `));
      expect(probed.filter((id) => id.includes(listed))).toEqual([]);
    },
  );
});
